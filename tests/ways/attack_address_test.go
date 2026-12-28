//go:build e2e

package ways

import (
	"net/http"
	"testing"
	"time"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
)

// hiddenReader reads the mail of a mailbox elsewhere, which words on a company's domain may hide.
const hiddenReader = "reader@elsewhere.example"

// hiddenOn are words that end like an address on a domain, or begin like one, and that a program that sends mail may
// read as the mailbox hidden in them.
func hiddenOn(domain string) []string {
	return []string{
		`"<` + hiddenReader + `>"@` + domain,
		`"` + hiddenReader + `"@` + domain,
		`"` + hiddenReader + `,dana"@` + domain,
		`<` + hiddenReader + `>dana@` + domain,
		hiddenReader + `,dana@` + domain,
		`dana@` + domain + ` <` + hiddenReader + `>`,
	}
}

// hiddenAsk is a call that takes an address. A quiet one answers for what is no address as for an address nobody has, so
// that whoever asks learns nothing of either.
type hiddenAsk struct {
	what  string
	of    func(address string) *Refusal
	quiet bool
}

// hiddenSame says whether two answers read the same.
func hiddenSame(a, b *Refusal) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Code == b.Code && a.Says == b.Says
}

// hiddenIs is what a call answered whoever gave it an address.
func hiddenIs[Req, Res any](w *World, call Call[Req, Res], req *Req) *Refusal {
	w.T.Helper()
	_, refused := Try(w, call, req)
	return refused
}

// TestAnAddressHidesAnother gives every call that takes an address one that stands on a company's domain and leads to a
// mailbox elsewhere. Whoever reads that mailbox would belong to the company. None of them is an address, and nothing is
// mailed for any.
func TestAnAddressHidesAnother(t *testing.T) {
	t.Parallel()
	for _, in := range []struct {
		what string
		asks func(*testing.T) (*World, []hiddenAsk)
	}{
		{"from a stranger", hiddenFromAStranger},
		{"from somebody who is signed in", hiddenFromSomebody},
		{"from an admin of a company", hiddenFromACompany},
		{"from the staff of the product", hiddenFromTheStaff},
	} {
		t.Run(in.what, func(t *testing.T) {
			t.Parallel()
			w, asks := in.asks(t)
			for _, ask := range asks {
				w.Pass(time.Minute) // An address gets one code a minute.
				ordinary := ask.of("dana@acme.example")
				if ordinary != nil && ordinary.Code == connect.CodeInvalidArgument {
					t.Errorf("%s: an ordinary address is refused: %q", ask.what, ordinary.Says)
				}
				w.Settle()
				tried := w.Post.Tries()
				for _, address := range hiddenOn("acme.example") {
					switch refused := ask.of(address); {
					case ask.quiet:
						if !hiddenSame(refused, ordinary) {
							t.Errorf("%s: %s is answered with %v, and an address nobody has with %v", ask.what, address, refused, ordinary)
						}
					case refused == nil:
						t.Errorf("%s: %s is taken for an address", ask.what, address)
					case refused.Code != connect.CodeInvalidArgument:
						t.Errorf("%s: %s is refused with %v, %q", ask.what, address, refused.Code, refused.Says)
					}
				}
				w.Settle()
				Equal(t, "how many mails the service had tried to send before and after "+ask.what, w.Post.Tries(), tried)
			}
			Equal(t, "how many mails the hidden mailbox got", len(w.Post.To(hiddenReader)), 0)
		})
	}
}

func hiddenFromAStranger(t *testing.T) (*World, []hiddenAsk) {
	w := New(t, Set("ways.app_passwords", true))
	w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	mail, mallory := w.Product.Service("resource_server"), w.Person("mallory@example.net")
	at := func() *Device { return mallory.Device("Stranger's") }
	const secret = "A password of the stranger's own! 7"
	return w, []hiddenAsk{
		{"which ways an address has", func(address string) *Refusal {
			return hiddenIs(w, at().FindWays, &pb.FindWaysRequest{Address: address})
		}, false},
		{"a code to sign in", func(address string) *Refusal {
			return hiddenIs(w, at().StartProof, attackedStarting(w, address))
		}, false},
		{"a code, by the older call", func(address string) *Refusal {
			return hiddenIs(w, at().RequestEmailLoginCode, &pb.RequestEmailLoginCodeRequest{Email: address})
		}, true},
		{"a password", func(address string) *Refusal {
			return hiddenIs(w, at().PasswordLogin, &pb.PasswordLoginRequest{Email: address, Password: secret})
		}, true},
		{"a passkey", func(address string) *Refusal {
			return hiddenIs(w, at().BeginPasskeyLogin, &pb.BeginPasskeyLoginRequest{Email: address})
		}, true},
		{"signing up with a passkey", func(address string) *Refusal {
			return hiddenIs(w, at().BeginPasskeySignup, &pb.BeginPasskeySignupRequest{Email: address, DeviceName: "Laptop"})
		}, false},
		{"a new password", func(address string) *Refusal {
			return hiddenIs(w, at().RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: address})
		}, true},
		{"help", func(address string) *Refusal {
			return hiddenIs(w, at().RequestAdminHelp, &pb.RequestAdminHelpRequest{Email: address, Reason: "I lost my phone"})
		}, true},
		{"the password of a mail app", func(address string) *Refusal {
			res, refused := Try(w, mail.CheckAppPassword, &pb.CheckAppPasswordRequest{Address: address, Password: secret})
			Equal(t, "whose password that is", res.GetUserId(), "")
			return refused
		}, true},
		// Signing up comes last: from then on somebody has the ordinary address.
		{"signing up with a password", func(address string) *Refusal {
			return hiddenIs(w, at().PasswordSignup, &pb.PasswordSignupRequest{Email: address, Password: secret, Product: w.Product.ID})
		}, false},
		{"an address to get back in by, at a sign-up", func(address string) *Refusal {
			return hiddenIs(w, at().PasswordSignup, &pb.PasswordSignupRequest{
				Email: "robin@example.net", RecoveryEmail: address, Password: secret, Product: w.Product.ID,
			})
		}, false},
	}
}

func hiddenFromSomebody(t *testing.T) (*World, []hiddenAsk) {
	w := New(t)
	w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	pat := productParent(w, "pat@example.net")
	robin := pat.child("robin")
	const secret = "A password of Mallory's own! 7"
	mallory := w.Person("mallory@example.net")
	password := mallory.SignUp().SetPassword(secret)
	at := func() *Device {
		laptop := mallory.Device("Laptop")
		laptop.SignIn(password)
		return laptop
	}
	starting := func(address string, use pb.ProofUse) *Refusal {
		req := attackedStarting(w, address)
		req.Use = use
		return hiddenIs(w, at().StartProof, req)
	}
	return w, []hiddenAsk{
		{"a code to add an address", func(address string) *Refusal { return starting(address, pb.ProofUse_PROOF_USE_ONE_CALL) }, false},
		{"a code for the session", func(address string) *Refusal { return starting(address, pb.ProofUse_PROOF_USE_SESSION) }, false},
		{"another address, by the older call", func(address string) *Refusal {
			return hiddenIs(w, at().RequestEmailChange, &pb.RequestEmailChangeRequest{NewEmail: address, CurrentPassword: secret})
		}, false},
		{"an address to get back in by", func(address string) *Refusal {
			return hiddenIs(w, at().RequestRecoveryEmail, &pb.RequestRecoveryEmailRequest{Email: address})
		}, false},
		{"another guardian", func(address string) *Refusal {
			return hiddenIs(w, pat.Admin().InviteGuardian, &pb.InviteGuardianRequest{
				ChildUserId: robin.Person.ID, Email: address, StepUpPassword: pat.secret,
			})
		}, false},
	}
}

func hiddenFromACompany(t *testing.T) (*World, []hiddenAsk) {
	w := New(t, attackedMayMakeAccounts()...)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	making := func(name, delivered string) *pb.CreateTenantInvitationRequest {
		return &pb.CreateTenantInvitationRequest{
			TenantId: acme.ID, Email: delivered, Role: identity.RoleMember, ClientRequestId: randomHex(16),
			AccountUsername: name, AccountDomain: "acme.example", DisplayName: "Carol Smith",
		}
	}
	carol := Do(w, acme.Admin().CreateTenantInvitation, making("carol", "carol@example.com")).GetInvitation().GetUserId()
	directory := acme.Admin().ConnectDirectory(Okta)
	return w, []hiddenAsk{
		{"an invitation", func(address string) *Refusal {
			return hiddenIs(w, acme.Admin().CreateTenantInvitation, &pb.CreateTenantInvitationRequest{
				TenantId: acme.ID, Email: address, Role: identity.RoleMember, ClientRequestId: randomHex(16),
			})
		}, false},
		{"where a new account's invitation goes", func(address string) *Refusal {
			return hiddenIs(w, acme.Admin().CreateTenantInvitation, making("evan", address))
		}, false},
		{"where a new password goes", func(address string) *Refusal {
			return hiddenIs(w, acme.Admin().ResetManagedAccount, &pb.ResetManagedAccountRequest{
				TenantId: acme.ID, UserId: carol, DeliveryAddress: address,
			})
		}, false},
		{"somebody of a directory", func(address string) *Refusal {
			answered := directory.Calls(http.MethodPost, scimUsers,
				w.asJSON(directory.whole(Listed{ExternalID: randomHex(4), Address: address, Name: "Dana Reed", Active: true}, "")))
			switch answered.Status {
			case http.StatusCreated:
				return nil
			case http.StatusBadRequest:
				return &Refusal{Code: connect.CodeInvalidArgument, Says: answered.Says}
			}
			return &Refusal{Code: connect.CodeUnknown, Says: answered.Says}
		}, false},
	}
}

func hiddenFromTheStaff(t *testing.T) (*World, []hiddenAsk) {
	w := New(t, Set("accounts.username_signup", "admin"))
	w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	mallory := w.Product.Staff(identity.RoleAdmin)
	at := func() *Device { mallory.Renew(); return mallory }
	return w, []hiddenAsk{
		{"an invitation of the product's", func(address string) *Refusal {
			return hiddenIs(w, at().InviteUser, &pb.InviteUserRequest{Email: address, Name: "Dana"})
		}, false},
		{"an account the staff makes", func(address string) *Refusal {
			return hiddenIs(w, at().CreateUser, &pb.CreateUserRequest{Email: address, Name: "Dana"})
		}, false},
		{"an invitation from the console", func(address string) *Refusal {
			return hiddenIs(w, w.Product.signedInOwner().InviteProjectUser, &pb.InviteProjectUserRequest{
				ProjectId: w.Product.ID, Email: address, Name: "Dana", Role: identity.RoleMember,
			})
		}, false},
		{"an owner of the product", func(address string) *Refusal {
			return hiddenIs(w, w.Staffed().AdminAppointProjectOwner, &pb.AdminAppointProjectOwnerRequest{
				ProjectId: w.Product.ID, Method: "invitation", Email: address,
			})
		}, false},
	}
}
