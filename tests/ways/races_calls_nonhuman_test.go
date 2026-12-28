//go:build e2e

package ways

import (
	"maps"
	"strings"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/pkg/jwt"
)

// raceDanas is a person with a passkey and a non-human identity of their own.
func raceDanas(w *World) (*Device, *NonHuman) {
	w.T.Helper()
	d := raceDana(w)
	d.MakePasskey("Laptop")
	return d, d.AddNonHuman("Import")
}

// raceAsserts signs something as a non-human identity with its newest key.
func raceAsserts(n *NonHuman, change func(*jwt.NonHumanIdentityAssertion)) string {
	n.w.T.Helper()
	id, err := jwt.NewNonHumanIdentityJTI()
	if err != nil {
		n.w.T.Fatalf("making the id of an assertion: %v", err)
	}
	now, newest := n.w.Clock.Now(), n.keys[len(n.keys)-1]
	assertion := &jwt.NonHumanIdentityAssertion{
		Type: jwt.NonHumanIdentityAssertionType, KeyID: newest.ID, Issuer: n.ID, Subject: n.ID,
		Audience: jwt.NonHumanIdentityAudience(issuerURL, n.product.ID),
		IssuedAt: now.Unix(), ExpiresAt: now.Add(assertionLasts).Unix(), JWTID: id,
	}
	change(assertion)
	signed, err := jwt.SignNonHumanIdentityAssertion(assertion, newest.key)
	if err != nil {
		n.w.T.Fatalf("signing for %s: %v", n.Name, err)
	}
	n.w.secret("what a non-human identity signed", signed)
	return signed
}

// raceOwned is a call about a non-human identity that its owner makes, and that an admin of the product and the staff
// have a call of their own for, with the owner's request in it.
type raceOwned struct {
	raceCall
	// admins has the owner be an admin of the product, for what only one may do.
	admins bool
	// lets is the action the owner of a product may not take on the console unless the host lets them.
	lets  string
	inner func(d *Device, n *NonHuman) proto.Message
}

// raceOwnedCalls are those calls, by the name of the owner's.
func raceOwnedCalls() map[string]raceOwned {
	return map[string]raceOwned{
		"CreateNonHumanIdentity": {
			raceCall: raceCall{again: racePromised, other: func(m proto.Message) {
				m.(*pb.CreateNonHumanIdentityRequest).Name = "Reports"
			}},
			inner: func(d *Device, _ *NonHuman) proto.Message {
				return &pb.CreateNonHumanIdentityRequest{
					Name: "Backup", OwnerUserId: d.Person.ID, ClientRequestId: randomHex(16),
				}
			},
		},
		"UpdateNonHumanIdentity": {inner: func(_ *Device, n *NonHuman) proto.Message {
			return &pb.UpdateNonHumanIdentityRequest{NonHumanIdentityId: n.ID, Name: "Reports"}
		}},
		"DeactivateNonHumanIdentity": {inner: func(_ *Device, n *NonHuman) proto.Message {
			return &pb.DeactivateNonHumanIdentityRequest{NonHumanIdentityId: n.ID, Reason: "Its server is gone."}
		}},
		"ReactivateNonHumanIdentity": {inner: func(d *Device, n *NonHuman) proto.Message {
			Do(d.w, d.DeactivateNonHumanIdentity, &pb.DeactivateNonHumanIdentityRequest{NonHumanIdentityId: n.ID})
			return &pb.ReactivateNonHumanIdentityRequest{NonHumanIdentityId: n.ID}
		}},
		"DeleteNonHumanIdentity": {lets: "delete", inner: func(_ *Device, n *NonHuman) proto.Message {
			return &pb.DeleteNonHumanIdentityRequest{NonHumanIdentityId: n.ID}
		}},
		"TransferNonHumanIdentity": {inner: func(d *Device, n *NonHuman) proto.Message {
			eve := d.w.Person("eve@example.net").SignUp()
			return &pb.TransferNonHumanIdentityRequest{NonHumanIdentityId: n.ID, NewOwnerUserId: eve.Person.ID}
		}},
		"AddNonHumanIdentityKey": {
			raceCall: raceCall{again: racePromised},
			inner: func(_ *Device, n *NonHuman) proto.Message {
				_, asks := n.newKey()
				return asks
			},
		},
		"RevokeNonHumanIdentityKey": {
			raceCall: raceCall{again: racePromised},
			inner: func(_ *Device, n *NonHuman) proto.Message {
				return &pb.RevokeNonHumanIdentityKeyRequest{
					NonHumanIdentityId: n.ID, KeyId: n.keys[0].ID,
					Reason: pb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_REVOKED,
				}
			},
		},
		"RevokeNonHumanIdentitySessions": {
			raceCall: raceCall{differs: []string{"revoked"}},
			inner: func(_ *Device, n *NonHuman) proto.Message {
				n.SignIn()
				return &pb.RevokeNonHumanIdentitySessionsRequest{NonHumanIdentityId: n.ID}
			},
		},
		"SetNonHumanIdentityRole": {
			raceCall: raceCall{needs: []Option{Set("non_human_identities.allow_admin_roles", true)}},
			admins:   true,
			inner: func(_ *Device, n *NonHuman) proto.Message {
				return &pb.SetNonHumanIdentityRoleRequest{NonHumanIdentityId: n.ID, Role: identity.RoleAdmin}
			},
		},
		"SetNonHumanIdentityAllowedNetworks": {inner: func(_ *Device, n *NonHuman) proto.Message {
			return &pb.SetNonHumanIdentityAllowedNetworksRequest{NonHumanIdentityId: n.ID, AllowedNetworks: []string{"192.0.2.0/24"}}
		}},
		"SuspendNonHumanIdentities": {
			raceCall: raceCall{differs: []string{"non_human_identity_ids"}},
			inner: func(d *Device, _ *NonHuman) proto.Message {
				return &pb.SuspendNonHumanIdentitiesRequest{
					Scope:  &pb.SuspendNonHumanIdentitiesRequest_OwnerUserId{OwnerUserId: d.Person.ID},
					Reason: "A key was found in the open.",
				}
			},
		},
	}
}

// raceOnConsole sends as the owner of the product, from the host's console.
func raceOnConsole(w *World, req proto.Message) raceSend {
	return raceSend{req: req, who: func() Client { return w.Product.signedInOwner().Client }}
}

// raceConsoleSets has the staff say what the owners of products may do on the console.
func raceConsoleSets(w *World, values ...Setting) {
	w.T.Helper()
	console := w.hosting().consoles()
	w.hosting().configure(w.Staffed(), console, values...)
}

// raceByStaff sends as somebody of the host's staff.
func raceByStaff(w *World, req proto.Message) raceSend { return raceSend{req: req, who: w.Staffed} }

// raceEmpty is the request of a call by its name, with nothing in it.
func raceEmpty(w *World, call string) protoreflect.Message {
	w.T.Helper()
	kind, err := protoregistry.GlobalTypes.FindMessageByName(protoreflect.FullName("identity.v1." + call + "Request"))
	if err != nil {
		w.T.Fatalf("there is no request for %s: %v", call, err)
	}
	return kind.New()
}

// raceFor puts an owner's request into the one that an admin or the staff send for a project.
func raceFor(p *Product, call string, inner proto.Message) proto.Message {
	p.w.T.Helper()
	outer := raceEmpty(p.w, call)
	fields := outer.Descriptor().Fields()
	project, request := fields.ByName("project_id"), fields.ByName("request")
	if project == nil || request == nil || request.Message() != inner.ProtoReflect().Descriptor() {
		p.w.T.Fatalf("%s does not take the request of the owner's own call", call)
	}
	outer.Set(project, protoreflect.ValueOfString(p.ID))
	outer.Set(request, protoreflect.ValueOfMessage(inner.ProtoReflect()))
	return outer.Interface()
}

// raceNonHumanCalls are the calls about identities that no person is.
func raceNonHumanCalls() map[string]raceCall {
	calls := map[string]raceCall{}
	for name, owned := range raceOwnedCalls() {
		scene := func(w *World) (*Device, proto.Message) {
			var d *Device
			var n *NonHuman
			if owned.admins {
				d = w.Product.Staff("admin")
				d.MakePasskey("Laptop")
				n = d.AddNonHuman("Import")
			} else {
				d, n = raceDanas(w)
			}
			return d, owned.inner(d, n)
		}
		own, byAdmin, byStaff := owned.raceCall, owned.raceCall, owned.raceCall
		own.ready = func(w *World) raceSend {
			d, asks := scene(w)
			return raceFrom(d, asks)
		}
		admins, staffs := strings.Replace(name, "NonHuman", "ProjectNonHuman", 1), "Admin"+name
		byAdmin.ready = func(w *World) raceSend {
			_, asks := scene(w)
			if owned.lets != "" {
				raceConsoleSets(w, Setting{"console.owner_non_human_identity_actions", []string{owned.lets}})
			}
			return raceOnConsole(w, raceFor(w.Product, admins, asks))
		}
		byStaff.ready = func(w *World) raceSend {
			_, asks := scene(w)
			return raceByStaff(w, raceFor(w.Product, staffs, asks))
		}
		calls[name], calls[admins], calls[staffs] = own, byAdmin, byStaff
	}
	maps.Copy(calls, raceNonHumanOnly())
	return calls
}

// raceOffered is a non-human identity that Dana offers to Eve.
func raceOffered(w *World) (dana, eve *Device, n *NonHuman) {
	w.T.Helper()
	dana, n = raceDanas(w)
	eve = w.Person("eve@example.net").SignUp()
	eve.MakePasskey("Laptop")
	Do(w, dana.TransferNonHumanIdentity, &pb.TransferNonHumanIdentityRequest{
		NonHumanIdentityId: n.ID, NewOwnerUserId: eve.Person.ID,
	})
	return dana, eve, n
}

// raceNonHumanOnly are the calls that only an owner, or the identity itself, can make.
func raceNonHumanOnly() map[string]raceCall {
	return map[string]raceCall{
		"AcceptNonHumanIdentityTransfer": {ready: func(w *World) raceSend {
			_, eve, n := raceOffered(w)
			return raceFrom(eve, &pb.AcceptNonHumanIdentityTransferRequest{NonHumanIdentityId: n.ID})
		}},
		"DeclineNonHumanIdentityTransfer": {ready: func(w *World) raceSend {
			_, eve, n := raceOffered(w)
			return raceFrom(eve, &pb.DeclineNonHumanIdentityTransferRequest{NonHumanIdentityId: n.ID})
		}},
		"CancelNonHumanIdentityTransfer": {ready: func(w *World) raceSend {
			dana, _, n := raceOffered(w)
			return raceFrom(dana, &pb.CancelNonHumanIdentityTransferRequest{NonHumanIdentityId: n.ID})
		}},
		"AdminAddNonHumanIdentityTenantMember": {ready: func(w *World) raceSend {
			c := raceAcme(w)
			n := c.Founder.AddNonHuman("Import")
			return raceByStaff(w, raceFor(w.Product, "AdminAddNonHumanIdentityTenantMember",
				&pb.AddNonHumanIdentityTenantMemberRequest{TenantId: c.ID, NonHumanIdentityId: n.ID}))
		}},
		"SignInNonHumanIdentity": {ready: func(w *World) raceSend {
			_, n := raceDanas(w)
			return raceAs(w.Product.Client, &pb.SignInNonHumanIdentityRequest{Assertion: n.asserts(nil)})
		}},
		"RenewNonHumanIdentitySession": {ready: func(w *World) raceSend {
			_, n := raceDanas(w)
			in := Do(w, w.Product.SignInNonHumanIdentity, &pb.SignInNonHumanIdentityRequest{Assertion: n.asserts(nil)})
			w.secret("the token of a non-human identity", in.GetToken().GetAccessToken())
			return raceAs(w.Product.Client, &pb.RenewNonHumanIdentitySessionRequest{
				Assertion: raceAsserts(n, func(a *jwt.NonHumanIdentityAssertion) { a.SessionID = in.GetToken().GetSessionId() }),
			})
		}},
		"RotateNonHumanIdentityKey": {ready: func(w *World) raceSend {
			_, n := raceDanas(w)
			_, next := n.newKey()
			return raceAs(w.Product.Client, &pb.RotateNonHumanIdentityKeyRequest{
				Assertion: raceAsserts(n, func(a *jwt.NonHumanIdentityAssertion) {
					a.Type = jwt.NonHumanIdentityRotationType
					a.NewKey = &jwt.NonHumanIdentityNewKey{
						Name: next.GetName(), Algorithm: jwt.NonHumanIdentityAlgES256, PublicKey: next.GetPublicKey(),
					}
				}),
			})
		}},
	}
}
