//go:build e2e

package ways

import (
	"slices"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// racePolicy is the notice a parent was shown.
const racePolicy = "2031-03"

// raceDana makes the person whose account the calls below are about.
func raceDana(w *World) *Device {
	w.T.Helper()
	return w.Person("dana@example.net").SignUp()
}

// raceOwn is a call somebody makes for their own account.
func raceOwn(req func(d *Device) proto.Message) func(w *World) raceSend {
	return func(w *World) raceSend {
		d := raceDana(w)
		return raceFrom(d, req(d))
	}
}

// raceTakesAway is a call that takes the newest key of one kind from its caller's own account. From then on they prove
// who they are by what they have left.
func raceTakesAway[K Key](req func(d *Device) proto.Message) func(w *World) raceSend {
	return func(w *World) raceSend {
		d := raceDana(w)
		made := req(d)
		d.Recently()
		loses[K](d.Person)
		return raceFrom(d, made)
	}
}

// raceLast is a call that somebody makes for their own account, and that ends the session it is made with.
func raceLast(req func(d *Device) proto.Message) func(w *World) raceSend {
	return func(w *World) raceSend {
		d := raceDana(w)
		made := req(d)
		d.Recently()
		return raceAs(d.Client, made)
	}
}

// raceNobodys is a call that anybody makes who has no account yet.
func raceNobodys(req func(w *World) proto.Message) func(w *World) raceSend {
	return func(w *World) raceSend { return raceAs(w.Product.Client, req(w)) }
}

// raceSigned answers what a passkey is asked outside a sign-in, as the browser would.
func raceSigned(w *World, k *Passkey, options string) string {
	w.T.Helper()
	answer := &pb.FinishProofRequest{}
	k.Answer(w, &pb.StartProofResponse{Ask: &pb.StartProofResponse_PasskeyOptionsJson{PasskeyOptionsJson: options}}, answer)
	return answer.GetPasskeyJson()
}

// raceSecondAddress gives an account a second address, and returns its id.
func raceSecondAddress(d *Device) string {
	d.w.T.Helper()
	d.Person.NowReads("dana@example.com")
	return d.Add(d.Person.Code("dana@example.com")).GetId()
}

// raceMailedToken asks for a new password, and returns what the link in the mail carries.
func raceMailedToken(d *Device, address string) string {
	d.w.T.Helper()
	Do(d.w, d.RequestPasswordReset, &pb.RequestPasswordResetRequest{Email: address})
	token := signInToken(d.w, signInLetter(d.w, address).Link(d.w))
	d.w.secret("the link for a new password", token)
	return token
}

// raceAccountCalls are the calls about somebody's own account and its sessions.
func raceAccountCalls() map[string]raceCall {
	return map[string]raceCall{
		"UpdateProfile": {ready: raceOwn(func(*Device) proto.Message { return &pb.UpdateProfileRequest{Name: "Dana"} })},
		"SetAccountMarket": {ready: raceOwn(func(*Device) proto.Message {
			return &pb.SetAccountMarketRequest{Market: "us"}
		})},
		"DeleteMyAccount": {ready: raceLast(func(*Device) proto.Message {
			return &pb.DeleteMyAccountRequest{Reason: "I made another."}
		})},
		"CancelAccountDeletion": {again: racePromised, ready: raceOwn(func(*Device) proto.Message {
			return &pb.CancelAccountDeletionRequest{}
		})},
		"ChangePassword": {ready: func(w *World) raceSend {
			d, old := raceDana(w), racePassword(w)
			d.SetPassword(old)
			d.Recently()
			return raceAs(d.Client, &pb.ChangePasswordRequest{CurrentPassword: old, NewPassword: racePassword(w)})
		}},
		"Logout": {ready: func(w *World) raceSend {
			d := raceDana(w)
			return raceAs(d.Client, &pb.LogoutRequest{RefreshToken: d.Refresh})
		}},
		"RevokeSession": {ready: func(w *World) raceSend {
			d := raceDana(w)
			phone := d.Person.Device("Phone")
			w.Pass(time.Minute)
			phone.SignIn(d.Person.Code("dana@example.net"))
			all := Do(w, phone.ListMySessions, &pb.ListMySessionsRequest{}).GetSessions()
			on := slices.IndexFunc(all, func(one *pb.Session) bool { return one.GetCurrent() })
			if on < 0 {
				w.T.Fatal("a session does not list itself")
			}
			return raceFrom(d, &pb.RevokeSessionRequest{SessionId: all[on].GetSessionId()})
		}},
		"RevokeAllSessions": {differs: []string{"revoked_count"}, ready: raceLast(func(d *Device) proto.Message {
			password := racePassword(d.w)
			d.SetPassword(password)
			return &pb.RevokeAllSessionsRequest{Password: password}
		})},
		"SignOutEverywhere": {differs: []string{"revoked_count"}, ready: raceLast(func(d *Device) proto.Message {
			password := racePassword(d.w)
			d.SetPassword(password)
			return &pb.SignOutEverywhereRequest{Password: password}
		})},
		"RefreshToken": {
			again: racePromised, differs: raceTokens, adds: raceSessions, late: refusal.RefreshTokenReplay,
			ready: func(w *World) raceSend {
				d := raceDana(w)
				return raceAs(d.Client, &pb.RefreshTokenRequest{RefreshToken: d.Refresh})
			},
			uses: func(w *World, sends raceSend, answer proto.Message) *Refusal {
				given := answer.(*pb.RefreshTokenResponse).GetRefreshToken()
				_, refused := Try(w, sends.who().RefreshToken, &pb.RefreshTokenRequest{RefreshToken: given})
				return refused
			},
		},
		"RequestPasswordReset": {again: raceAnew, ready: func(w *World) raceSend {
			return raceAs(raceDana(w).Client, &pb.RequestPasswordResetRequest{Email: "dana@example.net"})
		}},
		"ConfirmPasswordReset": {ready: func(w *World) raceSend {
			d := raceDana(w)
			return raceAs(d.Client, &pb.ConfirmPasswordResetRequest{
				Token: raceMailedToken(d, "dana@example.net"), NewPassword: racePassword(w),
			})
		}},
		"CompleteRequiredPasswordChange": {
			needs: []Option{Set("accounts.username_signup", "admin")}, differs: raceTokens, adds: raceSessions,
			ready: func(w *World) raceSend {
				made := Do(w, w.Product.Staff("admin").CreateUser, &pb.CreateUserRequest{Username: "dave", Name: "Dave"})
				w.secret("a password that is handed over", made.GetTemporaryPassword())
				d := w.Person("dave").Device("Laptop")
				asked := d.goes([]Key{Password{Name: "dave", Secret: made.GetTemporaryPassword()}})
				if asked.refused == nil {
					w.T.Fatal("a password that was handed over signed somebody in, who must set their own first")
				}
				ticket, ok := asked.refused.Detail.(*pb.PasswordChangeRequiredDetails)
				if !ok {
					w.T.Fatalf("a password that was handed over was answered with %v (%s) and no ticket to set another",
						asked.refused.Code, asked.refused.Reason)
				}
				w.secret("the ticket for a new password", ticket.GetCompletionToken())
				return raceAs(d.Client, &pb.CompleteRequiredPasswordChangeRequest{
					CompletionToken: ticket.GetCompletionToken(), NewPassword: racePassword(w),
				})
			},
		},
		"MergeAccounts": {needs: []Option{Set("ways.merge_accounts", true)}, ready: func(w *World) raceSend {
			d, other := raceDana(w), w.Person("dana@example.com")
			other.SignUp()
			w.Pass(time.Minute)
			return raceFrom(d, &pb.MergeAccountsRequest{ProofId: d.Shown(other.Code("dana@example.com"))})
		}},
		"AddIdentifier": {again: racePromised, ready: raceOwn(func(d *Device) proto.Message {
			d.Person.NowReads("dana@example.com")
			return &pb.AddIdentifierRequest{
				ProofId: d.Shown(d.Person.Code("dana@example.com")), Use: pb.IdentifierUse_IDENTIFIER_USE_SIGN_IN,
			}
		})},
		"UpdateIdentifier": {ready: raceOwn(func(d *Device) proto.Message {
			return &pb.UpdateIdentifierRequest{IdentifierId: raceSecondAddress(d), Main: proto.Bool(true)}
		})},
		"RemoveIdentifier": {ready: raceOwn(func(d *Device) proto.Message {
			return &pb.RemoveIdentifierRequest{IdentifierId: raceSecondAddress(d)}
		})},
		"CreateAppPassword": {
			again: raceAnew, needs: []Option{Set("ways.app_passwords", true)},
			ready: raceOwn(func(d *Device) proto.Message {
				d.w.Product.registered("https://mail.harbour.example")
				return &pb.CreateAppPasswordRequest{
					Name: "Mail", IdentifierId: d.Has("dana@example.net").GetId(), Resource: "https://mail.harbour.example",
				}
			}),
		},
		"RevokeAppPassword": {needs: []Option{Set("ways.app_passwords", true)}, ready: raceOwn(func(d *Device) proto.Message {
			mail := attackSignMailService(d.w.Product, "https://mail.harbour.example")
			return &pb.RevokeAppPasswordRequest{AppPasswordId: mail.makes(d, "dana@example.net").GetAppPassword().GetId()}
		})},
		"RequestAdminHelp": {again: raceAnew, ready: func(w *World) raceSend {
			return raceAs(raceDana(w).Client, &pb.RequestAdminHelpRequest{Email: "dana@example.net", Reason: "I lost my phone."})
		}},
		"DecideOIDCAuthorization": {
			differs: []string{"redirect_uri"}, ready: func(w *World) raceSend {
				c := raceAcme(w)
				asked, err := c.Founder.asksFor(c.Admin().AddApp("Wiki", pb.AppKind_APP_KIND_OIDC, ToEveryone("Reader")), "/")
				if err != nil {
					w.T.Fatalf("the question about an app did not come: %v", err)
				}
				asked.ready()
				return raceFrom(c.Founder, asked.decision(0, true))
			},
		},
		"BeginIdentityVerification": {
			again: raceAnew,
			needs: []Option{Host(func(c *identityserver.Config) { c.IDVProvider = "stub" }), Set("idv.source", "host_default")},
			ready: raceOwn(func(*Device) proto.Message { return &pb.BeginIdentityVerificationRequest{} }),
		},
	}
}

// raceProofCalls are the calls that prove something, and those that make another thing to prove with.
func raceProofCalls() map[string]raceCall {
	return map[string]raceCall{
		// A second code for one address within a minute is refused, so that nobody fills somebody's mailbox.
		"StartProof": {told: connect.CodeResourceExhausted, tomorrow: true, ready: func(w *World) raceSend {
			d := raceDana(w)
			w.Pass(time.Minute)
			return raceAs(d.Client, d.beginning(d.Person.Code("dana@example.net"), pb.ProofUse_PROOF_USE_SIGN_IN))
		}},
		"FinishProof": {
			again: racePromised, adds: raceSessions, late: refusal.ProofUsed,
			differs: []string{"signed_in.access_token", "signed_in.refresh_token"},
			ready: func(w *World) raceSend {
				d := raceDana(w)
				w.Pass(time.Minute)
				begun := d.Begin(d.Person.Code("dana@example.net"), pb.ProofUse_PROOF_USE_SIGN_IN)
				return raceAs(d.Client, begun.answering(nil))
			},
		},
		"BeginReauthentication": {again: raceAnew, ready: raceOwn(func(d *Device) proto.Message {
			d.MakePasskey("Laptop")
			return &pb.BeginReauthenticationRequest{Action: "account.pin.set", ResourceId: d.Person.ID}
		})},
		"VerifyReauthentication": {ready: raceOwn(func(d *Device) proto.Message {
			passkey := d.MakePasskey("Laptop")
			d.Recently() // A passkey counts what it signs, so what it signs for this call has to be the last.
			begun := Do(d.w, d.BeginReauthentication, &pb.BeginReauthenticationRequest{
				Action: "account.pin.set", ResourceId: d.Person.ID,
			})
			return &pb.VerifyReauthenticationRequest{
				ChallengeId: begun.GetChallengeId(), Action: "account.pin.set", ResourceId: d.Person.ID,
				CredentialJson: raceSigned(d.w, passkey, begun.GetOptionsJson()),
			}
		})},
		"BeginPasskeyEligibilityVerification": {again: raceAnew, ready: raceOwn(func(d *Device) proto.Message {
			d.MakePasskey("Laptop")
			return &pb.BeginPasskeyEligibilityVerificationRequest{CredentialId: attackedPasskeyID(d)}
		})},
		"CompletePasskeyEligibilityVerification": {ready: raceOwn(func(d *Device) proto.Message {
			passkey := d.MakePasskey("Laptop")
			d.Recently()
			id := attackedPasskeyID(d)
			begun := Do(d.w, d.BeginPasskeyEligibilityVerification, &pb.BeginPasskeyEligibilityVerificationRequest{CredentialId: id})
			return &pb.CompletePasskeyEligibilityVerificationRequest{
				CredentialId: id, ChallengeId: begun.GetChallengeId(),
				CredentialJson: raceSigned(d.w, passkey, begun.GetOptionsJson()),
			}
		})},
		"BeginPasskeyRegistration": {again: raceAnew, ready: raceOwn(func(*Device) proto.Message {
			return &pb.BeginPasskeyRegistrationRequest{DeviceName: "Laptop"}
		})},
		"CompletePasskeyRegistration": {
			differs: raceTokens, ready: raceOwn(func(d *Device) proto.Message {
				begun := Do(d.w, d.BeginPasskeyRegistration, &pb.BeginPasskeyRegistrationRequest{DeviceName: "Laptop"})
				_, credential := newPasskey(d.w, begun.GetOptionsJson())
				return &pb.CompletePasskeyRegistrationRequest{
					ChallengeId: begun.GetChallengeId(), CredentialJson: credential, DeviceName: "Laptop",
				}
			}),
		},
		"DeletePasskey": {ready: raceTakesAway[*Passkey](func(d *Device) proto.Message {
			d.MakePasskey("Laptop")
			return &pb.DeletePasskeyRequest{CredentialId: attackedPasskeyID(d)}
		})},
		"BeginTotpSetup": {again: raceAnew, ready: raceOwn(func(*Device) proto.Message { return &pb.BeginTotpSetupRequest{} })},
		"VerifyTotpSetup": {ready: raceOwn(func(d *Device) proto.Message {
			begun := Do(d.w, d.BeginTotpSetup, &pb.BeginTotpSetupRequest{})
			for _, code := range begun.GetRecoveryCodes() {
				d.w.secret("a recovery code", code)
			}
			return &pb.VerifyTotpSetupRequest{Code: d.scans(begun.GetQrCodeUri()).Now()}
		})},
		"DisableTotp": {ready: raceTakesAway[*Authenticator](func(d *Device) proto.Message {
			password := racePassword(d.w)
			d.SetPassword(password)
			d.MakeAuthenticator()
			return &pb.DisableTotpRequest{Password: password}
		})},
		"RegenerateRecoveryCodes": {again: raceAnew, ready: raceOwn(func(d *Device) proto.Message {
			password := racePassword(d.w)
			d.SetPassword(password)
			d.MakeAuthenticator()
			return &pb.RegenerateRecoveryCodesRequest{Password: password}
		})},
		"InitiateQrLogin": {again: raceAnew, ready: raceNobodys(func(*World) proto.Message {
			return &pb.InitiateQrLoginRequest{DeviceInfo: "A television"}
		})},
		"ApproveQrLogin": {ready: raceOwn(func(d *Device) proto.Message {
			shown := attackSignShows(d.Person.Device("Television"), "A television")
			return shown.approval(shown.asked.GetNumber())
		})},
		"PollQrLogin": {
			// The second is told that the request was used, and gets nothing that opens anything.
			differs: []string{"status", "user", "access_token", "refresh_token", "expires_in", "opens"}, ready: func(w *World) raceSend {
				d := raceDana(w)
				television := d.Person.Device("Television")
				shown := attackSignShows(television, "A television")
				Do(w, d.ApproveQrLogin, shown.approval(shown.asked.GetNumber()))
				return raceAs(television.Client, shown.poll())
			},
		},
	}
}

// raceArrivalCalls are the calls that make an account, or finish making one.
func raceArrivalCalls() map[string]raceCall {
	anonymous := Set("anonymous.enabled", true)
	withPasskey := Host(func(c *identityserver.Config) { c.PasskeySignupEnabled = true })
	return map[string]raceCall{
		// A day later the same words ask for another letter to an address that nobody proved.
		"PasswordSignup": {
			tomorrow: true, differs: append([]string{"user"}, raceTokens...), adds: append([]string{"proof_attempts"}, raceSessions...),
			ready: raceNobodys(func(w *World) proto.Message {
				w.Person("dana@example.net")
				return &pb.PasswordSignupRequest{Email: "dana@example.net", Password: racePassword(w)}
			}),
		},
		"UsernameSignup": {
			needs: []Option{Set("accounts.username_signup", "self")}, differs: raceTokens,
			ready: raceNobodys(func(w *World) proto.Message {
				return &pb.UsernameSignupRequest{Username: "dana", Password: racePassword(w), Name: "Dana"}
			}),
		},
		"SignInAnonymously": {again: raceAnew, needs: []Option{anonymous}, ready: raceNobodys(func(*World) proto.Message {
			return &pb.SignInAnonymouslyRequest{}
		})},
		"UpgradeAnonymousAccount": {needs: []Option{anonymous}, differs: raceTokens, adds: raceSessions,
			ready: func(w *World) raceSend {
				dana := w.Person("dana@example.net")
				d := dana.Device("Phone")
				in := Do(w, d.SignInAnonymously, &pb.SignInAnonymouslyRequest{})
				d.holds(in.GetAccessToken(), in.GetRefreshToken())
				return raceAs(d.Client, &pb.UpgradeAnonymousAccountRequest{
					Credential: &pb.UpgradeAnonymousAccountRequest_ProofId{ProofId: d.Shown(dana.Code("dana@example.net"))},
				})
			}},
		"BeginPasskeySignup": {
			told: connect.CodeResourceExhausted, tomorrow: true, needs: []Option{withPasskey},
			ready: raceNobodys(func(w *World) proto.Message {
				w.Person("dana@example.net")
				return &pb.BeginPasskeySignupRequest{Email: "dana@example.net", DeviceName: "Laptop"}
			}),
		},
		"CompletePasskeySignup": {needs: []Option{withPasskey}, differs: raceTokens, adds: raceSessions,
			ready: raceNobodys(func(w *World) proto.Message {
				w.Person("dana@example.net")
				begun := Do(w, w.Product.BeginPasskeySignup, &pb.BeginPasskeySignupRequest{
					Email: "dana@example.net", DeviceName: "Laptop",
				})
				_, credential := newPasskey(w, begun.GetOptionsJson())
				return &pb.CompletePasskeySignupRequest{
					ChallengeId: begun.GetChallengeId(), CredentialJson: credential, Email: "dana@example.net",
					DeviceName: "Laptop", OtpCode: signInLetter(w, "dana@example.net").Code(w),
				}
			})},
		"SubmitDateOfBirth": {
			needs: []Option{
				Host(func(c *identityserver.Config) { c.AgeGateEnabled = true }), Set("age_gate.require_dob", true),
			},
			differs: raceTokens, adds: raceSessions,
			ready: func(w *World) raceSend {
				dana := w.Person("dana@example.net")
				d := dana.Device("Laptop")
				_, refused := d.Begin(dana.Code("dana@example.net"), pb.ProofUse_PROOF_USE_SIGN_IN).Try(MakingAnAccount)
				if refused == nil || refused.Reason != refusal.DOBRequired {
					w.T.Fatalf("a new account was to be asked for a date of birth, and was answered with %+v", refused)
				}
				asked, ok := refused.Detail.(*pb.DOBRequiredDetails)
				if !ok {
					w.T.Fatal("the question when somebody was born came with no ticket to answer it")
				}
				w.secret("the ticket for a date of birth", asked.GetCompletionToken())
				born := w.Clock.Now().AddDate(-30, 0, 0).UnixMilli()
				return raceAs(d.Client, &pb.SubmitDateOfBirthRequest{CompletionToken: asked.GetCompletionToken(), DateOfBirthMs: born})
			},
		},
		"AcceptInvitation": {differs: raceTokens, adds: raceSessions, ready: func(w *World) raceSend {
			d := w.Person("carol@example.net").Device("Laptop")
			Do(w, w.Product.Staff("admin").InviteUser, &pb.InviteUserRequest{Email: "carol@example.net", Name: "Carol"})
			token := signInToken(w, signInLetter(w, "carol@example.net").Link(w))
			w.secret("the link of an invitation", token)
			return raceAs(d.Client, &pb.AcceptInvitationRequest{InvitationToken: token, Password: racePassword(w), Name: "Carol"})
		}},
		"CreateAssuranceChallenge": {
			again: raceAnew, needs: []Option{Host(func(c *identityserver.Config) {
				c.AssuranceEnabled = true
				c.AssuranceEnforcePasswordSignup, c.AssuranceEnforcePasswordLogin, c.AssuranceEnforcePasswordReset = false, false, false
				c.AssuranceEnforceEmailLoginCode, c.AssuranceEnforceMagicLink, c.AssuranceEnforcePasskeySignup = false, false, false
				c.AssuranceIOSTeamID, c.AssuranceIOSBundleID = "TEAM123456", "com.example.app"
				c.AssuranceIOSEnv, c.AssuranceChallengeTTLSeconds = "development", 300
			})},
			ready: raceNobodys(func(*World) proto.Message { return &pb.CreateAssuranceChallengeRequest{Platform: "ios"} }),
		},
	}
}

// raceFamily is a product where a child has an account that a parent answers for.
func raceFamily() []Option {
	return []Option{
		Host(func(c *identityserver.Config) { c.AgeGateEnabled = true }),
		Set("ways.default_rule", map[string]any{
			"members":  map[string]any{"ways": []string{identity.WayPasskey}},
			"children": map[string]any{"ways": []string{identity.WayPassword, identity.WayPasskey}},
		}),
	}
}

// raceOfChild is a call that a parent makes about the account of a child.
func raceOfChild(req func(pat *productFamily, robin *Device) proto.Message) raceCall {
	return raceCall{needs: raceFamily(), ready: func(w *World) raceSend {
		pat := productParent(w, "pat@example.com")
		return raceFrom(pat.Founder, req(pat, pat.child("robin")))
	}}
}

// repeated says what becomes of the call when it is sent again.
func (c raceCall) repeated(again raceRepeat) raceCall {
	c.again = again
	return c
}

// raceOfWait is a call that sends a mail, and that whoever repeats it at once is told to wait for.
func raceOfWait(c raceCall) raceCall {
	c.told, c.tomorrow = connect.CodeResourceExhausted, true
	return c
}

// raceGran is another adult who is asked to look after a child.
const raceGran = "gran@example.net"

// raceAsksGran invites her.
func raceAsksGran(pat *productFamily, robin *Device) *pb.InviteGuardianRequest {
	return &pb.InviteGuardianRequest{ChildUserId: robin.Person.ID, Email: raceGran, StepUpPassword: pat.secret}
}

// raceInvitedGran has her asked, and returns what she says yes with.
func raceInvitedGran(pat *productFamily, robin *Device) (*Device, *pb.AcceptGuardianInvitationRequest) {
	w := pat.w
	w.T.Helper()
	gran := w.Person(raceGran).SignUp()
	secret := racePassword(w)
	gran.SetPassword(secret)
	gran.MakePasskey("Phone") // Whoever answers for a child shows who they are by more than an address.
	w.Settle()                // The letter about her password is not the newest any more, once she is invited.
	Do(w, pat.Founder.InviteGuardian, raceAsksGran(pat, robin))
	return gran, &pb.AcceptGuardianInvitationRequest{
		Token: signInToken(w, signInLetter(w, raceGran).Link(w)), PolicyVersion: racePolicy, StepUpPassword: secret,
	}
}

// raceFamilyCalls are the calls of a parent.
func raceFamilyCalls() map[string]raceCall {
	return map[string]raceCall{
		"CreateManagedChildAccount": {
			again: racePromised, needs: raceFamily(), differs: []string{"enrolment_token"},
			// A repeat hands out a new token for the same child, and the family can read that it did.
			adds: []string{"audit_events"},
			ready: func(w *World) raceSend {
				pat := productParent(w, "pat@example.com")
				asks := pat.asks("wren")
				asks.Password = racePassword(w)
				return raceIn(pat.Company, asks)
			},
			other: func(m proto.Message) { m.(*pb.CreateManagedChildAccountRequest).DisplayName = "The eldest" },
		},
		"SetManagedChildPassword": raceOfChild(func(pat *productFamily, robin *Device) proto.Message {
			return &pb.SetManagedChildPasswordRequest{
				ChildUserId: robin.Person.ID, NewPassword: racePassword(pat.w), StepUpPassword: pat.secret,
			}
		}),
		"SetManagedChildUsername": raceOfChild(func(pat *productFamily, robin *Device) proto.Message {
			return &pb.SetManagedChildUsernameRequest{ChildUserId: robin.Person.ID, Username: "robin2", StepUpPassword: pat.secret}
		}),
		"RevokeManagedChildSessions": raceOfChild(func(pat *productFamily, robin *Device) proto.Message {
			return &pb.RevokeManagedChildSessionsRequest{ChildUserId: robin.Person.ID, StepUpPassword: pat.secret}
		}),
		"DeactivateManagedChildAccount": raceOfChild(func(pat *productFamily, robin *Device) proto.Message {
			return &pb.DeactivateManagedChildAccountRequest{
				ChildUserId: robin.Person.ID, Reason: "Not before the holidays.", StepUpPassword: pat.secret,
			}
		}),
		"ReactivateManagedChildAccount": raceOfChild(func(pat *productFamily, robin *Device) proto.Message {
			Do(pat.w, pat.Founder.DeactivateManagedChildAccount, &pb.DeactivateManagedChildAccountRequest{
				ChildUserId: robin.Person.ID, StepUpPassword: pat.secret,
			})
			return &pb.ReactivateManagedChildAccountRequest{ChildUserId: robin.Person.ID, StepUpPassword: pat.secret}
		}),
		"DeleteManagedChildAccount": raceOfChild(func(pat *productFamily, robin *Device) proto.Message {
			return &pb.DeleteManagedChildAccountRequest{ChildUserId: robin.Person.ID, StepUpPassword: pat.secret}
		}),
		"RevokeParentalConsent": raceOfChild(func(_ *productFamily, robin *Device) proto.Message {
			return &pb.RevokeParentalConsentRequest{ChildUserId: robin.Person.ID, Reason: "We changed our minds."}
		}),
		"ResetManagedChildPasskeys": raceOfChild(func(pat *productFamily, robin *Device) proto.Message {
			return &pb.ResetManagedChildPasskeysRequest{ChildUserId: robin.Person.ID, StepUpPassword: pat.secret}
		}).repeated(raceAnew),
		"InviteGuardian": raceOfWait(raceOfChild(func(pat *productFamily, robin *Device) proto.Message {
			return raceAsksGran(pat, robin)
		})),
		"CancelGuardianInvitation": raceOfChild(func(pat *productFamily, robin *Device) proto.Message {
			made := Do(pat.w, pat.Founder.InviteGuardian, raceAsksGran(pat, robin))
			return &pb.CancelGuardianInvitationRequest{ChildUserId: robin.Person.ID, InvitationId: made.GetInvitation().GetId()}
		}).repeated(racePromised),
		"AcceptGuardianInvitation": {needs: raceFamily(), ready: func(w *World) raceSend {
			pat := productParent(w, "pat@example.com")
			return raceFrom(raceInvitedGran(pat, pat.child("robin")))
		}},
		"RemoveGuardian": {needs: raceFamily(), ready: func(w *World) raceSend {
			pat := productParent(w, "pat@example.com")
			robin := pat.child("robin")
			// Whoever came first may take away who came after, so Gran comes later than Pat.
			w.Pass(time.Minute)
			gran, accepts := raceInvitedGran(pat, robin)
			Do(w, gran.AcceptGuardianInvitation, accepts)
			return raceFrom(pat.Founder, &pb.RemoveGuardianRequest{
				ChildUserId: robin.Person.ID, GuardianUserId: gran.Person.ID, StepUpPassword: pat.secret,
			})
		}},
		"GrantParentalConsent": {needs: raceFamily(), ready: func(w *World) raceSend {
			pat := productParent(w, "pat@example.com")
			robin := Do(w, w.Product.PasswordSignup, &pb.PasswordSignupRequest{
				Email: "robin@example.com", Password: racePassword(w), DateOfBirthMs: w.Clock.Now().AddDate(-9, 0, 0).UnixMilli(),
			})
			return raceFrom(pat.Founder, &pb.GrantParentalConsentRequest{
				ChildUserId: robin.GetUser().GetId(), PolicyVersion: racePolicy, StepUpPassword: pat.secret,
			})
		}},
	}
}
