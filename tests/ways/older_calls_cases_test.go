//go:build e2e

package ways

import (
	"slices"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/identity"
)

// Sentences of the calls from before that more than one of them says.
const (
	olderCallsOtherWay      = "Your organization does not allow this way of signing in. Open the product's sign-in page to go on."
	olderCallsNoProvider    = "this product has no sign-in with that provider"
	olderCallsLastWay       = "cannot remove the last sign-in credential"
	olderCallsNoSuchName    = "not found"
	olderCallsHasIt         = "already exists"
	olderCallsMostNames     = "The account has as many of these as it may have. Remove one first."
	olderCallsMailTaken     = "that address already belongs to an account"
	olderCallsWhichProvider = "provider is required"
	olderCallsNoReturn      = "redirect uri is required"
)

// olderCallsRow is one call from before: what its product needs, how it goes, and its stories.
type olderCallsRow struct {
	options []Option
	flow    olderCallsFlow
	cases   []olderCallsCase
}

// olderCallsRows are the calls from before, by name.
func olderCallsRows() map[string]olderCallsRow {
	return map[string]olderCallsRow{
		"RequestEmailLoginCode":    olderCallsRequestEmailLoginCode(),
		"VerifyEmailLoginCode":     olderCallsVerifyEmailLoginCode(),
		"PasswordLogin":            olderCallsPasswordLogin(),
		"VerifyTotp":               olderCallsVerifyTotp(),
		"BeginPasskeyLogin":        olderCallsBeginPasskeyLogin(),
		"CompletePasskeyLogin":     olderCallsCompletePasskeyLogin(),
		"BeginOAuthLogin":          olderCallsBeginOAuthLogin(),
		"OAuthLogin":               olderCallsOAuthLogin(),
		"NativeOAuthLogin":         olderCallsNativeOAuthLogin(),
		"RedeemOAuthCode":          olderCallsRedeemOAuthCode(),
		"SendEmailVerification":    olderCallsSendEmailVerification(),
		"VerifyEmail":              olderCallsVerifyEmail(),
		"RequestEmailChange":       olderCallsRequestEmailChange(),
		"ConfirmEmailChange":       olderCallsConfirmEmailChange(),
		"RequestPhoneVerification": olderCallsRequestPhoneVerification(),
		"VerifyPhoneCode":          olderCallsVerifyPhoneCode(),
		"RemovePhone":              olderCallsRemovePhone(),
		"RequestRecoveryEmail":     olderCallsRequestRecoveryEmail(),
		"VerifyRecoveryEmail":      olderCallsVerifyRecoveryEmail(),
		"RemoveRecoveryEmail":      olderCallsRemoveRecoveryEmail(),
		"ListRecoveryEmails":       olderCallsListRecoveryEmails(),
		"LinkIdentity":             olderCallsLinkIdentity(),
		"UnlinkIdentity":           olderCallsUnlinkIdentity(),
		"ListLinkedIdentities":     olderCallsListLinkedIdentities(),
	}
}

func olderCallsRequestEmailLoginCode() olderCallsRow {
	const blocked = "blocked.example"
	return olderCallsRow{
		options: []Option{Set("access.blocked_domains", []string{blocked})},
		flow:    olderCallsByCode(),
		cases: []olderCallsCase{
			olderCallsRight(),
			olderCallsAgain(),
			{story: "an address nobody has", does: func(s *olderCallsSide) *Refusal {
				s.comes(s.w.Person(s.address("new")), s.address("new"))
				return olderCallsGoes(s)
			}},
			{story: "no address", unlike: true, does: func(s *olderCallsSide) *Refusal {
				s.name, s.key = "", Typed{}
				return s.begins()
			}},
			{story: "an address the product takes nobody with", does: func(s *olderCallsSide) *Refusal {
				name := "own." + s.mark + "@" + blocked
				s.comes(s.w.Person(name), name)
				return s.begins()
			}},
			{
				story: "a company whose people sign in another way", said: olderCallsSaid{Code: connect.CodeFailedPrecondition, Says: olderCallsOtherWay},
				does: func(s *olderCallsSide) *Refusal {
					s.w.Provider(olderCallsGoogle)
					s.company().Admin().SetRule(func(r *pb.TenantRule) {
						r.AddressWays, r.AddressProviders = []pb.Way{pb.Way_WAY_PROVIDER}, []string{olderCallsGoogle}
					})
					name := "alice@" + s.domain()
					s.comes(s.w.Person(name), name)
					return s.begins()
				},
			},
		},
	}
}

func olderCallsVerifyEmailLoginCode() olderCallsRow {
	flow := olderCallsByCode()
	return olderCallsRow{flow: flow, cases: olderCallsStandard(flow,
		olderCallsTooMany(flow),
		olderCallsElsewhere(flow.wrong),
		olderCallsMixed(flow),
		olderCallsCase{story: "an address nobody has", does: func(s *olderCallsSide) *Refusal {
			s.comes(s.w.Person(s.address("new")), s.address("new"))
			return olderCallsGoes(s)
		}},
		olderCallsCase{
			story: "an address that was hers before its company came",
			said:  olderCallsSaid{Code: connect.CodePermissionDenied, Says: "account is not active"},
			does: func(s *olderCallsSide) *Refusal {
				name := "alice@" + s.domain()
				laptop := s.joins(name)
				laptop.MakePasskey("Her laptop") // Without a way of her own the address alone says whose account it is.
				alice := laptop.Person
				s.company()
				s.comes(alice, name)
				return olderCallsGoes(s)
			},
		},
		olderCallsCase{story: "a code that nobody asked for", said: flow.wrong, does: func(s *olderCallsSide) *Refusal {
			answer := &pb.FinishProofRequest{ProofId: identity.NewID()}
			Typed{Name: s.name, Code: "123456"}.Answer(s.w, nil, answer)
			return s.sends(answer)
		}},
		olderCallsCase{story: "an account with an authenticator", does: func(s *olderCallsSide) *Refusal {
			s.laptop.MakeAuthenticator()
			return olderCallsGoes(s)
		}},
		olderCallsBlank("an address", Client.VerifyEmailLoginCode, &pb.VerifyEmailLoginCodeRequest{Code: "123456"}, flow.wrong),
		olderCallsBlank("a code", Client.VerifyEmailLoginCode, &pb.VerifyEmailLoginCodeRequest{Email: "own@example.com"}, flow.wrong),
	)}
}

func olderCallsPasswordLogin() olderCallsRow {
	flow := olderCallsByPassword()
	return olderCallsRow{options: raceFamily(), flow: flow, cases: []olderCallsCase{
		olderCallsRight(),
		olderCallsWrong(flow),
		olderCallsTwice(),
		olderCallsTooMany(flow),
		olderCallsElsewhere(flow.wrong),
		{story: "an address nobody has", said: flow.wrong, does: func(s *olderCallsSide) *Refusal {
			s.name = s.address("new")
			s.key = Password{Name: s.name, Secret: s.secret}
			return olderCallsGoes(s)
		}},
		{story: "an account with an authenticator", does: func(s *olderCallsSide) *Refusal {
			s.laptop.MakeAuthenticator()
			return olderCallsGoes(s)
		}},
		{story: "a child", does: func(s *olderCallsSide) *Refusal {
			s.alice = s.child().Person
			s.app = s.alice.Device("Phone")
			s.key = Password{Name: s.alice.Names[0], Secret: childSecret}
			return olderCallsGoes(s)
		}},
		olderCallsBlank("a name", Client.PasswordLogin, &pb.PasswordLoginRequest{Password: "a"}, olderCallsUnfit("email or username is required")),
		olderCallsBlank("a password", Client.PasswordLogin, &pb.PasswordLoginRequest{Email: "own@example.com"}, olderCallsUnfit("password is required")),
	}}
}

func olderCallsVerifyTotp() olderCallsRow {
	flow := olderCallsBySecondStep()
	blank := olderCallsUnfit("login_challenge_id and code are required")
	return olderCallsRow{flow: flow, cases: olderCallsStandard(flow,
		olderCallsTooMany(flow),
		olderCallsUnasked(flow),
		olderCallsElsewhere(flow.wrong),
		olderCallsCase{story: "a recovery code", does: func(s *olderCallsSide) *Refusal {
			s.key = RecoveryCode(s.totp.Recovery[0])
			return olderCallsGoes(s)
		}},
		olderCallsBlank("a step", Client.VerifyTotp, &pb.VerifyTotpRequest{Code: "123456"}, blank),
		olderCallsBlank("a code", Client.VerifyTotp, &pb.VerifyTotpRequest{LoginChallengeId: identity.NewID()}, blank),
	)}
}

func olderCallsBeginPasskeyLogin() olderCallsRow {
	return olderCallsRow{flow: olderCallsByPasskey(), cases: []olderCallsCase{
		olderCallsRight(),
		{story: "an address nobody has", does: func(s *olderCallsSide) *Refusal {
			s.name = s.address("new")
			return s.begins()
		}},
		{story: "no address", does: func(s *olderCallsSide) *Refusal {
			s.name = ""
			return s.begins()
		}},
	}}
}

func olderCallsCompletePasskeyLogin() olderCallsRow {
	flow := olderCallsByPasskey()
	blank := olderCallsUnfit("challenge_id and credential_json are required")
	return olderCallsRow{flow: flow, cases: olderCallsStandard(flow,
		olderCallsUnasked(flow),
		olderCallsElsewhere(flow.wrong),
		olderCallsBlank("a challenge", Client.CompletePasskeyLogin, &pb.CompletePasskeyLoginRequest{CredentialJson: "{}"}, blank),
		olderCallsBlank("a signature", Client.CompletePasskeyLogin, &pb.CompletePasskeyLoginRequest{ChallengeId: identity.NewID()}, blank),
	)}
}

func olderCallsBeginOAuthLogin() olderCallsRow {
	return olderCallsRow{flow: olderCallsByProvider(), cases: []olderCallsCase{
		olderCallsRight(),
		{story: "a provider the product does not have", said: olderCallsUnfit(olderCallsNoProvider), does: func(s *olderCallsSide) *Refusal {
			s.key = olderCallsButton{provider: providerGitHub, back: signInPage}
			return s.begins()
		}},
		olderCallsBlank("a provider", Client.BeginOAuthLogin,
			&pb.BeginOAuthLoginRequest{RedirectUri: signInPage}, olderCallsUnfit(olderCallsWhichProvider)),
		olderCallsBlank("an address to come back to", Client.BeginOAuthLogin,
			&pb.BeginOAuthLoginRequest{Provider: olderCallsGoogle}, olderCallsUnfit(olderCallsNoReturn)),
	}}
}

func olderCallsOAuthLogin() olderCallsRow {
	flow := olderCallsByProvider()
	return olderCallsRow{flow: flow, cases: olderCallsStandard(flow,
		olderCallsNobodyAt(olderCallsAtPage),
		olderCallsUnasked(flow),
		olderCallsElsewhere(flow.wrong),
		olderCallsCase{story: "another provider than the one it was asked of", said: flow.wrong, does: olderCallsAlone(func(s *olderCallsSide) *Refusal {
			s.begun()
			answer := s.answer()
			s.started.Provider = providerGitHub
			return s.sends(answer)
		})},
		olderCallsCase{
			story: "an account with an authenticator", unlike: true,
			said: olderCallsSaid{Code: connect.CodeFailedPrecondition, Says: olderCallsOtherWay},
			does: func(s *olderCallsSide) *Refusal {
				s.laptop.MakeAuthenticator()
				return olderCallsGoes(s)
			},
		},
		olderCallsBlank("a provider", Client.OAuthLogin,
			&pb.OAuthLoginRequest{Code: "a", RedirectUri: signInPage}, olderCallsUnfit(olderCallsWhichProvider)),
		olderCallsBlank("a code", Client.OAuthLogin,
			&pb.OAuthLoginRequest{Provider: olderCallsGoogle, RedirectUri: signInPage}, olderCallsUnfit("code is required")),
		olderCallsBlank("the address it came back to", Client.OAuthLogin,
			&pb.OAuthLoginRequest{Provider: olderCallsGoogle, Code: "a"}, olderCallsUnfit(olderCallsNoReturn)),
	)}
}

func olderCallsNativeOAuthLogin() olderCallsRow {
	flow := olderCallsByKit()
	return olderCallsRow{
		options: []Option{Host(func(c *identityserver.Config) { c.NativeOAuthEnabled = true })},
		flow:    flow,
		cases: olderCallsStandard(flow,
			olderCallsNobodyAt(olderCallsAtKit),
			olderCallsElsewhere(olderCallsUnfit(olderCallsNoProvider)),
			olderCallsCase{story: "a token for another app", said: flow.wrong, does: func(s *olderCallsSide) *Refusal {
				s.key = &Again{Key: &olderCallsKit{at: s.at, account: s.at.Account(s.name), audience: "app.beta.example"}}
				return olderCallsGoes(s)
			}},
			olderCallsCase{
				story: "a provider that has no kit", said: olderCallsUnfit("this provider gives an app no token to sign in with"),
				does: func(s *olderCallsSide) *Refusal {
					s.w.Provider(providerGitHub)
					s.key = olderCallsButton{provider: providerGitHub}
					if refused := s.begins(); refused != nil {
						return refused
					}
					return s.sends(&pb.FinishProofRequest{Answer: &pb.FinishProofRequest_IdToken{IdToken: "a"}})
				},
			},
			olderCallsBlank("a token", Client.NativeOAuthLogin,
				&pb.NativeOAuthLoginRequest{Provider: olderCallsGoogle}, olderCallsUnfit("id_token is required")),
		),
	}
}

func olderCallsRedeemOAuthCode() olderCallsRow {
	flow := olderCallsByOwnPage()
	return olderCallsRow{flow: flow, cases: olderCallsStandard(flow,
		olderCallsNobodyAt(olderCallsAtOwnPage),
		olderCallsElsewhere(flow.wrong),
		olderCallsCase{story: "the right answer after one from an app that kept nothing", does: func(s *olderCallsSide) *Refusal {
			s.begun()
			answer := s.answer()
			if s.older && s.sends(olderCallsSpoiled(s.w, answer)) == nil {
				s.w.T.Fatal("a code was taken from an app that did not ask for it")
			}
			return s.sends(answer)
		}},
		olderCallsCase{story: "a code that nobody was given", said: flow.wrong, does: func(s *olderCallsSide) *Refusal {
			s.begun()
			answer := s.answer()
			answer.ProofId = identity.NewID()
			answer.GetRedirect().Code = signInWrong(answer.GetRedirect().GetCode())
			return s.sends(answer)
		}},
		olderCallsCase{
			story: "a verifier that is none",
			said:  olderCallsUnfit("code_verifier must be 43 to 128 letters, digits, hyphens, periods, underscores or tildes"),
			does: olderCallsAlone(func(s *olderCallsSide) *Refusal {
				s.begun()
				answer := s.answer()
				answer.GetRedirect().State = "too-short"
				return s.sends(answer)
			}),
		},
	)}
}

func olderCallsSendEmailVerification() olderCallsRow {
	return olderCallsRow{flow: olderCallsOfVerification(), cases: []olderCallsCase{
		olderCallsRight(),
		olderCallsAgain(),
		{story: "an address that is proved already", does: func(s *olderCallsSide) *Refusal {
			if refused := olderCallsGoes(s); refused != nil {
				return refused
			}
			s.passes(codeEvery)
			if s.older { // A newer app reads that the address is proved, and asks for nothing.
				return s.begins()
			}
			return nil
		}},
	}}
}

func olderCallsVerifyEmail() olderCallsRow {
	flow := olderCallsOfVerification()
	used := olderCallsUsed(flow)
	used.said, used.unlike = olderCallsSaid{}, true
	return olderCallsRow{flow: flow, cases: []olderCallsCase{
		olderCallsRight(), olderCallsWrong(flow), olderCallsOver(flow), used, olderCallsTwice(),
		olderCallsByOther(flow, func(s *olderCallsSide) *Device { return s.signsUpUnproved(s.address("other")) }),
		olderCallsBlank("a token", Client.VerifyEmail, &pb.VerifyEmailRequest{}, olderCallsUnfit("token is required")),
	}}
}

func olderCallsRequestEmailChange() olderCallsRow {
	return olderCallsRow{options: raceFamily(), flow: olderCallsOfChange(), cases: []olderCallsCase{
		olderCallsRight(),
		olderCallsAsksForTaken(),
		{
			story: "the address the account has", said: olderCallsUnfit("new email matches current email"),
			does: olderCallsAlone(func(s *olderCallsSide) *Refusal {
				_, refused := Try(s.w, s.app.RequestEmailChange, &pb.RequestEmailChangeRequest{
					NewEmail: s.address("own"), CurrentPassword: s.secret,
				})
				return refused
			}),
		},
		{story: "a wrong password", said: olderCallsUnauthenticated("invalid credentials"), does: olderCallsEither(
			func(s *olderCallsSide) *Refusal {
				s.secret = signInWrong(s.secret)
				return s.begins()
			},
			func(s *olderCallsSide) *Refusal {
				key := Password{Name: s.address("own"), Secret: signInWrong(s.secret)}
				answer := &pb.FinishProofRequest{Start: s.app.beginning(key, pb.ProofUse_PROOF_USE_SESSION)}
				key.Answer(s.w, nil, answer)
				_, refused := Try(s.w, s.app.FinishProof, answer)
				return refused
			},
		)},
		{
			story: "a child", said: olderCallsSaid{
				Code: connect.CodePermissionDenied,
				Says: "managed_account: this account is managed by its organization; ask one of its owners or admins",
			},
			does: olderCallsEither(
				func(s *olderCallsSide) *Refusal {
					_, refused := Try(s.w, s.child().RequestEmailChange, &pb.RequestEmailChangeRequest{
						NewEmail: s.name, CurrentPassword: childSecret,
					})
					return refused
				},
				func(s *olderCallsSide) *Refusal {
					s.child()
					return olderCallsNothing()
				},
			),
		},
		olderCallsBlank("a new address", Client.RequestEmailChange, &pb.RequestEmailChangeRequest{CurrentPassword: "a"},
			olderCallsUnfit("new email is required")),
		olderCallsBlank("the password", Client.RequestEmailChange, &pb.RequestEmailChangeRequest{NewEmail: "new@example.com"},
			olderCallsUnfit("current password is required")),
	}}
}

func olderCallsConfirmEmailChange() olderCallsRow {
	flow := olderCallsOfChange()
	onlyOne := Set("ways.max_emails", 1) // An account that may have one address changes it all the same.
	return olderCallsRow{options: []Option{onlyOne}, flow: flow, cases: olderCallsStandard(flow,
		olderCallsByOther(flow, olderCallsCarol),
		olderCallsTaken(olderCallsHasIt, olderCallsJoins),
		olderCallsBlank("a token", Client.ConfirmEmailChange, &pb.ConfirmEmailChangeRequest{}, olderCallsUnfit("token is required")),
	)}
}

func olderCallsRequestPhoneVerification() olderCallsRow {
	return olderCallsRow{options: raceFamily(), flow: olderCallsOfNumber(), cases: []olderCallsCase{
		olderCallsRight(),
		olderCallsAsksForTaken(),
		{
			story: "the number the account has", said: olderCallsSaid{Code: connect.CodeAlreadyExists, Says: "phone number is already verified"},
			does: func(s *olderCallsSide) *Refusal {
				s.getsNumber(olderCallsNew)
				s.passes(codeEvery)
				if !s.older {
					return olderCallsNothing()
				}
				return s.begins()
			},
		},
		{
			story: "a child", said: olderCallsSaid{Code: connect.CodePermissionDenied, Says: "A child's phone number is not asked for."},
			does: func(s *olderCallsSide) *Refusal {
				s.app = s.child()
				return s.begins()
			},
		},
	}}
}

func olderCallsVerifyPhoneCode() olderCallsRow {
	const limit = "ways.max_phones"
	flow := olderCallsOfNumber()
	return olderCallsRow{options: []Option{Set(limit, 1)}, flow: flow, cases: olderCallsStandard(flow,
		olderCallsTooMany(flow),
		olderCallsByOther(flow, olderCallsCarol),
		olderCallsTaken("phone_number_taken: that phone number belongs to another account", olderCallsJoins),
		olderCallsCase{story: "a number in the place of another", does: func(s *olderCallsSide) *Refusal {
			s.old = s.getsNumber(olderCallsOwn)
			return olderCallsGoes(s)
		}},
		olderCallsTooManyNames(olderCallsMostNames, func(s *olderCallsSide) {
			s.w.Product.SetSetting(limit, 2)
			s.old = s.getsNumber(olderCallsOwn)
			s.getsNumber(olderCallsMore)
			s.w.Product.SetSetting(limit, 1) // So there are too many also when one goes.
		}),
		olderCallsBlank("a number", Client.VerifyPhoneCode, &pb.VerifyPhoneCodeRequest{Code: "123456"}, olderCallsUnfit("phone number is required")),
		olderCallsBlank("a code", Client.VerifyPhoneCode, &pb.VerifyPhoneCodeRequest{PhoneNumber: "+447700900123"}, olderCallsUnfit("code is required")),
	)}
}

// olderCallsRemovesPhone takes the number off as an app from before does, which has one at most.
func olderCallsRemovesPhone(s *olderCallsSide) *Refusal {
	_, refused := Try(s.w, s.app.RemovePhone, &pb.RemovePhoneRequest{})
	return refused
}

func olderCallsRemovePhone() olderCallsRow {
	return olderCallsRow{flow: olderCallsSignedIn(), cases: []olderCallsCase{
		{story: "the number of the account", does: func(s *olderCallsSide) *Refusal {
			number := s.getsNumber(olderCallsOwn)
			if s.older {
				return olderCallsRemovesPhone(s)
			}
			return s.drops(number)
		}},
		{story: "an account without a number", unlike: true, does: olderCallsEither(
			olderCallsRemovesPhone, func(s *olderCallsSide) *Refusal { return s.drops(identity.NewID()) },
		)},
		{
			story: "the last way in", said: olderCallsSaid{Code: connect.CodeFailedPrecondition, Says: olderCallsLastWay},
			does: func(s *olderCallsSide) *Refusal {
				number := s.number(olderCallsOwn)
				s.app = s.joins(number)
				if s.older {
					return olderCallsRemovesPhone(s)
				}
				return s.drops(s.app.Has(number).GetId())
			},
		},
	}}
}

// olderCallsRecovers is a product where an address may get an account back.
func olderCallsRecovers() Option { return Set("recovery_emails.enabled", true) }

func olderCallsRequestRecoveryEmail() olderCallsRow {
	return olderCallsRow{options: []Option{olderCallsRecovers()}, flow: olderCallsOfRecovery(), cases: []olderCallsCase{
		olderCallsRight(),
		olderCallsAsksForTaken(),
		{
			story: "the address the account has", said: olderCallsSaid{Code: connect.CodeAlreadyExists, Says: olderCallsMailTaken},
			does: olderCallsAlone(func(s *olderCallsSide) *Refusal {
				_, refused := Try(s.w, s.app.RequestRecoveryEmail, &pb.RequestRecoveryEmailRequest{Email: s.address("own")})
				return refused
			}),
		},
	}}
}

func olderCallsVerifyRecoveryEmail() olderCallsRow {
	flow := olderCallsOfRecovery()
	return olderCallsRow{
		options: []Option{olderCallsRecovers(), Set("ways.max_emails", 2)}, // The one to sign in with, and one more.
		flow:    flow,
		cases: olderCallsStandard(flow,
			olderCallsTooMany(flow),
			olderCallsByOther(flow, olderCallsCarol),
			olderCallsTaken(olderCallsMailTaken, olderCallsJoins),
			olderCallsTooManyNames("this account has the most recovery emails it may hold", func(s *olderCallsSide) {
				s.recovers(s.laptop, s.address("more"))
			}),
			olderCallsBlank("an address", Client.VerifyRecoveryEmail,
				&pb.VerifyRecoveryEmailRequest{Code: "123456"}, olderCallsUnfit("email is required")),
			olderCallsBlank("a code", Client.VerifyRecoveryEmail,
				&pb.VerifyRecoveryEmailRequest{Email: "new@example.com"}, olderCallsUnfit("code is required")),
		),
	}
}

// olderCallsDropsRecovery takes off an address that gets an account back. An app from before names it by the address, and
// a newer one by the id that of returns.
func olderCallsDropsRecovery(address func(s *olderCallsSide) string, of func(s *olderCallsSide) string) func(*olderCallsSide) *Refusal {
	return func(s *olderCallsSide) *Refusal {
		id := of(s)
		if !s.older {
			return s.drops(id)
		}
		_, refused := Try(s.w, s.app.RemoveRecoveryEmail, &pb.RemoveRecoveryEmailRequest{Email: address(s)})
		return refused
	}
}

func olderCallsRemoveRecoveryEmail() olderCallsRow {
	unknown := olderCallsSaid{Code: connect.CodeNotFound, Says: olderCallsNoSuchName}
	address := func(s *olderCallsSide) string { return s.address("new") }
	return olderCallsRow{options: []Option{olderCallsRecovers()}, flow: olderCallsSignedIn(), cases: []olderCallsCase{
		{story: "an address of the account", does: olderCallsDropsRecovery(address, func(s *olderCallsSide) string {
			return s.recovers(s.laptop, address(s))
		})},
		{story: "an address nobody has", said: unknown, does: olderCallsDropsRecovery(address, func(*olderCallsSide) string {
			return identity.NewID()
		})},
		{story: "an address of another account", said: unknown, does: olderCallsDropsRecovery(address, func(s *olderCallsSide) string {
			return s.recovers(olderCallsCarol(s), address(s))
		})},
	}}
}

func olderCallsListRecoveryEmails() olderCallsRow {
	lists := olderCallsEither(
		func(s *olderCallsSide) *Refusal {
			answer, refused := Try(s.w, s.app.ListRecoveryEmails, &pb.ListRecoveryEmailsRequest{})
			for _, one := range answer.GetRecoveryEmails() {
				s.seen = append(s.seen, one.GetEmail())
			}
			return refused
		},
		func(s *olderCallsSide) *Refusal {
			answer, refused := Try(s.w, s.app.ListIdentifiers, &pb.ListIdentifiersRequest{})
			for _, one := range answer.GetIdentifiers() {
				if one.GetUse() == pb.IdentifierUse_IDENTIFIER_USE_RECOVERY {
					s.seen = append(s.seen, one.GetValue())
				}
			}
			return refused
		},
	)
	return olderCallsRow{options: []Option{olderCallsRecovers()}, flow: olderCallsSignedIn(), cases: []olderCallsCase{
		{story: "an account with two of them", does: func(s *olderCallsSide) *Refusal {
			s.recovers(s.laptop, s.address("new"))
			s.recovers(s.laptop, s.address("more"))
			return lists(s)
		}},
		{story: "an account without one", does: lists},
	}}
}

func olderCallsLinkIdentity() olderCallsRow {
	flow := olderCallsOfLink()
	return olderCallsRow{options: []Option{Set("ways.max_providers", 1)}, flow: flow, cases: olderCallsStandard(flow,
		olderCallsUnasked(flow),
		olderCallsCase{
			story: "the right answer from another device of hers",
			said:  olderCallsUnauthenticated("begin again: the way to the provider was not begun in this session"),
			does: func(s *olderCallsSide) *Refusal {
				s.begun()
				answer := s.answer()
				s.app = s.alice.Device("Phone")
				s.app.SignIn(s.alice.Code(s.address("own")))
				return s.sends(answer)
			},
		},
		olderCallsTaken(olderCallsHasIt, func(s *olderCallsSide) {
			s.w.Person(s.name).Device("Laptop").SignUp(s.at.Account(s.name))
		}),
		olderCallsTooManyNames(olderCallsMostNames, func(s *olderCallsSide) {
			s.laptop.Add(s.w.Provider(providerGitHub).Account(s.address("more")))
		}),
		olderCallsBlank("a provider", Client.LinkIdentity,
			&pb.LinkIdentityRequest{Code: "a", RedirectUri: signInPage}, olderCallsUnfit(olderCallsWhichProvider)),
		olderCallsBlank("a code", Client.LinkIdentity,
			&pb.LinkIdentityRequest{Provider: olderCallsGoogle, RedirectUri: signInPage}, olderCallsUnfit("code is required")),
		olderCallsBlank("the address it came back to", Client.LinkIdentity,
			&pb.LinkIdentityRequest{Provider: olderCallsGoogle, Code: "a"}, olderCallsUnfit(olderCallsNoReturn)),
	)}
}

// olderCallsProviderOf is the account at a provider that somebody's account has.
func olderCallsProviderOf(d *Device) string {
	d.w.T.Helper()
	all := d.identifiers()
	at := slices.IndexFunc(all, func(one *pb.Identifier) bool { return one.GetKind() == pb.IdentifierKind_IDENTIFIER_KIND_PROVIDER })
	if at < 0 {
		d.w.T.Fatalf("the account on %q has none at a provider", d.Name)
	}
	return all[at].GetId()
}

// olderCallsUnlinks takes an account at a provider off. An app from before names it by what the provider calls it, and
// a newer one by its id.
func olderCallsUnlinks(s *olderCallsSide, account *Account, id string) *Refusal {
	if !s.older {
		return s.drops(id)
	}
	_, refused := Try(s.w, s.app.UnlinkIdentity, &pb.UnlinkIdentityRequest{Provider: olderCallsGoogle, ProviderUserId: account.Subject})
	return refused
}

func olderCallsUnlinkIdentity() olderCallsRow {
	unknown := olderCallsSaid{Code: connect.CodeNotFound, Says: olderCallsNoSuchName}
	return olderCallsRow{flow: olderCallsSignedIn(), cases: []olderCallsCase{
		{story: "an account of hers at a provider", does: func(s *olderCallsSide) *Refusal {
			account := s.w.Provider(olderCallsGoogle).Account(s.address("new"))
			s.laptop.Add(account)
			return olderCallsUnlinks(s, account, olderCallsProviderOf(s.laptop))
		}},
		{story: "one that nobody has", said: unknown, does: func(s *olderCallsSide) *Refusal {
			return olderCallsUnlinks(s, s.w.Provider(olderCallsGoogle).Account(s.address("new")), identity.NewID())
		}},
		{story: "one of another account", said: unknown, does: func(s *olderCallsSide) *Refusal {
			account := s.w.Provider(olderCallsGoogle).Account(s.address("other"))
			carol := s.w.Person(account.Address).Device("Laptop")
			carol.SignUp(account)
			return olderCallsUnlinks(s, account, olderCallsProviderOf(carol))
		}},
		{
			story: "the last way in", said: olderCallsSaid{Code: connect.CodeFailedPrecondition, Says: olderCallsLastWay},
			does: func(s *olderCallsSide) *Refusal {
				account := s.w.Provider(olderCallsGoogle).Account(s.address("other"))
				account.Verified = false // So the account gets no address from it.
				s.app = s.w.Person(account.Address).Device("Laptop")
				s.app.SignUp(account)
				return olderCallsUnlinks(s, account, olderCallsProviderOf(s.app))
			},
		},
		olderCallsBlank("a provider", Client.UnlinkIdentity, &pb.UnlinkIdentityRequest{ProviderUserId: "a"}, olderCallsUnfit(olderCallsWhichProvider)),
		olderCallsBlank("the account there", Client.UnlinkIdentity,
			&pb.UnlinkIdentityRequest{Provider: olderCallsGoogle}, olderCallsUnfit("provider_user_id is required")),
	}}
}

func olderCallsListLinkedIdentities() olderCallsRow {
	lists := olderCallsEither(
		func(s *olderCallsSide) *Refusal {
			answer, refused := Try(s.w, s.app.ListLinkedIdentities, &pb.ListLinkedIdentitiesRequest{})
			for _, one := range answer.GetIdentities() {
				s.seen = append(s.seen, one.GetProvider()+" "+one.GetEmailAtLinkTime())
			}
			return refused
		},
		func(s *olderCallsSide) *Refusal {
			answer, refused := Try(s.w, s.app.ListIdentifiers, &pb.ListIdentifiersRequest{})
			for _, one := range answer.GetIdentifiers() {
				if one.GetKind() == pb.IdentifierKind_IDENTIFIER_KIND_PROVIDER {
					s.seen = append(s.seen, one.GetProvider()+" "+one.GetValue())
				}
			}
			return refused
		},
	)
	return olderCallsRow{flow: olderCallsSignedIn(), cases: []olderCallsCase{
		{story: "an account with two of them", does: func(s *olderCallsSide) *Refusal {
			for _, name := range []string{olderCallsGoogle, providerGitHub} {
				s.laptop.Add(s.w.Provider(name).Account(s.address("new")))
			}
			return lists(s)
		}},
		{story: "an account without one", does: lists},
	}}
}
