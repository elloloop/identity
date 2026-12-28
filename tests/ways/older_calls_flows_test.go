//go:build e2e

package ways

import (
	"slices"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
)

// olderCallsGoogle is the provider of the stories: it has a page and a kit.
const olderCallsGoogle = "google"

// olderCallsUnauthenticated is what an answer that is no good is told, in the sentence of its call.
func olderCallsUnauthenticated(says string) olderCallsSaid {
	return olderCallsSaid{Code: connect.CodeUnauthenticated, Says: says}
}

// olderCallsMailed is what a newer app would be told of a code that went to a name.
func olderCallsMailed(name string) *pb.StartProofResponse {
	return &pb.StartProofResponse{Ask: &pb.StartProofResponse_CodeSent{CodeSent: &pb.CodeSent{Shown: name, Digits: codeDigits}}}
}

// olderCallsByCode is a sign-in with a code that is mailed.
func olderCallsByCode() olderCallsFlow {
	return olderCallsFlow{
		use:   pb.ProofUse_PROOF_USE_SIGN_IN,
		wrong: olderCallsUnauthenticated("email login code is invalid or expired"),
		ready: func(s *olderCallsSide) {
			s.signsUp()
			s.comes(s.alice, s.name)
		},
		asks: func(s *olderCallsSide, r *pb.StartProofRequest) (*pb.StartProofResponse, *Refusal) {
			_, refused := Try(s.w, s.app.RequestEmailLoginCode, &pb.RequestEmailLoginCodeRequest{Email: r.GetAddress()})
			return olderCallsMailed(r.GetAddress()), refused
		},
		answers: func(s *olderCallsSide, r *pb.FinishProofRequest) (olderCallsLed, *Refusal) {
			return olderCallsOpens(s, s.app.VerifyEmailLoginCode, &pb.VerifyEmailLoginCodeRequest{Email: s.name, Code: r.GetCode()})
		},
	}
}

// olderCallsByPassword is a sign-in with a password, which one call begins and ends.
func olderCallsByPassword() olderCallsFlow {
	return olderCallsFlow{
		use:   pb.ProofUse_PROOF_USE_SIGN_IN,
		alone: true,
		wrong: olderCallsUnauthenticated("invalid credentials"),
		ready: func(s *olderCallsSide) {
			s.signsUp()
			s.getsPassword()
			s.app = s.alice.Device("Phone")
			s.key = Password{Name: s.name, Secret: s.secret}
		},
		answers: func(s *olderCallsSide, r *pb.FinishProofRequest) (olderCallsLed, *Refusal) {
			return olderCallsOpens(s, s.app.PasswordLogin, &pb.PasswordLoginRequest{
				Email: r.GetStart().GetAddress(), Password: r.GetPassword(),
			})
		},
	}
}

// olderCallsBySecondStep is the step after a password. It begins with the password: an app from before is told what to
// name in the next call, and a newer one asks for the step.
func olderCallsBySecondStep() olderCallsFlow {
	password := olderCallsByPassword()
	return olderCallsFlow{
		use:   pb.ProofUse_PROOF_USE_SIGN_IN,
		wrong: olderCallsUnauthenticated("invalid totp code"),
		ready: func(s *olderCallsSide) {
			password.ready(s)
			s.totp = s.laptop.MakeAuthenticator()
			if s.older {
				first := Do(s.w, s.app.PasswordLogin, &pb.PasswordLoginRequest{Email: s.name, Password: s.secret})
				s.after = first.GetLoginChallengeId()
			} else {
				s.after = s.app.Begin(s.key, pb.ProofUse_PROOF_USE_SIGN_IN).Finish().GetProofId()
			}
			s.key = &Again{Key: s.totp}
		},
		asks: func(s *olderCallsSide, _ *pb.StartProofRequest) (*pb.StartProofResponse, *Refusal) {
			return &pb.StartProofResponse{ProofId: s.after}, nil
		},
		answers: func(s *olderCallsSide, r *pb.FinishProofRequest) (olderCallsLed, *Refusal) {
			return olderCallsOpens(s, s.app.VerifyTotp, &pb.VerifyTotpRequest{LoginChallengeId: r.GetProofId(), Code: r.GetCode()})
		},
	}
}

// olderCallsByPasskey is a sign-in with a passkey, on another device of hers that has it too.
func olderCallsByPasskey() olderCallsFlow {
	return olderCallsFlow{
		use:   pb.ProofUse_PROOF_USE_SIGN_IN,
		wrong: olderCallsUnauthenticated("passkey sign-in failed"),
		ready: func(s *olderCallsSide) {
			s.signsUp()
			s.key = &Again{Key: s.laptop.MakePasskey("Laptop")}
			s.app = s.alice.Device("Phone")
		},
		asks: func(s *olderCallsSide, _ *pb.StartProofRequest) (*pb.StartProofResponse, *Refusal) {
			begun, refused := Try(s.w, s.app.BeginPasskeyLogin, &pb.BeginPasskeyLoginRequest{Email: s.name})
			return &pb.StartProofResponse{
				ProofId: begun.GetChallengeId(), Ask: &pb.StartProofResponse_PasskeyOptionsJson{PasskeyOptionsJson: begun.GetOptionsJson()},
			}, refused
		},
		answers: func(s *olderCallsSide, r *pb.FinishProofRequest) (olderCallsLed, *Refusal) {
			return olderCallsOpens(s, s.app.CompletePasskeyLogin, &pb.CompletePasskeyLoginRequest{
				ChallengeId: r.GetProofId(), CredentialJson: r.GetPasskeyJson(),
			})
		},
	}
}

// olderCallsLeaves begins at a provider's button as an app from before does.
func olderCallsLeaves(s *olderCallsSide, r *pb.StartProofRequest) (*pb.StartProofResponse, *Refusal) {
	left, refused := Try(s.w, s.app.BeginOAuthLogin, &pb.BeginOAuthLoginRequest{Provider: r.GetProvider(), RedirectUri: r.GetRedirectUri()})
	return &pb.StartProofResponse{
		ProofId: left.GetStateToken(), Ask: &pb.StartProofResponse_RedirectUrl{RedirectUrl: left.GetAuthorizationUrl()},
	}, refused
}

// olderCallsByProvider is a sign-in with an account at a provider, at its page.
func olderCallsByProvider() olderCallsFlow {
	return olderCallsFlow{
		use:   pb.ProofUse_PROOF_USE_SIGN_IN,
		wrong: olderCallsUnauthenticated("invalid credentials"),
		ready: func(s *olderCallsSide) { s.key = olderCallsAtPage(s, s.signsUpAt(olderCallsGoogle)) },
		asks:  olderCallsLeaves,
		answers: func(s *olderCallsSide, r *pb.FinishProofRequest) (olderCallsLed, *Refusal) {
			back := r.GetRedirect()
			return olderCallsOpens(s, s.app.OAuthLogin, &pb.OAuthLoginRequest{
				Provider: s.started.GetProvider(), RedirectUri: s.started.GetRedirectUri(),
				Code: back.GetCode(), State: back.GetState(), StateToken: r.GetProofId(), AppleUserPayload: back.GetAppleUserJson(),
			})
		},
	}
}

// olderCallsByKit is a sign-in with the token that a provider's own kit gives an app. An app from before chooses the
// number in it by itself.
func olderCallsByKit() olderCallsFlow {
	return olderCallsFlow{
		use:   pb.ProofUse_PROOF_USE_SIGN_IN,
		wrong: olderCallsUnauthenticated("invalid credentials"),
		ready: func(s *olderCallsSide) {
			account := s.signsUpAt(olderCallsGoogle)
			Do(s.w, s.w.Staffed().AdminSetProjectOAuthProvider, &pb.AdminSetProjectOAuthProviderRequest{
				ProjectId: s.w.Product.ID,
				Config: &pb.ProjectOAuthProviderConfig{
					Provider: s.at.Name, Source: "project", ClientId: s.at.ClientID, ClientSecret: s.at.Secret,
					NativeAudiences: []string{olderCallsAudience},
				},
			})
			s.key = olderCallsAtKit(s, account)
		},
		asks: func(_ *olderCallsSide, _ *pb.StartProofRequest) (*pb.StartProofResponse, *Refusal) {
			return &pb.StartProofResponse{Ask: &pb.StartProofResponse_NativeNonce{NativeNonce: randomHex(16)}}, nil
		},
		answers: func(s *olderCallsSide, r *pb.FinishProofRequest) (olderCallsLed, *Refusal) {
			return olderCallsOpens(s, s.app.NativeOAuthLogin, &pb.NativeOAuthLoginRequest{
				Provider: s.started.GetProvider(), IdToken: r.GetIdToken(), Nonce: olderCallsDigest(s.asked.GetNativeNonce()),
			})
		},
	}
}

// olderCallsByOwnPage is a sign-in with an account at a provider that goes by the product's own page. An app from
// before opens that page without a call, and comes back with a code.
func olderCallsByOwnPage() olderCallsFlow {
	return olderCallsFlow{
		use:   pb.ProofUse_PROOF_USE_SIGN_IN,
		wrong: olderCallsUnauthenticated("oauth one-time code is invalid or already used"),
		ready: func(s *olderCallsSide) {
			account := s.signsUpAt(olderCallsGoogle)
			page := olderCallsCodePage(s.w)
			if allowed := settingOf(s.w.Product, "return_urls.allowed", []string{}); !slices.Contains(allowed, page) {
				s.w.Product.SetSetting("return_urls.allowed", append(allowed, page))
			}
			s.key = olderCallsAtOwnPage(s, account)
		},
		asks: func(_ *olderCallsSide, _ *pb.StartProofRequest) (*pb.StartProofResponse, *Refusal) {
			return &pb.StartProofResponse{}, nil
		},
		answers: func(s *olderCallsSide, r *pb.FinishProofRequest) (olderCallsLed, *Refusal) {
			return olderCallsOpens(s, s.app.RedeemOAuthCode, &pb.RedeemOAuthCodeRequest{
				Code: r.GetRedirect().GetCode(), CodeVerifier: r.GetRedirect().GetState(),
			})
		},
	}
}

// olderCallsOfLink adds an account at a provider to the account she is signed in to.
func olderCallsOfLink() olderCallsFlow {
	return olderCallsFlow{
		use:   pb.ProofUse_PROOF_USE_ONE_CALL,
		wrong: olderCallsUnauthenticated("invalid credentials"),
		ready: func(s *olderCallsSide) {
			s.signsUp()
			s.at = s.w.Provider(olderCallsGoogle)
			s.name = s.address("new")
			s.key = olderCallsAtPage(s, s.at.Account(s.name))
		},
		asks: olderCallsLeaves,
		answers: func(s *olderCallsSide, r *pb.FinishProofRequest) (olderCallsLed, *Refusal) {
			back := r.GetRedirect()
			return olderCallsOpens(s, s.app.LinkIdentity, &pb.LinkIdentityRequest{
				Provider: s.started.GetProvider(), RedirectUri: s.started.GetRedirectUri(),
				Code: back.GetCode(), State: back.GetState(), StateToken: r.GetProofId(),
			})
		},
		takes: func(s *olderCallsSide, proofID string) *Refusal {
			return s.adds(proofID, pb.IdentifierUse_IDENTIFIER_USE_SIGN_IN, false)
		},
	}
}

// olderCallsOfVerification proves the address of an account that was made with a password, by the link in a mail.
func olderCallsOfVerification() olderCallsFlow {
	return olderCallsFlow{
		use:   pb.ProofUse_PROOF_USE_SESSION,
		wrong: olderCallsUnauthenticated("invalid token"),
		ready: func(s *olderCallsSide) {
			s.name = s.address("own")
			s.app = s.signsUpUnproved(s.name)
			s.alice, s.laptop = s.app.Person, s.app
			s.key = &Again{Key: &olderCallsLink{w: s.w, name: s.name, identifierID: s.app.Has(s.name).GetId()}}
		},
		asks: func(s *olderCallsSide, r *pb.StartProofRequest) (*pb.StartProofResponse, *Refusal) {
			_, refused := Try(s.w, s.app.SendEmailVerification, &pb.SendEmailVerificationRequest{ReturnTo: r.GetRedirectUri()})
			return &pb.StartProofResponse{}, refused
		},
		answers: func(s *olderCallsSide, r *pb.FinishProofRequest) (olderCallsLed, *Refusal) {
			return olderCallsOpens(s, s.app.VerifyEmail, &pb.VerifyEmailRequest{Token: r.GetLinkSecret()})
		},
	}
}

// olderCallsOfChange puts a new address in the place of the one the account has, by the link in a mail to the new one.
func olderCallsOfChange() olderCallsFlow {
	return olderCallsFlow{
		use:   pb.ProofUse_PROOF_USE_ONE_CALL,
		wrong: olderCallsUnauthenticated("invalid token"),
		ready: func(s *olderCallsSide) {
			s.signsUp()
			s.getsPassword()
			s.old = s.app.Has(s.name).GetId()
			s.name = s.address("new")
			s.alice.NowReads(s.name)
			s.key = &Again{Key: &olderCallsLink{w: s.w, name: s.name}}
		},
		asks: func(s *olderCallsSide, r *pb.StartProofRequest) (*pb.StartProofResponse, *Refusal) {
			_, refused := Try(s.w, s.app.RequestEmailChange, &pb.RequestEmailChangeRequest{
				NewEmail: r.GetAddress(), CurrentPassword: s.secret,
			})
			return &pb.StartProofResponse{}, refused
		},
		answers: func(s *olderCallsSide, r *pb.FinishProofRequest) (olderCallsLed, *Refusal) {
			return olderCallsOpens(s, s.app.ConfirmEmailChange, &pb.ConfirmEmailChangeRequest{Token: r.GetLinkSecret()})
		},
		takes: func(s *olderCallsSide, proofID string) *Refusal { return s.replaces(proofID, true) },
	}
}

// olderCallsOfNumber gives the account a number, by a code that is sent there.
func olderCallsOfNumber() olderCallsFlow {
	return olderCallsFlow{
		use:   pb.ProofUse_PROOF_USE_ONE_CALL,
		wrong: olderCallsUnauthenticated("phone verification code is invalid or expired"),
		ready: func(s *olderCallsSide) {
			s.signsUp()
			s.proves(s.number(olderCallsNew))
		},
		asks: func(s *olderCallsSide, r *pb.StartProofRequest) (*pb.StartProofResponse, *Refusal) {
			_, refused := Try(s.w, s.app.RequestPhoneVerification, &pb.RequestPhoneVerificationRequest{PhoneNumber: r.GetAddress()})
			return olderCallsMailed(r.GetAddress()), refused
		},
		answers: func(s *olderCallsSide, r *pb.FinishProofRequest) (olderCallsLed, *Refusal) {
			return olderCallsOpens(s, s.app.VerifyPhoneCode, &pb.VerifyPhoneCodeRequest{PhoneNumber: s.name, Code: r.GetCode()})
		},
		takes: func(s *olderCallsSide, proofID string) *Refusal { return s.replaces(proofID, false) },
	}
}

// olderCallsOfRecovery gives the account an address that only gets it back, by a code that is mailed there.
func olderCallsOfRecovery() olderCallsFlow {
	return olderCallsFlow{
		use:   pb.ProofUse_PROOF_USE_ONE_CALL,
		wrong: olderCallsUnauthenticated("recovery email code is invalid or expired"),
		ready: func(s *olderCallsSide) {
			s.signsUp()
			s.proves(s.address("new"))
		},
		asks: func(s *olderCallsSide, r *pb.StartProofRequest) (*pb.StartProofResponse, *Refusal) {
			_, refused := Try(s.w, s.app.RequestRecoveryEmail, &pb.RequestRecoveryEmailRequest{Email: r.GetAddress()})
			return olderCallsMailed(r.GetAddress()), refused
		},
		answers: func(s *olderCallsSide, r *pb.FinishProofRequest) (olderCallsLed, *Refusal) {
			return olderCallsOpens(s, s.app.VerifyRecoveryEmail, &pb.VerifyRecoveryEmailRequest{Email: s.name, Code: r.GetCode()})
		},
		takes: func(s *olderCallsSide, proofID string) *Refusal {
			return s.adds(proofID, pb.IdentifierUse_IDENTIFIER_USE_RECOVERY, false)
		},
	}
}

// olderCallsSignedIn is for a call that proves nothing: she is signed in, on her laptop.
func olderCallsSignedIn() olderCallsFlow {
	return olderCallsFlow{ready: func(s *olderCallsSide) { s.signsUp() }}
}
