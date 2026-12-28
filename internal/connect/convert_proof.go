package connect

import (
	"cmp"
	"errors"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/proof"
)

// proofStartOf reads what a proof is begun for. A use or a way that is not named, or that nobody knows, comes out
// empty, and the service refuses it with a sentence that says which of the two is missing.
func proofStartOf(m *identitypb.StartProofRequest) *identity.Start {
	if m == nil {
		return nil
	}
	way, _ := wayWord(m.GetWay())
	return &identity.Start{
		Use:             proofUseWord(m.GetUse()),
		Way:             way,
		Address:         m.GetAddress(),
		IdentifierID:    m.GetIdentifierId(),
		Provider:        m.GetProvider(),
		ConnectionID:    m.GetConnectionId(),
		RedirectURI:     m.GetRedirectUri(),
		AfterProofID:    m.GetAfterProofId(),
		TenantID:        m.GetTenantId(),
		InvitationToken: m.GetInvitationToken(),
		Language:        m.GetLanguage(),
	}
}

// proofUseWord is what a proof is for, in the words of this service, or empty for a use it does not know.
func proofUseWord(use identitypb.ProofUse) string {
	switch use {
	case identitypb.ProofUse_PROOF_USE_SIGN_IN:
		return identity.ProofSignIn
	case identitypb.ProofUse_PROOF_USE_SESSION:
		return identity.ProofSession
	case identitypb.ProofUse_PROOF_USE_ONE_CALL:
		return identity.ProofOneCall
	default:
		return ""
	}
}

// proofFinishOf reads an answer.
func proofFinishOf(m *identitypb.FinishProofRequest) proof.Finish {
	return proof.Finish{
		ProofID: m.GetProofId(),
		Answer: identity.Answer{
			Code:        m.GetCode(),
			Password:    m.GetPassword(),
			PasskeyJSON: m.GetPasskeyJson(),
			Redirect:    proofRedirectOf(m.GetRedirect()),
			IDToken:     m.GetIdToken(),
			LinkSecret:  m.GetLinkSecret(),
		},
		MakeAccount: m.GetMakeAccount(),
		Start:       proofStartOf(m.GetStart()),
		PickUserID:  m.GetPickUserId(),
	}
}

// proofRedirectOf reads what came back from a provider's page, or a company's.
func proofRedirectOf(m *identitypb.RedirectAnswer) *identity.Redirect {
	if m == nil {
		return nil
	}
	return &identity.Redirect{
		Code:          m.GetCode(),
		State:         m.GetState(),
		SAMLResponse:  m.GetSamlResponse(),
		AppleUserJSON: m.GetAppleUserJson(),
	}
}

// proofAskedProto writes what the app does next. Of the attempt only its id and its end leave: the rest says what is
// known of a name, or what a right answer is checked against.
func proofAskedProto(a identity.Asked) *identitypb.StartProofResponse {
	pb := &identitypb.StartProofResponse{
		ProofId:   a.Attempt.ID,
		ExpiresAt: msToTimestamp(a.Attempt.ExpiresAtMs),
	}
	switch {
	case a.Sent != nil:
		pb.Ask = &identitypb.StartProofResponse_CodeSent{CodeSent: &identitypb.CodeSent{
			Shown:       a.Sent.Shown,
			Digits:      a.Sent.Digits,
			SendAgainAt: msToTimestamp(a.Sent.SendAgainAtMs),
			From:        a.Sent.From,
		}}
	case a.PasskeyOptionsJSON != "":
		pb.Ask = &identitypb.StartProofResponse_PasskeyOptionsJson{PasskeyOptionsJson: a.PasskeyOptionsJSON}
	case a.RedirectURL != "":
		pb.Ask = &identitypb.StartProofResponse_RedirectUrl{RedirectUrl: a.RedirectURL}
	case a.NativeNonce != "":
		pb.Ask = &identitypb.StartProofResponse_NativeNonce{NativeNonce: a.NativeNonce}
	}
	return pb
}

// proofResultProto writes what became of an answer. An app that got no result would not know what to do next, so a
// result without one is a fault of the service.
func proofResultProto(r proof.Result) (*identitypb.FinishProofResponse, error) {
	pb := &identitypb.FinishProofResponse{ProofId: r.ProofID}
	switch {
	case r.SignedIn != nil:
		pb.ProofId = "" // The proof is used, so there is nothing left to name.
		pb.Result = &identitypb.FinishProofResponse_SignedIn{SignedIn: signedInProto(*r.SignedIn, r.User)}
	case r.Next != nil:
		pb.Result = &identitypb.FinishProofResponse_Next{Next: stepsProto([]identity.Step{r.Next.AnyOf})[0]}
	case r.Proved != nil:
		pb.Result = &identitypb.FinishProofResponse_Proved{Proved: &identitypb.Proved{
			UseBefore:   msToTimestamp(r.Proved.UseBeforeMs),
			AccessToken: r.Proved.Token.AccessToken,
			ExpiresIn:   intToProtoInt32(int(r.Proved.Token.ExpiresIn)),
			TenantId:    r.Proved.Token.TenantID,
		}}
	case r.Unheld != nil:
		pb.Result = &identitypb.FinishProofResponse_Unheld{Unheld: &identitypb.Unheld{
			UseBefore:      msToTimestamp(r.Unheld.UseBeforeMs),
			HeldFromBefore: r.Unheld.HeldFromBefore,
			OwnSteps:       stepsProto(r.Unheld.OwnSteps),
			Invited:        r.Unheld.Invited,
			JoinerWaits:    r.Unheld.JoinerWaits,
		}}
	case r.Pick != nil:
		pb.Result = &identitypb.FinishProofResponse_Pick{Pick: proofPickProto(*r.Pick)}
	default:
		return nil, errors.New("a proof was finished and nothing came of it")
	}
	return pb, nil
}

// proofPickProto writes the accounts one proof can open, in the order they came in. One of the person's own names no
// company.
func proofPickProto(p proof.Pick) *identitypb.AccountPick {
	pb := &identitypb.AccountPick{
		UseBefore: msToTimestamp(p.UseBeforeMs),
		Accounts:  make([]*identitypb.AccountChoice, len(p.Accounts)),
	}
	for i, choice := range p.Accounts {
		pb.Accounts[i] = &identitypb.AccountChoice{
			UserId:     choice.UserID,
			Name:       choice.Name,
			PictureUrl: choice.PictureURL,
			TenantId:   choice.TenantID,
			TenantName: choice.TenantName,
			LogoUrl:    choice.LogoURL,
		}
	}
	return pb
}

// proofFirstWayOf reads how an account without a name shall be signed in to from now on. No credential stays empty,
// and the service refuses it.
func proofFirstWayOf(m *identitypb.UpgradeAnonymousAccountRequest) proof.FirstWay {
	switch given := m.GetCredential().(type) {
	case *identitypb.UpgradeAnonymousAccountRequest_Password:
		return proof.FirstWay{
			Email:    given.Password.GetEmail(),
			Password: given.Password.GetPassword(),
			Name:     given.Password.GetName(),
		}
	case *identitypb.UpgradeAnonymousAccountRequest_Oauth:
		return proof.FirstWay{
			Provider: given.Oauth.GetProvider(),
			Redirect: &identity.Redirect{
				Code:  given.Oauth.GetCode(),
				State: cmp.Or(given.Oauth.GetState(), given.Oauth.GetStateToken()),
			},
		}
	case *identitypb.UpgradeAnonymousAccountRequest_ProofId:
		return proof.FirstWay{ProofID: given.ProofId}
	default:
		return proof.FirstWay{}
	}
}
