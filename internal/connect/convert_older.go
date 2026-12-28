package connect

import (
	"context"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/older"
	"github.com/elloloop/identity/internal/proof"
)

// olderProving lets the older calls begin and finish proofs, as two areas may not know each other's types.
type olderProving struct{ proofs *proof.Service }

// StartProof begins one.
func (p olderProving) StartProof(ctx context.Context, st identity.Start) (identity.Asked, error) {
	return p.proofs.StartProof(ctx, st)
}

// FinishProof finishes one, and hands on what an older app may hear of the result.
func (p olderProving) FinishProof(ctx context.Context, f older.Finish) (older.Finished, error) {
	r, err := p.proofs.FinishProof(ctx, proof.Finish{
		ProofID: f.ProofID, Answer: f.Answer, MakeAccount: f.MakeAccount, Start: f.Start, PickUserID: f.PickUserID,
		Once: f.Once,
	})
	if err != nil {
		return older.Finished{}, err
	}
	done := older.Finished{SignedIn: r.SignedIn, User: r.User}
	if r.Next != nil {
		done.Next = &older.Next{ProofID: r.ProofID, AnyOf: r.Next.AnyOf}
	}
	if r.Unheld != nil {
		done.Unheld = &older.Unheld{ProofID: r.ProofID, HeldFromBefore: r.Unheld.HeldFromBefore}
	}
	if r.Pick != nil {
		done.Pick = &older.Pick{ProofID: r.ProofID, Own: olderOwn(r.Pick.Accounts)}
	}
	return done, nil
}

// olderOwn is the one account among several that no company made. It is empty where there is none, and where there are
// two, as nobody can say which of them is meant.
func olderOwn(accounts []proof.Choice) string {
	own := ""
	for _, account := range accounts {
		if account.TenantID != "" {
			continue
		}
		if own != "" {
			return ""
		}
		own = account.UserID
	}
	return own
}

// olderSession is what every older sign-in answers with. The messages of the seven calls hold the same fields under
// the same names, so each call copies these.
type olderSession struct {
	User          *identitypb.User
	AccessToken   string
	RefreshToken  string
	ExpiresIn     int32
	SecondStep    bool
	SecondStepFor string
}

// olderSessionOf turns the end of a sign-in into those fields. Before a second step nothing of the account is told. The
// companies a session opens are not told either: an older app asks RefreshToken for one.
func olderSessionOf(s older.Signed) olderSession {
	if s.ChallengeID != "" {
		return olderSession{SecondStep: true, SecondStepFor: s.ChallengeID}
	}
	return olderSession{
		User:         accountProto(s.User, ""),
		AccessToken:  s.SignedIn.AccessToken,
		RefreshToken: s.SignedIn.RefreshToken,
		ExpiresIn:    intToProtoInt32(int(s.SignedIn.ExpiresIn)),
	}
}

// olderBack is what a provider sent back, from the fields two calls share.
func olderBack(provider, redirectURI, stateToken, state, code, appleUser string) older.Back {
	return older.Back{
		Provider: provider, RedirectURI: redirectURI, ProofID: stateToken, State: state, Code: code, AppleUserJSON: appleUser,
	}
}

// olderRecoveryProto lists recovery addresses as an older app reads them, in the order they come. Where the project
// keeps no address, email is empty, as nobody here knows it.
func olderRecoveryProto(emails []identity.Identifier) []*identitypb.RecoveryEmail {
	list := make([]*identitypb.RecoveryEmail, len(emails))
	for i, e := range emails {
		list[i] = &identitypb.RecoveryEmail{
			Email: e.Address, VerifiedAt: e.ProvedAtMs, LastSignInAt: e.LastUsedAtMs, HoldStartedAt: e.HoldStartedAtMs,
		}
	}
	return list
}

// olderLinkProto is an account at a provider as an older app reads it.
func olderLinkProto(i identity.Identifier) *identitypb.LinkedIdentity {
	return &identitypb.LinkedIdentity{
		Provider: i.Source, ProviderUserId: i.Value, EmailAtLinkTime: i.Address, LinkedAt: i.AddedAtMs,
	}
}
