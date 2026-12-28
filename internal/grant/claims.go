package grant

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// errSignedInside is a mistake of this package: the signer may be another server, and every lock would wait for it.
var errSignedInside = errors.New("grant: a program's token is signed before the transaction that hands it out, never in one")

// facts are what a token and an answer to a service say of a grant, read once for both.
type facts struct {
	Grant   identity.ProgramGrant
	Subject string
	Kind    string
	Role    string
	Duties  []string
	Scopes  []string
	// EndsAtMs is when all of it ends at the latest: the grant, the place, or the identity's place. 0 is no end.
	EndsAtMs int64
}

// factsOf takes them from what was judged. The role and the duties are of whoever the program acts as, and there are none
// in a person's own space.
func factsOf(g identity.ProgramGrant, j judged) facts {
	f := facts{Grant: g, Subject: g.UserID, Kind: identity.ClaimPerson, Scopes: j.verdict.Scopes, EndsAtMs: g.EndsAtMs}
	if g.TenantID != "" {
		place := j.Visitor.Membership
		f.Role, f.Duties, f.EndsAtMs = place.Role, place.Duties, soonest(f.EndsAtMs, place.EndsAtMs)
	}
	if as := j.Actor; as != nil {
		f.Subject, f.Kind, f.Role, f.Duties = as.ID, identity.ClaimNonHuman, as.Role, as.Duties
		f.EndsAtMs = soonest(f.EndsAtMs, as.EndsAtMs)
	}
	return f
}

// soonest is the sooner of two ends, of which 0 is none.
func soonest(a, b int64) int64 {
	if a == 0 || (b != 0 && b < a) {
		return b
	}
	return a
}

// accessClaims are the claims of an access token. It names one service, and it carries nothing that a session's token
// has and a call of this service asks for: no "opens" and no "sid". No address, no proof and no network is in it either,
// as every service that is called reads it.
func accessClaims(issuer, id string, f facts, seconds int, nowMs int64) map[string]any {
	g, now := f.Grant, nowMs/1000
	claims := map[string]any{
		"iss": issuer, "sub": f.Subject, "aud": g.Resource, "client_id": g.ClientID,
		"act": map[string]string{"sub": g.ClientID}, "grant": g.ID, "scope": strings.Join(f.Scopes, " "), "kind": f.Kind,
		"iat": now, "exp": now + int64(seconds), "jti": id,
	}
	if g.TenantID != "" {
		claims["tenant"], claims["tenant_role"] = g.TenantID, f.Role
	}
	if len(f.Duties) > 0 {
		claims["tenant_duties"] = f.Duties
	}
	if g.ActsAsUserID != "" {
		claims["owner"] = g.UserID
	}
	return claims
}

// secondsLeft is how long an access token is good: as the project says, and never past the end of what it hangs on. Where
// not one whole second is left it is 0, and no token is made.
func secondsLeft(settings identity.ProgramSettings, f facts, nowMs int64) int {
	if f.EndsAtMs == 0 {
		return settings.TokenSeconds
	}
	return int(max(0, min(int64(settings.TokenSeconds), (f.EndsAtMs-nowMs)/1000)))
}

// signed signs an access token for a grant. It is called outside a transaction, as the signer may be another server.
func (s *Service) signed(ctx context.Context, f facts) (token string, seconds int, err error) {
	if store.Inside(ctx) {
		return "", 0, errSignedInside
	}
	now := s.now()
	if seconds = secondsLeft(identity.ProjectOf(ctx).Ways.Programs, f, now); seconds == 0 {
		of := query{Program: known{ClientID: f.Grant.ClientID}, Account: identity.User{ID: f.Grant.UserID}, TenantID: f.Grant.TenantID}
		return "", 0, s.notLet(ctx, judged{query: of, verdict: refusedFor(whyOverdue)})
	}
	issuer, err := s.d.Origins.Of(ctx)
	if err != nil {
		return "", 0, fmt.Errorf("reading whom a program's token is from: %w", err)
	}
	token, err = s.d.Signer.SignProgramToken(ctx, accessClaims(issuer, identity.NewID(), f, seconds, now))
	if err != nil {
		return "", 0, fmt.Errorf("signing a program's token: %w", err)
	}
	return token, seconds, nil
}
