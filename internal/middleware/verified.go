package middleware

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/lestrrat-go/jwx/v2/jws"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	jwtpkg "github.com/elloloop/identity/pkg/jwt"
)

// Verified is what was found of the bearer token a request came with. At most one of its three is set. None is, where
// no token came.
type Verified struct {
	// Claims are the token's, once it, its session and its tenant were found good. A token with a purpose is here only
	// where its purpose is to pick a tenant.
	Claims *jwtpkg.Claims
	// Refused is why the token counts for nothing.
	Refused refusal.Reason
	// Err is why nobody can say: the session or the tenant could not be read.
	Err error
}

type verifiedKey struct{}

// WithVerified returns ctx for a request whose token was looked at.
func WithVerified(ctx context.Context, v Verified) context.Context {
	return context.WithValue(ctx, verifiedKey{}, v)
}

// VerifiedOf returns what was found of the request's token.
func VerifiedOf(ctx context.Context) Verified {
	v, _ := ctx.Value(verifiedKey{}).(Verified)
	return v
}

// Tokens verifies bearer tokens, for HTTP and for native gRPC alike.
type Tokens struct {
	// Keys check the signature, and Audience, with RequireAudience, whom the token is for.
	Keys            jwtpkg.KeyProvider
	Audience        string
	RequireAudience bool
	// Tenants is the rule for the tenant a token names.
	Tenants TokenTenants
	// Sessions says whether a session is live. Nil: this server ends sessions only by the lifetime of their tokens.
	Sessions *SessionCache
}

// Verify looks at one bearer token for a request that resolved to a project. It answers no request and refuses none:
// whether the call needs a caller at all is the gate's to say. path is where the request went, for the line about a token
// that counts for nothing.
func (t Tokens) Verify(ctx context.Context, bearer, projectID, path string) Verified {
	if bearer == "" {
		return Verified{}
	}
	if isOfProgram(bearer) {
		return t.refused(ctx, refusal.TokenOfAProgram, projectID, path, nil)
	}
	claims, err := t.claims(ctx, bearer)
	switch {
	case errors.Is(err, errTokenTenantLookup):
		return Verified{Err: err}
	case err != nil:
		return t.refused(ctx, tokenRefusalReason(err), projectID, path, claims)
	case projectID != "" && claims.Project != projectID: // One that names none is of no project here either.
		return t.refused(ctx, refusal.TokenProjectMismatch, projectID, path, claims)
	case claims.SID == "":
		return Verified{Claims: claims}
	}
	// The cache reads which project to look in from the context.
	state, err := t.Sessions.Lookup(service.WithProjectScope(ctx, &service.ProjectScope{ProjectID: projectID}), claims.SID)
	if err != nil {
		return Verified{Err: fmt.Errorf("reading the session of a token: %w", err)}
	}
	if state != SessionStateActive {
		return t.refused(ctx, refusal.SessionRevoked, projectID, path, claims)
	}
	return Verified{Claims: claims}
}

// opaqueOfPrograms are the beginnings of the tokens of apps and programs that are a random word and not a signed one: the
// first is an app's.
var opaqueOfPrograms = []string{"oidca_", identity.ProgramTokenPrefix, identity.ProgramRefreshPrefix}

// isOfProgram says whether a token is one this server made for another service to read: an app's, or that of a program
// that acts for a person. The project's own key signed it, and its audience may be anything somebody registered, this
// server's own address too. So it is known by its type and by the claim that says who acts, before anything else it says
// is looked at.
//
// What is no token at all is not one of these, and is refused where tokens are verified.
func isOfProgram(bearer string) bool {
	if slices.ContainsFunc(opaqueOfPrograms, func(beginning string) bool { return strings.HasPrefix(bearer, beginning) }) {
		return true
	}
	signed, err := jws.Parse([]byte(bearer))
	if err != nil {
		return false
	}
	for _, signature := range signed.Signatures() {
		kind := strings.TrimPrefix(strings.ToLower(signature.ProtectedHeaders().Type()), "application/")
		if kind == jwtpkg.ProgramTokenType {
			return true
		}
	}
	var says map[string]json.RawMessage
	if err := json.Unmarshal(signed.Payload(), &says); err != nil {
		return false
	}
	_, acts := says["act"]
	return acts
}

// claims verifies a token and applies the rule for the tenant it names. A token has to be of one kind of account that
// this server knows, or whatever a kind may not do would pass as a person. One of no purpose has to say what it opens.
// One that does not counts as run out, so its client renews it, and the new one says it.
//
// The claims come back with an error where the token verified and was refused for what it says. They serve to log whose
// it was, and nothing else.
func (t Tokens) claims(ctx context.Context, bearer string) (*jwtpkg.Claims, error) {
	claims, err := jwtpkg.VerifyRequestToken(bearer, t.Keys, t.Audience, t.RequireAudience)
	if err != nil {
		return nil, err
	}
	if _, known := claims.Subject(); !known {
		return claims, errors.New("the token does not say one kind of account")
	}
	if claims.Purpose == "" && claims.Opens == "" {
		return claims, fmt.Errorf("%w: it does not say what it opens", jwtpkg.ErrTokenExpired)
	}
	return claims, t.Tenants.accept(ctx, claims)
}

// refused is a token that counts for nothing, and the one line that says so: why, and whose it was where it verified.
// Nothing of the token itself is in it.
func (t Tokens) refused(ctx context.Context, reason refusal.Reason, projectID, path string, claims *jwtpkg.Claims) Verified {
	fields := []zap.Field{refusal.ProjectID(projectID), refusal.Path(path)}
	if claims != nil {
		fields = append(fields, refusal.TokenProjectID(claims.Project), refusal.TenantID(claims.Tenant),
			refusal.UserID(claims.Sub), refusal.SessionID(claims.SID))
	}
	refusal.Log(ctx, t.Tenants.Logger, refusal.MsgAuth, reason, fields...)
	return Verified{Refused: reason}
}
