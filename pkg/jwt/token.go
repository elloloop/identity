package jwt

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	jwtoken "github.com/lestrrat-go/jwx/v2/jwt"
)

// Why a token fails verification, for a caller that answers each refusal
// differently or logs it. Every other failure (malformed, signed by no
// published key, a bad signature, a missing claim) is an error none of these
// match.
var (
	// ErrTokenExpired: the signature holds and the lifetime is over.
	ErrTokenExpired = errors.New("token expired")
	// ErrTokenAudience: the audience claim is missing where one is required,
	// or does not name the expected audience.
	ErrTokenAudience = errors.New("token audience refused")
	// ErrTokenPurpose: the token is a single-purpose ticket, which
	// authenticates no request.
	ErrTokenPurpose = errors.New("token has a purpose and authenticates no request")
)

// Claims holds the fields embedded in an access token.
//
// SID is the session id added when the service is running in
// `GATEWAY_REVOCATION_MODE=session`. It is the empty string in
// mode=ttl deployments, in which case the verification middleware
// skips the session lookup entirely (the hot path keeps its zero
// cost). The claim is JSON-named `sid` so it lines up with OAuth /
// OIDC tooling that already understands the `sid` convention.
type Claims struct {
	Sub   string `json:"sub"`
	Email string `json:"email"`
	// EmailVerified is the "email_verified" claim: true only when the
	// account's owner has proven control of the mailbox in Email. It is
	// present whenever Email is non-empty, true or false, and absent with
	// Email (ClaimsMap is the canonical serialization, not this json tag),
	// so a verifier gating on proof of the address reads an absent claim (a
	// token minted before the claim existed) as unproven.
	EmailVerified bool   `json:"email_verified"`
	Name          string `json:"name"`
	Role          string `json:"role"`
	Tenant        string `json:"tenant"`
	// Project is the control-plane project the token was minted for. It
	// scopes the token to one project so a token minted under project A is
	// rejected on a request resolved to project B (cross-project reuse).
	// Omitted from tokens minted before the project model (empty).
	Project   string `json:"project,omitempty"`
	AvatarURL string `json:"avatar_url"`
	// IsMinor marks the subject as a minor under the deployment's age-gate.
	// It is emitted only when true (omitempty) and only when age-gating is
	// on, so downstream apps can suppress profiling/behavioral features for
	// minors. Existing verifiers that don't know the claim ignore it.
	IsMinor bool `json:"is_minor,omitempty"`
	// Anonymous marks the subject as an anonymous account — a real user with
	// a stable sub but no credential of any kind. Emitted only when true
	// (omitempty): a token for an identified user has no anonymous claim.
	// Downstream services MUST read it before granting anything that
	// assumes a verified human: an anonymous sub is cheap to mint, and
	// `email` is empty rather than absent-because-unverified. Firebase
	// carries the same signal as sign_in_provider="anonymous".
	Anonymous bool `json:"anonymous,omitempty"`
	// Managed marks an account a tenant manages, a JSON boolean emitted only
	// when true: a personal account's token has no managed claim. The claim
	// says what the account was when the token was minted; the account's
	// record, not the claim, decides what it may do.
	Managed bool `json:"managed,omitempty"`
	// Kind is "human" on a token whose subject is a human and "non_human" on
	// one whose subject is a non-human identity (a non-human account a human
	// owns). Every token minted since v6.0.0 carries one of the two; it is
	// absent only on a token minted before. A verifier treats "human", or no
	// kind, as a human, "non_human" as a non-human identity, and refuses any
	// other value.
	// Downstream services MUST read it before granting anything that assumes
	// a human at the keyboard.
	Kind string `json:"kind,omitempty"`
	// Opens is what the session behind the token opens: OpensAccount or
	// OpensTenants. Every token that opens anything says it, and a token
	// without it is one minted before the claim existed or a purpose ticket.
	// Claims.ServesOwn is the question a service asks of it.
	//
	// This and the four claims below it say what a session may open, so a
	// purpose ticket, which opens nothing, never carries any of them, whatever
	// the fields hold. They are written only when they say something, and a
	// verifier refuses a token in which one of them has the wrong form.
	Opens string `json:"opens,omitempty"`
	// TenantRole is the subject's role in the tenant the token is for. It is
	// absent from a token that is for no tenant, whatever its tenant claim
	// names.
	TenantRole string `json:"tenant_role,omitempty"`
	// TenantDuties are the parts of an admin's work in the tenant that an
	// admin was given, where they were not given all of them. An admin's token
	// without the claim is that of an admin with every duty.
	TenantDuties []string `json:"tenant_duties,omitempty"`
	// BreakGlass marks a token an owner got past the tenant's own rule for
	// signing in. It repairs that rule and serves nothing else.
	BreakGlass bool `json:"break_glass,omitempty"`
	// Child marks an account that a guardian manages. The account's record,
	// not the claim, decides what it may do.
	Child    bool     `json:"child,omitempty"`
	SID      string   `json:"sid,omitempty"`
	Audience []string `json:"aud,omitempty"`
	// Issuer is the "iss" claim: the deployment's configured issuer
	// (GATEWAY_JWT_ISSUER), so a verifier can pin who minted the token.
	// Omitted when the deployment configures none.
	Issuer string `json:"iss,omitempty"`
	// Purpose marks a token as a single-purpose bearer credential rather
	// than a session access token (e.g. "dob_completion" for the
	// required-DOB completion ticket). Empty on every normal access token.
	// Verifiers that authenticate requests MUST reject or ignore any token
	// whose purpose is non-empty — it is proof of one interrupted flow,
	// not of a session.
	Purpose string `json:"purpose,omitempty"`
	// Binding ties a purpose ticket to the state it was minted against (an
	// opaque fingerprint the issuing flow defines), so a change to that state
	// spends the ticket. Empty on access tokens and on unbound tickets.
	Binding string `json:"bnd,omitempty"`
	// Carried is what the flow that issued a purpose ticket gets back when the
	// ticket is redeemed, as JSON in a form that flow defines. It is written
	// only beside a purpose, and a token without one that has it is refused.
	Carried json.RawMessage `json:"carried,omitempty"`
	// AuthTime is when the user authenticated the session (epoch seconds,
	// OIDC's `auth_time`): the sign-in's time, kept unchanged across
	// refreshes, and absent when no sign-in opened the session (a QR handoff,
	// an anonymous account). On a purpose ticket it carries the sign-in of the
	// session the ticket interrupted. An RPC that needs a recent sign-in
	// compares it with now; its presence alone proves nothing recent.
	AuthTime int64 `json:"auth_time,omitempty"`
	// AMR is the "amr" claim (RFC 8176): how the sign-in that opened the
	// session proved itself, where that limits what the session may do.
	// Recovery sign-ins carry "recovery_email". Independently trusted
	// enrollment carries "credential_enrollment", optionally with a live
	// source-key marker. Unmarked and QR sessions carry no enrollment trust.
	AMR []string `json:"amr,omitempty"`
	// RecoveryEmailID is the "recovery_email_id" claim: the opaque id of the
	// recovery email that opened the session, on every access token whose
	// amr is ["recovery_email"] and on a purpose ticket that interrupted such
	// a session, so whatever the token does stays tied to that address and
	// ends with it. It names no address. Every other token has none.
	RecoveryEmailID string `json:"recovery_email_id,omitempty"`
	IssuedAt        int64  `json:"iat"`
	ExpiresAt       int64  `json:"exp"`
}

// ClaimsMap converts the access-token claims plus standard iat/exp into
// the generic claim map [Signer.SignClaims] consumes. Used internally by
// concrete signers; exposed so future backends in other repositories
// can reuse the canonical claim layout.
func (c Claims) ClaimsMap(now time.Time, expiry time.Duration) map[string]any {
	iat := now.Unix()
	exp := now.Add(expiry).Unix()
	m := map[string]any{
		"sub":        c.Sub,
		"email":      c.Email,
		"name":       c.Name,
		"role":       c.Role,
		"tenant":     c.Tenant,
		"avatar_url": c.AvatarURL,
		"iat":        iat,
		"exp":        exp,
	}
	if c.Email != "" {
		m["email_verified"] = c.EmailVerified
	}
	if c.Project != "" {
		m["project"] = c.Project
	}
	if c.IsMinor {
		m["is_minor"] = true
	}
	if c.Anonymous {
		m["anonymous"] = true
	}
	if c.Managed {
		m["managed"] = true
	}
	if c.Kind != "" {
		m["kind"] = c.Kind
	}
	if c.SID != "" {
		m["sid"] = c.SID
	}
	if c.Purpose != "" {
		m["purpose"] = c.Purpose
	}
	if c.Binding != "" {
		m["bnd"] = c.Binding
	}
	if c.AuthTime > 0 {
		m["auth_time"] = c.AuthTime
	}
	if len(c.AMR) > 0 {
		m["amr"] = c.AMR
	}
	if c.RecoveryEmailID != "" {
		m["recovery_email_id"] = c.RecoveryEmailID
	}
	if len(c.Audience) > 0 {
		m["aud"] = c.Audience
	}
	if c.Issuer != "" {
		m["iss"] = c.Issuer
	}
	if c.Purpose == "" {
		c.writeOpened(m)
	} else if len(c.Carried) > 0 {
		m["carried"] = c.Carried
	}
	return m
}

// writeOpened puts what the session behind the token opens into its claim map,
// each claim only when it says something.
func (c Claims) writeOpened(m map[string]any) {
	if c.Opens != "" {
		m["opens"] = c.Opens
	}
	if c.TenantRole != "" {
		m["tenant_role"] = c.TenantRole
	}
	if len(c.TenantDuties) > 0 {
		m["tenant_duties"] = c.TenantDuties
	}
	if c.BreakGlass {
		m["break_glass"] = true
	}
	if c.Child {
		m["child"] = true
	}
}

// VerifyAccessToken verifies an RS256 access token against the supplied
// [KeyProvider] and returns its claims. The token must carry a "kid"
// header that matches a key the provider publishes. Tokens without
// "kid" or with an unknown "kid" are rejected.
//
// If expectedTenant is non-empty, the token's "tenant" claim must match
// it exactly; otherwise the token is rejected. Passing an empty
// expectedTenant disables the cross-tenant check.
//
// Audience handling:
//   - If expectedAudience is empty, the "aud" claim is not inspected.
//   - If expectedAudience is non-empty and the token's "aud" claim is
//     present, it must contain expectedAudience (a token MAY carry
//     multiple audiences — the check passes when any of them matches).
//   - If expectedAudience is non-empty and the token has no "aud"
//     claim, the token is rejected only when requireAudience is true.
//     This gives callers a one-deploy migration window: ship the
//     verifier with requireAudience=false, wait for all minted tokens
//     to carry "aud", then flip requireAudience=true.
//   - A token whose "aud" claim is present but does not contain
//     expectedAudience is ALWAYS rejected, regardless of
//     requireAudience.
//
// Tokens with a missing or zero "exp" claim are explicitly rejected:
// the underlying lestrrat-go jwt library treats an absent exp as
// "no expiration", which would otherwise produce unbounded-lifetime
// tokens.
//
// A token carrying a non-empty `purpose` claim is REFUSED here: a purpose
// token is proof of one interrupted flow, never of a session. The rule lives
// in the shared verifier rather than in each caller so it holds on every
// transport — the HTTP middlewares, a native-gRPC host's own interceptor
// (see docs/embedding.md), and any downstream service verifying identity's
// tokens through the published JWKS. Use VerifyPurposeToken to verify a
// ticket on the one flow that redeems it.
func VerifyAccessToken(tokenStr string, kp KeyProvider, expectedTenant, expectedAudience string, requireAudience bool) (*Claims, error) {
	claims, err := verifyToken(tokenStr, kp, expectedTenant, expectedAudience, requireAudience)
	if err != nil {
		return nil, err
	}
	if claims.Purpose != "" {
		return nil, fmt.Errorf("%w: purpose=%q", ErrTokenPurpose, claims.Purpose)
	}
	return claims, nil
}

// VerifyPurposeToken verifies a single-purpose bearer ticket and requires its
// `purpose` claim to equal wantPurpose. It is the only way to get a
// purpose-bearing token past verification, so the flow that redeems a ticket
// names the purpose it expects and cannot be handed a ticket minted for a
// different one.
func VerifyPurposeToken(
	tokenStr string, kp KeyProvider, expectedTenant, expectedAudience string, requireAudience bool, wantPurpose string,
) (*Claims, error) {
	if wantPurpose == "" {
		return nil, errors.New("VerifyPurposeToken: wantPurpose is required")
	}
	// An ID token is a relying party's, never a ticket this service redeems.
	if wantPurpose == IDTokenPurpose {
		return nil, errors.New("VerifyPurposeToken: an ID token is not a purpose ticket")
	}
	claims, err := verifyToken(tokenStr, kp, expectedTenant, expectedAudience, requireAudience)
	if err != nil {
		return nil, err
	}
	if claims.Purpose != wantPurpose {
		return nil, fmt.Errorf("token purpose=%q, want %q", claims.Purpose, wantPurpose)
	}
	return claims, nil
}

// verifyToken is the shared signature/claims verification both entry points
// run. It is deliberately unexported: everything outside this file goes
// through one of the two, so no caller can skip the purpose decision.
func verifyToken(tokenStr string, kp KeyProvider, expectedTenant, expectedAudience string, requireAudience bool) (*Claims, error) {
	return verifyTokenProfile(tokenStr, kp, expectedTenant, expectedAudience, requireAudience, "JWT")
}

func verifyTokenProfile(tokenStr string, kp KeyProvider, expectedTenant, expectedAudience string, requireAudience bool, profile string) (*Claims, error) {
	tokenBytes := []byte(tokenStr)
	key, err := verificationKey(tokenBytes, kp, profile)
	if err != nil {
		return nil, err
	}

	clock := clockOf(kp)
	tok, err := jwtoken.Parse(
		tokenBytes,
		jwtoken.WithKey(jwa.RS256, key),
		jwtoken.WithValidate(true),
		jwtoken.WithClock(clock),
	)
	if errors.Is(err, jwtoken.ErrTokenExpired()) {
		return nil, fmt.Errorf("verifying token: %w: %w", ErrTokenExpired, err)
	}
	if err != nil {
		return nil, fmt.Errorf("verifying token: %w", err)
	}

	exp := tok.Expiration()
	if exp.IsZero() {
		return nil, errors.New("token missing or zero expiration")
	}
	if clock.Now().After(exp) {
		return nil, ErrTokenExpired
	}

	claims := &Claims{}
	claims.IssuedAt = tok.IssuedAt().Unix()
	claims.ExpiresAt = exp.Unix()

	if v, ok := tok.Get("sub"); ok {
		claims.Sub, _ = v.(string)
	}
	// A token without a subject is never a valid ACCESS token — every
	// mint path stamps sub. Rejecting here keeps other token species
	// signed by the same keys (e.g. audience-marked assurance tokens)
	// from ever passing as an authenticated user in a deployment that
	// leaves audience checking unconfigured.
	if claims.Sub == "" {
		return nil, errors.New("token missing sub claim")
	}
	if v, ok := tok.Get("email"); ok {
		claims.Email, _ = v.(string)
	}
	if v, ok := tok.Get("email_verified"); ok {
		claims.EmailVerified, _ = v.(bool)
	}
	if v, ok := tok.Get("name"); ok {
		claims.Name, _ = v.(string)
	}
	if v, ok := tok.Get("role"); ok {
		claims.Role, _ = v.(string)
	}
	if v, ok := tok.Get("tenant"); ok {
		claims.Tenant, _ = v.(string)
	}
	if v, ok := tok.Get("project"); ok {
		claims.Project, _ = v.(string)
	}
	if v, ok := tok.Get("avatar_url"); ok {
		claims.AvatarURL, _ = v.(string)
	}
	if v, ok := tok.Get("sid"); ok {
		claims.SID, _ = v.(string)
	}
	if v, ok := tok.Get("purpose"); ok {
		claims.Purpose, _ = v.(string)
	}
	if v, ok := tok.Get("bnd"); ok {
		claims.Binding, _ = v.(string)
	}
	if v, ok := tok.Get("auth_time"); ok {
		claims.AuthTime = numericClaim(v)
	}
	if v, ok := tok.Get("amr"); ok {
		claims.AMR = stringsClaim(v)
	}
	if v, ok := tok.Get("recovery_email_id"); ok {
		claims.RecoveryEmailID, _ = v.(string)
	}
	if v, ok := tok.Get("is_minor"); ok {
		claims.IsMinor, _ = v.(bool)
	}
	if v, ok := tok.Get("anonymous"); ok {
		claims.Anonymous, _ = v.(bool)
	}
	if v, ok := tok.Get("managed"); ok {
		claims.Managed, _ = v.(bool)
	}
	if v, ok := tok.Get("kind"); ok {
		claims.Kind, _ = v.(string)
	}
	claims.Audience = tok.Audience()
	claims.Issuer = tok.Issuer()
	if err := claims.readOpened(tok, tokenBytes); err != nil {
		return nil, err
	}

	if expectedTenant != "" && claims.Tenant != expectedTenant {
		return nil, fmt.Errorf("tenant mismatch: token tenant=%q expected=%q", claims.Tenant, expectedTenant)
	}

	if expectedAudience != "" {
		if len(claims.Audience) == 0 {
			if requireAudience {
				return nil, fmt.Errorf("%w: audience missing: expected=%q", ErrTokenAudience, expectedAudience)
			}
		} else {
			matched := false
			for _, a := range claims.Audience {
				if a == expectedAudience {
					matched = true
					break
				}
			}
			if !matched {
				return nil, fmt.Errorf("%w: audience mismatch: token aud=%v expected=%q", ErrTokenAudience, claims.Audience, expectedAudience)
			}
		}
	}

	return claims, nil
}

// readOpened reads what the session behind a verified token opens, and what a
// purpose ticket carries. A claim that is absent leaves its field at zero, as
// in a token minted before the claim existed. One of the wrong form fails the
// token: a verifier that guessed would open what it should not.
func (c *Claims) readOpened(tok jwtoken.Token, tokenBytes []byte) error {
	if v, ok := tok.Get("opens"); ok {
		opens, _ := v.(string)
		if opens != OpensAccount && opens != OpensTenants {
			return errors.New("token opens claim is neither of its two words")
		}
		c.Opens = opens
	}
	if v, ok := tok.Get("tenant_role"); ok {
		if c.TenantRole, ok = v.(string); !ok {
			return errors.New("token tenant_role claim is not a string")
		}
	}
	if v, ok := tok.Get("tenant_duties"); ok {
		// An empty list would read as an admin with every duty, so it is refused.
		c.TenantDuties = stringsClaim(v)
		if list, ok := v.([]any); !ok || len(list) == 0 || len(c.TenantDuties) != len(list) {
			return errors.New("token tenant_duties claim is not a list of duties")
		}
	}
	if v, ok := tok.Get("break_glass"); ok {
		if c.BreakGlass, ok = v.(bool); !ok {
			return errors.New("token break_glass claim is not a boolean")
		}
	}
	if v, ok := tok.Get("child"); ok {
		if c.Child, ok = v.(bool); !ok {
			return errors.New("token child claim is not a boolean")
		}
	}
	if _, ok := tok.Get("carried"); !ok {
		return nil
	}
	if c.Purpose == "" {
		return errors.New("token carries what only a purpose ticket may")
	}
	return c.readCarried(tokenBytes)
}

// readCarried reads what a verified ticket carries as the bytes that were
// signed, so that no number in it is rounded on the way.
func (c *Claims) readCarried(tokenBytes []byte) error {
	msg, err := jws.Parse(tokenBytes)
	if err != nil {
		return fmt.Errorf("reading what a ticket carries: %w", err)
	}
	var payload struct {
		Carried json.RawMessage `json:"carried"`
	}
	if err := json.Unmarshal(msg.Payload(), &payload); err != nil {
		return fmt.Errorf("reading what a ticket carries: %w", err)
	}
	c.Carried = payload.Carried
	return nil
}

// JWKS renders the [KeyProvider]'s public keys as a JWKS document (RFC
// 7517) suitable for serving at /.well-known/jwks.json. Every key the
// provider exposes is included so verifiers can validate tokens minted
// before a rotation completed.
func JWKS(kp KeyProvider) ([]byte, error) {
	set := jwk.NewSet()
	for _, pk := range kp.Keys() {
		key, err := jwk.FromRaw(pk.Key)
		if err != nil {
			return nil, fmt.Errorf("converting public key for kid=%s: %w", pk.KID, err)
		}
		if err := key.Set(jwk.KeyIDKey, pk.KID); err != nil {
			return nil, fmt.Errorf("setting kid: %w", err)
		}
		if err := key.Set(jwk.AlgorithmKey, jwa.RS256); err != nil {
			return nil, fmt.Errorf("setting alg: %w", err)
		}
		if err := key.Set(jwk.KeyUsageKey, "sig"); err != nil {
			return nil, fmt.Errorf("setting use: %w", err)
		}
		if err := set.AddKey(key); err != nil {
			return nil, fmt.Errorf("adding key to set: %w", err)
		}
	}
	return json.Marshal(set)
}

// AssertJWKSIncludesActiveKIDs is a startup sanity check: every
// currently-active kid the signer reports must appear in the JWKS
// document the verifier publishes. Drift here means a third-party
// service that fetched JWKS once cannot validate the next token we
// mint.
//
// Returns an error when (a) JWKS rendering fails, or (b) any active
// kid is missing from the rendered JWKS. Pass the rendered JWKS into a
// startup assertion (cmd/identity/main.go panics on error). Inactive
// (expired-but-still-publishable) keys are NOT required to appear.
func AssertJWKSIncludesActiveKIDs(s Signer, now time.Time) error {
	jwksBytes, err := JWKS(s)
	if err != nil {
		return fmt.Errorf("rendering JWKS: %w", err)
	}
	var doc struct {
		Keys []struct {
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(jwksBytes, &doc); err != nil {
		return fmt.Errorf("decoding rendered JWKS: %w", err)
	}
	published := make(map[string]bool, len(doc.Keys))
	for _, k := range doc.Keys {
		published[k.Kid] = true
	}

	activeKID := s.ActiveKID()
	if activeKID == "" {
		return errors.New("signer has no active kid")
	}
	if !published[activeKID] {
		return fmt.Errorf("signer active kid %q is not in JWKS", activeKID)
	}

	for _, k := range s.Keys() {
		if !k.IsActive(now) {
			continue
		}
		if !published[k.KID] {
			return fmt.Errorf("active kid %q is missing from JWKS", k.KID)
		}
	}
	return nil
}

// extractKID parses the JWS compact serialization and returns the "kid"
// from the protected header, or empty string if not present.
func extractKID(tokenBytes []byte) (string, error) {
	msg, err := jws.Parse(tokenBytes)
	if err != nil {
		return "", err
	}
	sigs := msg.Signatures()
	if len(sigs) == 0 {
		return "", errors.New("no signatures in token")
	}
	headers := sigs[0].ProtectedHeaders()
	return headers.KeyID(), nil
}

// stringsClaim reads an array-of-strings claim in the forms a decoded token
// holds it; an element that is not a string is dropped, and any other value
// reads as none.
func stringsClaim(v any) []string {
	switch vs := v.(type) {
	case []string:
		return vs
	case []any:
		out := make([]string, 0, len(vs))
		for _, e := range vs {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// numericClaim reads a JSON number claim, which a JWT library may decode as
// float64, json.Number or an integer type; anything else reads as zero.
func numericClaim(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case int64:
		return n
	case int:
		return int64(n)
	case json.Number:
		i, _ := n.Int64()
		return i
	default:
		return 0
	}
}

// clockOf is the clock a token is checked on: that of the provider of its
// keys where it has one, else the machine's. A signer on a clock of its own
// is so never refused what it has just signed.
func clockOf(kp KeyProvider) jwtoken.Clock {
	if clock, ok := kp.(jwtoken.Clock); ok {
		return clock
	}
	return jwtoken.ClockFunc(time.Now)
}

func verificationKey(tokenBytes []byte, kp KeyProvider, profile string) (jwk.Key, error) {
	typ, err := tokenType(tokenBytes)
	if err != nil {
		return nil, fmt.Errorf("parsing token headers: %w", err)
	}
	legacyJWT := profile == "JWT" && typ == ""
	if typ != profile && !legacyJWT {
		return nil, errors.New("token profile mismatch")
	}

	kid, err := extractKID(tokenBytes)
	if err != nil {
		return nil, fmt.Errorf("parsing token headers: %w", err)
	}
	if kid == "" {
		return nil, errors.New("token missing kid header")
	}

	pub, ok := kp.Get(kid)
	if !ok {
		return nil, fmt.Errorf("unknown signing key kid=%s", kid)
	}

	key, err := jwk.FromRaw(pub)
	if err != nil {
		return nil, fmt.Errorf("converting public key: %w", err)
	}
	if err := key.Set(jwk.KeyIDKey, kid); err != nil {
		return nil, fmt.Errorf("setting kid: %w", err)
	}
	if err := key.Set(jwk.AlgorithmKey, jwa.RS256); err != nil {
		return nil, fmt.Errorf("setting alg: %w", err)
	}

	return key, nil
}

// tokenType is the typ in the header of a token that has exactly one signature.
func tokenType(token []byte) (string, error) {
	msg, err := jws.Parse(token)
	if err != nil {
		return "", err
	}
	if len(msg.Signatures()) != 1 {
		return "", errors.New("exactly one signature required")
	}
	return msg.Signatures()[0].ProtectedHeaders().Type(), nil
}
