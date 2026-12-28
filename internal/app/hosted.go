package app

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/oauth"
)

const (
	// hostedDeparture and hostedArrival are what a departure and an answer are sealed for, before the provider's name and
	// the proof's id, so that neither opens in the place of another.
	hostedDeparture = "hosted:departure:"
	hostedArrival   = "hosted:arrival:"
	// hostedBound stands before a code that is worth nothing without its app's verifier. The page that shows a code for a
	// person to copy shows no other.
	hostedBound = "pkce_"
)

var errAnswerNotKept = errors.New("the proof is over, or has an answer already")

// hosted is a sign-in with a provider through this server's own pages: an app sends its browser to /oauth/start, and
// gets a short code back at an address of its own, which it redeems for a session. A person can copy that code from a
// page, so it is short, and what the provider answered stays here.
type hosted struct {
	h *host
	a *areas
}

// departure is what goes to the provider and comes back with it, sealed, as the state of the sign-in.
type departure struct {
	ProofID      string `json:"proof"`
	State        string `json:"state"`
	ReturnTo     string `json:"return_to"`
	CSRF         string `json:"csrf"`
	AppChallenge string `json:"app_challenge,omitempty"`
	UntilMs      int64  `json:"until"`
}

// arrival is what is kept on a proof between the provider's answer and the app's redeeming it. Answer is sealed, as a
// provider's code is worth a sign-in until it is used.
type arrival struct {
	SecretSHA256 string `json:"secret_sha256"`
	Answer       string `json:"answer"`
	AppChallenge string `json:"app_challenge,omitempty"`
	UntilMs      int64  `json:"until"`
}

// begin starts the proof and returns the provider's page to send the browser to. The handler has checked returnTo
// against the project's list, and that challenge is one or empty.
func (g hosted) begin(ctx context.Context, provider, callback, returnTo, csrf, challenge, projectKey string) (page string, err error) {
	asked, err := g.a.proof.StartProof(ctx, identity.Start{
		Use: identity.ProofSignIn, Way: identity.WayProvider, Provider: provider, RedirectURI: callback, OwnPage: true,
	})
	if err != nil {
		return "", err
	}
	address, query, err := hostedPage(asked.RedirectURL)
	if err != nil {
		return "", err
	}
	sealed, err := g.seal(ctx, hostedDeparture+provider, departure{
		ProofID:      asked.Attempt.ID,
		State:        query.Get("state"),
		ReturnTo:     returnTo,
		CSRF:         csrf,
		AppChallenge: challenge,
		UntilMs:      asked.Attempt.ExpiresAtMs,
	})
	if err != nil {
		return "", fmt.Errorf("sealing what goes to a provider and comes back: %w", err)
	}
	query.Set("state", oauth.JoinProjectKeyState(projectKey, sealed))
	address.RawQuery = query.Encode()
	return address.String(), nil
}

// back keeps the provider's answer on the proof it is for, and returns the app's address to go to with a code, and the
// token of the browser that is spent with it. denied says that the person or the provider said no.
//
// An error means that no address can be trusted, so the browser goes nowhere. It is the same refusal whatever was
// wrong with the state. Whether the person may sign in is said when the code is redeemed, as only the app can go on
// with a second step.
func (g hosted) back(ctx context.Context, provider, state string, answer identity.Redirect, denied bool, csrfs []string) (target, spent string, err error) {
	_, sealed := oauth.SplitProjectKeyState(state)
	var left departure
	err = g.open(ctx, hostedDeparture+provider, sealed, &left)
	if err != nil && !errors.Is(err, service.ErrProjectSecretUnavailable) {
		return "", "", fmt.Errorf("opening what came back from a provider: %w", err)
	}
	nowMs := g.h.now()
	if err != nil || left.UntilMs <= nowMs || !hostedBrowser(csrfs, left.CSRF) {
		return "", "", identity.Refuse(connect.CodeUnauthenticated, refusal.OAuthStateInvalid,
			"This sign-in was not begun in this browser, or its time is over. Start again.")
	}
	if denied {
		return appendQueryParam(left.ReturnTo, "error", service.HostedOAuthErrorAccessDenied), left.CSRF, nil
	}

	answer.State = left.State
	code, err := g.keep(ctx, left, answer, nowMs)
	if err != nil {
		observability.LoggerFor(ctx, g.h.log).Warn("hosted_answer_not_kept", zap.String("attempt_id", left.ProofID), zap.Error(err))
		//nolint:nilerr // The address is the app's own, so the person goes back to it, and the app says that it failed.
		return appendQueryParam(left.ReturnTo, "error", service.HostedOAuthErrorServer), left.CSRF, nil
	}
	return appendQueryParam(left.ReturnTo, "code", code), left.CSRF, nil
}

// keep keeps an answer on the proof it is for and returns the code that redeems it: the proof's id, and a random half
// of which only the digest is kept. A proof that is over, or has an answer already, is errAnswerNotKept.
func (g hosted) keep(ctx context.Context, left departure, answer identity.Redirect, nowMs int64) (code string, err error) {
	sealed, err := g.seal(ctx, hostedArrival+left.ProofID, answer)
	if err != nil {
		return "", fmt.Errorf("sealing what a provider answered: %w", err)
	}
	half := identity.NewID()
	came, err := json.Marshal(arrival{
		SecretSHA256: hostedDigest(half),
		Answer:       sealed,
		AppChallenge: left.AppChallenge,
		UntilMs:      min(nowMs+service.OAuthOneTimeCodeTTL.Milliseconds(), left.UntilMs),
	})
	if err != nil {
		return "", fmt.Errorf("writing what a provider answered: %w", err)
	}
	kept, err := store.NewProofAttempts(g.h.db).KeepArrival(ctx, identity.ProjectOf(ctx).ID, left.ProofID, came, nowMs)
	if err != nil {
		return "", fmt.Errorf("keeping what a provider answered: %w", err)
	}
	if !kept {
		return "", errAnswerNotKept
	}
	if left.AppChallenge != "" {
		return hostedBound + left.ProofID + half, nil
	}
	return left.ProofID + half, nil
}

// Redeem returns the proof a hosted sign-in began and the provider's answer to it. It uses nothing up: finishing the
// proof does, and tells a call that came twice from a theft.
func (g hosted) Redeem(ctx context.Context, code, verifier string) (proofID string, back identity.Redirect, err error) {
	random, bound := strings.CutPrefix(code, hostedBound)
	var came arrival
	var waits bool
	if service.PKCEBoundOAuthCode(hostedBound + random) { // Any other shape reads no row.
		proofID = random[:len(random)/2]
		if came, waits, err = g.arrivalOf(ctx, proofID); err != nil {
			return "", identity.Redirect{}, err
		}
	}
	if !waits || !came.opensWith(random[len(random)/2:], verifier, bound) {
		return "", identity.Redirect{}, identity.Refuse(connect.CodeUnauthenticated, refusal.OAuthCodeInvalid,
			"the code is invalid or has expired")
	}
	if err := g.open(ctx, hostedArrival+proofID, came.Answer, &back); err != nil {
		return "", identity.Redirect{}, fmt.Errorf("opening what a provider answered: %w", err)
	}
	return proofID, back, nil
}

// arrivalOf returns what a provider answered to a proof, and false where nothing waits to be redeemed.
func (g hosted) arrivalOf(ctx context.Context, proofID string) (came arrival, waits bool, err error) {
	row, err := store.NewProofAttempts(g.h.db).Get(ctx, identity.ProjectOf(ctx).ID, proofID)
	if err != nil {
		return arrival{}, false, fmt.Errorf("reading the proof of a sign-in: %w", err)
	}
	if row == nil || row.Way != identity.WayProvider || row.Use != identity.ProofSignIn {
		return arrival{}, false, nil
	}
	var kept struct {
		Hosted arrival `json:"hosted"`
	}
	if err := json.Unmarshal(row.Challenge, &kept); err != nil {
		return arrival{}, false, fmt.Errorf("reading what a provider answered: %w", err)
	}
	return kept.Hosted, kept.Hosted.UntilMs > g.h.now(), nil
}

// opensWith says whether the half of a code and an app's verifier are the ones an answer waits for. bound says that the
// code itself says it needs a verifier. A verifier that nobody asked for is refused, as the app that sends it believes
// to be protected by it.
func (c arrival) opensWith(half, verifier string, bound bool) bool {
	ours := hostedSame(hostedDigest(half), c.SecretSHA256)
	if c.AppChallenge == "" {
		return ours && verifier == "" && !bound
	}
	return ours && bound && hostedSame(oauth.CodeChallengeS256(verifier), c.AppChallenge)
}

// seal seals a value under the project of the context, for one use alone, in letters that need no escape in an address
// and have no colon, where the project's key is split off.
func (g hosted) seal(ctx context.Context, use string, value any) (string, error) {
	plain, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	sealed, err := g.h.secrets.SealRecordSecret(identity.ProjectOf(ctx).ID, use, string(plain), time.UnixMilli(g.h.now()))
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString([]byte(sealed)), nil
}

// open opens into value what seal sealed under the same project and for the same use. Anything else is
// service.ErrProjectSecretUnavailable.
func (g hosted) open(ctx context.Context, use, sealed string, value any) error {
	kept, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil {
		return service.ErrProjectSecretUnavailable
	}
	plain, err := g.h.secrets.OpenRecordSecret(identity.ProjectOf(ctx).ID, use, string(kept))
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(plain), value)
}

// hostedPage reads the address of a provider's page, which has one state.
//
// The address opens a sign-in for whoever has it, so no error says it, and the one of the parser is left out as it does.
func hostedPage(address string) (*url.URL, url.Values, error) {
	page, err := url.Parse(address)
	if err != nil {
		return nil, nil, errors.New("the address of a provider's page does not parse")
	}
	query, err := url.ParseQuery(page.RawQuery)
	if err != nil {
		return nil, nil, errors.New("the query of a provider's page does not parse")
	}
	if states := query["state"]; len(states) != 1 || states[0] == "" {
		return nil, nil, fmt.Errorf("the address of a provider's page has %d states and needs one", len(states))
	}
	return page, query, nil
}

// hostedBrowser says whether the token a sign-in was begun with is among those a browser has. It looks at every one, so
// the time it takes does not say which was right.
func hostedBrowser(has []string, token string) bool {
	found := false
	for _, one := range has {
		found = hostedSame(one, token) || found
	}
	return found
}

func hostedSame(one, other string) bool {
	return subtle.ConstantTimeCompare([]byte(one), []byte(other)) == 1
}

// hostedDigest is the SHA-256 of a secret, in small hexadecimal digits.
func hostedDigest(secret string) string {
	digest := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(digest[:])
}
