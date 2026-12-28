package refusal

import (
	"sync"
	"time"
)

// A refusal line is the only record of some refusals (a token issued for
// another project, a hosted sign-in on another provider's path) and is the trail of a
// stolen refresh token, so the process-wide log sampler, which counts per
// message and would let a flood of one refusal drop another, never sees
// these lines (IsRefusalMessage). Refusals that a caller with no credential
// can cause at will are sampled here instead, per message and reason, so a
// flood of one fills neither the disk nor the budget of any other reason.
// The reasons that are the only record of an attack or a misconfiguration
// (guarded) are sampled too, but against a generous budget of their own, so a
// flood of one is capped without ever being thinned to the level of a
// scanner's noise. Every other reason is always written: it takes a
// credential to cause, or a call that is limited by the network it comes from.

// Sampling of a high-volume reason: the first sampleInitial lines in each
// sampleWindow are written, then every sampleThereafter-th. These are the
// production logger's own numbers.
const (
	sampleWindow     = time.Second
	sampleInitial    = 100
	sampleThereafter = 100
)

// Sampling of a guarded reason: the same window, a budget ten times larger
// and a tenth as thin once it is spent. The budget of each (message, reason)
// is its own, so a flood of one guarded reason spends neither another's nor a
// high-volume reason's.
const (
	guardedInitial    = 1000
	guardedThereafter = 1000
)

// highVolume are the reasons a caller holding no credential can cause as
// often as it can send a request: a missing, malformed, expired or misdirected
// token, one that looks like an app's or a program's, a refresh token or
// one-time code that is not one, a sign-in state that is not ours, an assertion
// that is garbage or names no key of the project, an identity past its rate
// limit, a machine credential that is none, a request that names two where one
// is asked for, a mail program's sign-in with a name or a password that is not
// right, a directory's call without its token, and what an app sent that is not
// right or no longer good.
var highVolume = map[Reason]bool{
	MissingBearer:         true,
	TokenInvalid:          true,
	TokenExpired:          true,
	TokenAudience:         true,
	TokenPurpose:          true,
	TokenOfAProgram:       true,
	RefreshTokenMissing:   true,
	RefreshTokenInvalid:   true,
	OAuthStateInvalid:     true,
	OAuthCodeInvalid:      true,
	Malformed:             true,
	AssertionInvalid:      true,
	KeyUnknown:            true,
	RateLimited:           true,
	CredentialRefused:     true,
	NamedTwo:              true,
	MailSignInNobody:      true,
	MailSignInWrong:       true,
	MailSignInEnded:       true,
	DirectoryTokenMissing: true,
	DirectoryTokenUnknown: true,
	DirectoryTokenNone:    true,
	DirectoryProjectOff:   true,
	AppUnknown:            true,
	AppStateInvalid:       true,
	AppRequestInvalid:     true,
	AppRequestUnknown:     true,
	AppRequestsTooMany:    true,
	AppSecretWrong:        true,
	AppSecretTries:        true,
	AppSessionEnded:       true,
}

// guarded are the reasons that must not be lost to a flood of cheap refused
// requests, yet that a caller holding no credential can still cause: a token
// issued for another project, the end of a token's session, and a hosted
// sign-in's provider mismatch (the callback is a browser redirect
// anyone can send). They are the only record of the attempt, so they are
// written far longer than a high-volume reason, but not without bound.
var guarded = map[Reason]bool{
	OAuthProviderMismatch: true,
	TokenProjectMismatch:  true,
	SessionRevoked:        true,
}

// Sampled reports whether reason is sampled when it comes in a flood.
func Sampled(reason Reason) bool { return highVolume[reason] || guarded[reason] }

// budget is how many lines of reason a window writes in full, and then which
// of the rest.
func budget(reason Reason) (initial, thereafter int) {
	if guarded[reason] {
		return guardedInitial, guardedThereafter
	}
	return sampleInitial, sampleThereafter
}

// IsRefusalMessage reports whether msg is one a refusal is logged under, for
// a logger that samples by message to leave these lines to Log's own
// sampling.
func IsRefusalMessage(msg string) bool { return msg == MsgAuth || msg == MsgRPC }

type sampleKey struct {
	msg    string
	reason Reason
}

type sampleWindowCount struct {
	start time.Time
	n     int
}

// sampler counts the lines of each (message, reason) in a fixed window.
type sampler struct {
	now    func() time.Time
	mu     sync.Mutex
	counts map[sampleKey]*sampleWindowCount
}

func newSampler(now func() time.Time) *sampler {
	return &sampler{now: now, counts: map[sampleKey]*sampleWindowCount{}}
}

// admit reports whether the next line of reason under msg is to be written.
func (s *sampler) admit(msg string, reason Reason) bool {
	if !Sampled(reason) {
		return true
	}
	now := s.now()
	key := sampleKey{msg: msg, reason: reason}
	s.mu.Lock()
	defer s.mu.Unlock()
	w := s.counts[key]
	if w == nil || now.Sub(w.start) >= sampleWindow {
		w = &sampleWindowCount{start: now}
		s.counts[key] = w
	}
	w.n++
	initial, thereafter := budget(reason)
	return w.n <= initial || (w.n-initial)%thereafter == 0
}

// lines is the sampler Log writes through.
var lines = newSampler(time.Now)

func admit(msg string, reason Reason) bool { return lines.admit(msg, reason) }
