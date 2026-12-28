package appgate

import (
	"cmp"
	"context"
	"slices"
	"sync"
	"sync/atomic"

	"connectrpc.com/connect"
	"go.uber.org/zap"
)

// answer is who is inside a tool, as the identity service last said.
type answer struct {
	SessionID   string `json:"s"`
	Open        bool   `json:"-"`
	UserID      string `json:"u"`
	Name        string `json:"n"`
	Address     string `json:"a"`
	Role        string `json:"r"`
	ExpiresAtMs int64  `json:"e"`
	// AskAgainMs is when it is asked again.
	AskAgainMs int64 `json:"-"`
}

// answerKey is what an answer is about. The network is part of it, as a company may take people from some only.
type answerKey struct {
	tool, session, network string
}

// anyNetwork stands in a key for a session as a whole. What is kept there is a no: the service said it from some network,
// or the person signed out here. It is never asked about.
const anyNetwork = ""

// kept is one answer in memory. Its lock lets one request ask while the others that need the same answer wait for it.
type kept struct {
	mu     sync.Mutex
	answer answer
	// asked says that the identity service has answered at all.
	asked bool
	// left says that the person signed out here, which is a no from every network. It is set before anybody else sees
	// this, and never changes.
	left bool
}

// answers keeps what the identity service said, for as long as it may be used.
type answers struct {
	identity Identity
	log      *zap.Logger
	// away says that the service did not answer the last question, so that an outage is one line in the log and not one
	// for each request.
	away atomic.Bool
	// mu guards kept, the map. Nobody waits for the lock of an answer while holding it.
	mu   sync.Mutex
	kept map[answerKey]*kept
}

// maxKept is how many answers are kept. A gate that has more sweeps out those that are over, and then the oldest.
const maxKept = 100_000

// newAnswers returns an empty memory.
func newAnswers(identity Identity, log *zap.Logger) *answers {
	return &answers{identity: identity, log: log, kept: map[answerKey]*kept{}}
}

// about says whether a session is open now, asking where the last answer is too old. ok is false where there is no
// answer to go by.
//
// inside is what the browser's cookie holds, which this gate or another was told when the person came in. While the
// service does not answer, it stands in for an answer that this gate never had. It never undoes a no: once one was heard
// here, only a yes of the service opens again.
func (a *answers) about(ctx context.Context, tool Tool, inside answer, network string, nowMs int64) (found answer, ok bool) {
	key := answerKey{tool: tool.Name, session: inside.SessionID, network: network}
	k, left := a.entry(key, nowMs)
	if left {
		return closed(inside.SessionID, inside.ExpiresAtMs), true
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if nowMs < k.answer.AskAgainMs {
		return k.answer, true
	}
	last := k.answer
	if !k.asked {
		last = a.unasked(key, inside, nowMs)
	}
	// A browser that hangs up ends no question. It could else keep itself inside by doing so each time.
	asking, done := context.WithTimeout(context.WithoutCancel(ctx), askWaits)
	defer done()
	found, err := a.identity.Check(asking, tool, inside.SessionID, network)
	if err != nil && mayGoOn(err) {
		if !a.away.Swap(true) {
			a.log.Warn("identity_service_away", zap.String("tool", tool.Name), zap.Error(err))
		}
		if last.ExpiresAtMs <= nowMs {
			return answer{}, false
		}
		last.AskAgainMs = min(nowMs+askPause.Milliseconds(), last.ExpiresAtMs)
		k.answer = last
		return last, true
	}
	if a.away.Swap(false) {
		a.log.Info("identity_service_back", zap.String("tool", tool.Name))
	}
	if err != nil {
		// It answered, and does not know this tool's app any more. Somebody has to look.
		a.log.Error("app_not_known", zap.String("tool", tool.Name), zap.Error(err))
	}
	if err != nil || !found.Open {
		found = closed(inside.SessionID, max(last.ExpiresAtMs, inside.ExpiresAtMs))
		a.heardNo(key, last, found)
	}
	found.AskAgainMs = min(found.AskAgainMs, found.ExpiresAtMs)
	k.answer, k.asked = found, true
	return found, true
}

// closed is a no about a session. It is kept until the session would have been over, so that an old cookie is not asked
// about again and again.
func closed(session string, untilMs int64) answer {
	return answer{SessionID: session, ExpiresAtMs: untilMs, AskAgainMs: untilMs}
}

// entry returns what is kept for a key, new where there is none yet, or says that the person signed out of the session
// here.
func (a *answers) entry(key answerKey, nowMs int64) (k *kept, left bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if whole := a.kept[key.whole()]; whole != nil && whole.left {
		return nil, true
	}
	k = a.kept[key]
	if k == nil {
		a.room(nowMs)
		k = &kept{}
		a.kept[key] = k
	}
	return k, false
}

// whole returns the key of the session as a whole.
func (key answerKey) whole() answerKey {
	key.network = anyNetwork
	return key
}

// unasked returns what to go by for a key the service never answered about: what the cookie holds, or no where a no was
// heard about the session from another network.
func (a *answers) unasked(key answerKey, inside answer, nowMs int64) answer {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.kept[key.whole()] != nil {
		return closed(inside.SessionID, inside.ExpiresAtMs)
	}
	inside.Open = inside.ExpiresAtMs > nowMs
	return inside
}

// heardNo keeps a no for the session as a whole, and writes the line where somebody was inside until now.
func (a *answers) heardNo(key answerKey, last, no answer) {
	if last.Open {
		a.log.Info("app_session_closed",
			zap.String("tool", key.tool), zap.String("app_session_id", key.session), zap.String("user_id", last.UserID))
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if whole := a.kept[key.whole()]; whole == nil || !whole.left {
		a.kept[key.whole()] = &kept{answer: no, asked: true}
	}
}

// mayGoOn says whether an error means that the identity service did not answer, and not that it said no. An error that
// is not the service's own, as of a call that failed on its way, reads as Unknown.
//
// ResourceExhausted is a no: the service says it to a gate that sent the wrong secret of an app, or of one that is
// switched off, too many times. Were it an outage, whoever is asked about after that would stay inside.
func mayGoOn(err error) bool {
	switch connect.CodeOf(err) {
	case connect.CodeUnavailable, connect.CodeDeadlineExceeded, connect.CodeCanceled, connect.CodeUnknown,
		connect.CodeInternal, connect.CodeDataLoss, connect.CodeAborted:
		return true
	default:
		return false
	}
}

// forget drops what is kept of a session, and keeps a no in its place, from every network, until it would have been
// over.
func (a *answers) forget(tool, session string, untilMs int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	key := answerKey{tool: tool, session: session, network: anyNetwork}
	a.kept[key] = &kept{answer: closed(session, untilMs), asked: true, left: true}
}

// room makes room for one more answer: it drops those that are over, and then, until a tenth is free, those that would
// be asked again first. A no is among the last of them, as it is not asked again. The caller holds the lock.
func (a *answers) room(nowMs int64) {
	if len(a.kept) < maxKept {
		return
	}
	type live struct {
		key   answerKey
		again int64
	}
	rest := make([]live, 0, len(a.kept))
	for key, k := range a.kept {
		// One that is locked is being asked about just now, and stays.
		if !k.mu.TryLock() {
			continue
		}
		found := k.answer
		k.mu.Unlock()
		if found.ExpiresAtMs <= nowMs {
			delete(a.kept, key)
			continue
		}
		rest = append(rest, live{key: key, again: found.AskAgainMs})
	}
	most := maxKept - maxKept/10
	if len(a.kept) <= most {
		return
	}
	slices.SortFunc(rest, func(x, y live) int { return cmp.Compare(x.again, y.again) })
	for _, one := range rest[:min(len(a.kept)-most, len(rest))] {
		delete(a.kept, one.key)
	}
}
