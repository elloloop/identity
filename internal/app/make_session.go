package app

import (
	identityconnect "github.com/elloloop/identity/internal/connect"
	"github.com/elloloop/identity/internal/gate"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/session"
	"github.com/elloloop/identity/internal/store"
)

// makeSession makes sessions: who is let in, for how long, and what ends it.
func makeSession(h *host, a *areas) error {
	return put("session", &a.session.Service, session.New, session.Deps{
		DB:         h.db,
		Sessions:   store.NewSessions(h.db),
		Renewals:   store.NewRefreshTokens(h.db),
		Proofs:     store.NewSessionProofs(h.db),
		Visits:     store.NewTenantVisits(h.db),
		Handoffs:   store.NewQRLogins(h.db),
		Visitors:   store.NewVisitors(h.db),
		Places:     store.NewMemberships(h.db),
		Rules:      store.NewTenantRules(h.db),
		Looks:      &a.words,
		NonHumans:  store.NewNonHumanSessions(h.db),
		Attached:   &a.attach,
		Events:     &a.event,
		Teller:     &a.message,
		Apps:       a.opened(),
		People:     &a.account,
		Ages:       &a.family,
		Guardians:  &a.family,
		PublicMail: h.cfg,
		Signer:     h.signer,
		Cache:      remembered{h.cache},
		// A project that is suspended lets nobody in, then one may refuse an account without a name, and a child is asked
		// for last.
		Gates:      append(identityconnect.ProjectGates(), &a.family),
		Settings:   h.own.Keeps,
		Access:     h.own,
		StandsOver: gate.StandsOver,
		Now:        h.now,
		Log:        h.log,
	})
}

// remembered is what this server remembers of live sessions, which is also what the check of every token reads. What
// ends is forgotten there, so its next call is refused at once. A server where every session lasts as long as its token
// remembers none, and has nothing to forget.
type remembered struct{ cache *middleware.SessionCache }

func (r remembered) Invalidate(sid string) { r.cache.Invalidate(sid) }
