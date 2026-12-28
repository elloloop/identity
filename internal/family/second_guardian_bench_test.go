package family

import (
	"context"
	"errors"
	"slices"
	"sync"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// secondMail is one message that was handed over. To is the account it goes to, or the address of a kind that goes to
// one. Link is the secret of its link, which no test may find anywhere else.
type secondMail struct {
	Kind, To, Language string
	Fields             map[string]string
	Link               string
}

// secondNews is the mail that tells a guardian who came to look after a child, or no longer does.
func secondNews(userID, what, guardian, child string) secondMail {
	return secondMail{
		Kind: "guardian_changed", To: userID,
		Fields: map[string]string{"what": what, "guardian": guardian, "child": child},
	}
}

// secondTeller keeps the messages it was asked to send. News counts once its transaction has committed. A link is sent
// while its caller waits, so never inside a transaction. unready is why nothing could be sent now, and fails is what the
// relay answers.
type secondTeller struct {
	identity.Teller
	mu             sync.Mutex
	mails          []secondMail
	unready, fails error
	untold         error // What news that is written comes to.
}

func (t *secondTeller) Tell(ctx context.Context, kind string, about identity.Told) error {
	if !store.Inside(ctx) || about.EventID == "" || about.UserID == "" {
		return errors.New("news is written with the change it tells of, for one event and one account")
	}
	if t.untold != nil {
		return t.untold
	}
	store.After(ctx, func(context.Context) {
		t.keep(secondMail{Kind: kind, To: about.UserID, Language: about.Language, Fields: about.Fields})
	})
	return nil
}

func (t *secondTeller) Now(ctx context.Context, kind string, about identity.Told, secret map[string]string) (identity.Outgoing, error) {
	if store.Inside(ctx) {
		return identity.Outgoing{}, errors.New("nothing is sent while a transaction holds its rows")
	}
	if t.fails != nil {
		return identity.Outgoing{}, t.fails
	}
	t.keep(secondMail{Kind: kind, To: about.Typed, Language: about.Language, Fields: about.Fields, Link: secret["link"]})
	return identity.Outgoing{}, nil
}

func (t *secondTeller) Ready(context.Context, string) error { return t.unready }

func (t *secondTeller) keep(m secondMail) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.mails = append(t.mails, m)
}

// took returns the messages since the last time it was asked, in the order they were sent.
func (t *secondTeller) took() []secondMail {
	t.mu.Lock()
	defer t.mu.Unlock()
	mails := slices.Clone(t.mails)
	t.mails = nil
	return mails
}
