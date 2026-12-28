package ways

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/passwords"
)

// password proves an account by its password. It proves a username that was typed with it, and never an address: that
// somebody knows a password says nothing about who reads the mail.
type password struct{ s *Service }

func (password) Way() string { return identity.WayPassword }

// passwordChallenge is whom a password will be tried on. Tries are accounts, and are looked up while the name is there
// to look up: a project that keeps only a digest of an address has the address itself in the request alone. Username is
// the name typed, where it was one.
type passwordChallenge struct {
	Tries    []string `json:"tries,omitempty"`
	Username string   `json:"username,omitempty"`
}

// Ask finds the accounts the password may belong to, and says nothing of them: the answer is the same whether there is
// one or none.
func (w password) Ask(ctx context.Context, a identity.ProofAttempt, st identity.Start) (identity.Asked, error) {
	challenge, err := w.whom(ctx, a.Kind, st)
	if err != nil {
		return identity.Asked{}, err
	}
	a.Challenge, err = keep(challenge)
	if err != nil {
		return identity.Asked{}, err
	}
	return identity.Asked{Attempt: a}, nil
}

// whom looks up whose password is asked for. A name's holder and its former one are both read every time, so that
// asking takes as long whoever has the name.
func (w password) whom(ctx context.Context, kind string, st identity.Start) (passwordChallenge, error) {
	if st.Address == "" {
		if st.UserID == "" {
			return passwordChallenge{}, errors.New("a password was asked for without a name and without an account")
		}
		return passwordChallenge{Tries: []string{st.UserID}}, nil
	}
	n, err := w.s.Names.Typed(ctx, kind, st.Address)
	if err != nil {
		return passwordChallenge{}, err
	}
	holder, err := w.s.Accounts.Holder(ctx, n)
	if err != nil {
		return passwordChallenge{}, fmt.Errorf("finding the account of a name: %w", err)
	}
	if n.Kind == identity.KindUsername {
		return passwordChallenge{Tries: tried(holder, "", st.UserID), Username: n.Value}, nil
	}
	once, err := w.s.Names.Once(ctx, n)
	if err != nil {
		return passwordChallenge{}, fmt.Errorf("finding who had an address before: %w", err)
	}
	return passwordChallenge{Tries: tried(holder, once, st.UserID)}, nil
}

// Check tries the password on each account it may belong to. A wrong one, a locked account, an account without a
// password and a name nobody has all take as long and say the same. What the account may do is asked only after its
// password was right, and by others.
//
// The holder of the name comes first, so a password that the former holder has too opens the holder's account.
func (w password) Check(ctx context.Context, a identity.ProofAttempt, answer identity.Answer) (identity.Proven, error) {
	challenge, err := kept[passwordChallenge](a)
	if err != nil {
		return identity.Proven{}, err
	}
	places := w.s.places(ctx)
	tries := challenge.Tries[:min(places, len(challenge.Tries))]
	users := make([]*identity.User, places)
	for i, id := range tries {
		users[i], err = w.s.Names.User(ctx, id)
		if err != nil {
			return identity.Proven{}, fmt.Errorf("reading an account to try a password on: %w", err)
		}
	}
	fitted := w.s.fitting(users, answer.Password)
	if fitted == nil {
		return identity.Proven{}, passwordRefused(tries)
	}
	proven := identity.Proven{
		Way:    identity.WayPassword,
		UserID: fitted.ID,
		Spend:  w.spend(fitted.ID, fitted.PasswordHash),
	}
	if challenge.Username != "" {
		proven.Names = []identity.Name{{Kind: identity.KindUsername, Value: challenge.Username}}
	}
	return proven, nil
}

// spend holds the password still until the proof is finished. A password that was changed, or an account that other
// guesses locked, after the answer was checked signs nobody in.
func (w password) spend(userID, hash string) func(context.Context) error {
	return func(ctx context.Context) error {
		still, err := w.s.Credentials.PasswordStill(ctx, userID, hash)
		if err != nil {
			return fmt.Errorf("holding a password still: %w", err)
		}
		if !still {
			return refuse(refusal.PasswordAnswerWrong)
		}
		return nil
	}
}

// longestPassword is how many bytes of a password its hash reads. None is kept that is longer, so a longer one is
// wrong, also where it begins with the right one.
const longestPassword = 72

// fitting returns the first of users the password opens, or nil. A nil among users is a place nobody has. One hash is
// compared for each place, and also after one fitted, so that no answer comes sooner than another.
func (s *Service) fitting(users []*identity.User, typed string) *identity.User {
	now := s.now()
	possible := typed != "" && len(typed) <= longestPassword
	var first *identity.User
	for _, user := range users {
		if !usable(user, now) {
			passwords.Verify(typed, s.dummy())
			continue
		}
		if passwords.Verify(typed, user.PasswordHash) && possible && first == nil {
			first = user
		}
	}
	return first
}

// passwordRefused refuses a password, and names the accounts it was tried on for whoever counts wrong answers. The
// caller is not told of them.
func passwordRefused(tries []string) error {
	err := refuse(refusal.PasswordAnswerWrong)
	var refused *identity.Refusal
	if errors.As(err, &refused) {
		return refused.OnAccounts(tries...)
	}
	return err
}

// tried lists the accounts a password may open for a name, the one that holds it first.
//
// An identifier that is only offered to its account, or suspended, names nobody: a password must not open more than the
// name itself would. once is the account a company took the address back from. of is the account of a session or of an
// earlier step, and leaves only itself, where it is among them at all.
func tried(holder *identity.Identifier, once, of string) []string {
	var accounts []string
	if holder != nil && (holder.State == identity.IdentifierUnproved || holder.State == identity.IdentifierActive) {
		accounts = append(accounts, holder.UserID)
	}
	if once != "" && !slices.Contains(accounts, once) {
		accounts = append(accounts, once)
	}
	if of == "" {
		return accounts
	}
	if slices.Contains(accounts, of) {
		return []string{of}
	}
	return nil
}

// places is how many accounts a password is tried on, whoever has the name. While an address that was taken back still
// finds its former holder, there may be two.
func (s *Service) places(ctx context.Context) int {
	if identity.ProjectOf(ctx).Ways.Times.NewAddressDays > 0 {
		return 2
	}
	return 1
}

// usable says whether an account can be opened by a password now. A lock that is over is none. The status is not looked
// at: a closed account with the right password is told so, by whoever opens the session.
func usable(u *identity.User, nowMs int64) bool {
	return u != nil && !u.IsNonHumanIdentity() && u.PasswordHash != "" && u.LockedUntil <= nowMs
}

// dummyHash returns a hash that no password fits, made once with the cost every other hash has, for a password that has
// no account to be tried on.
var dummyHash = sync.OnceValue(func() string {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		panic(fmt.Errorf("reading random bytes for the dummy hash: %w", err))
	}
	hash, err := passwords.Hash(base64.RawURLEncoding.EncodeToString(secret))
	if err != nil {
		// A made-up string in its place would answer at once, and so tell every name nobody has.
		panic(fmt.Errorf("making the dummy hash: %w", err))
	}
	return hash
})
