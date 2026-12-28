package account

import (
	"context"
	"fmt"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// Me is the caller's own account as the session they came with may read it.
type Me struct {
	User identity.User
	// Language is the one their messages go out in. It is empty where none is known, and for a session that only a
	// company's ways opened.
	Language string
}

// Profile is what somebody changes about themselves. An empty field is left as it is.
type Profile struct {
	Name      string
	AvatarURL string
	Language  string
}

// Me returns the caller's account. A session that only a company's ways opened reads the id, the name, the picture
// and the address it was proved with, and not that there is more: whoever runs a company's mail learns no age from it.
func (s *Service) Me(ctx context.Context) (Me, error) {
	sid := identity.CallerOf(ctx).SID
	u, err := s.d.Reading.User(ctx, sid)
	if err != nil {
		return Me{}, fmt.Errorf("reading the account of a session: %w", err)
	}
	if u == nil {
		return Me{}, accountUnknown()
	}
	missing, err := s.d.Sessions.Own(ctx, sid, false)
	if err != nil {
		return Me{}, fmt.Errorf("asking whether a session opens the person's own space: %w", err)
	}
	if len(missing) > 0 {
		shown := *u
		shown.PasswordHash = ""
		return Me{User: shown}, nil
	}
	return s.whole(ctx, *u)
}

// meNow returns an account as its holder reads it, whatever session they came with.
func (s *Service) meNow(ctx context.Context, userID string) (Me, error) {
	u, err := s.User(ctx, userID)
	if err != nil {
		return Me{}, err
	}
	if u == nil {
		return Me{}, accountUnknown()
	}
	return s.whole(ctx, *u)
}

// whole adds to an account what its holder reads beside it, and takes off what nobody reads.
func (s *Service) whole(ctx context.Context, u identity.User) (Me, error) {
	u.PasswordHash = ""
	if err := s.d.Family.Fill(ctx, &u); err != nil {
		return Me{}, fmt.Errorf("reading the age band of an account: %w", err)
	}
	language, err := s.d.Languages.Of(ctx, u.ID)
	if err != nil {
		return Me{}, fmt.Errorf("reading the language of an account: %w", err)
	}
	return Me{User: u, Language: language}, nil
}

// UpdateProfile changes the caller's name, picture and language.
func (s *Service) UpdateProfile(ctx context.Context, p Profile) (Me, error) {
	name, err := identity.HumanName(p.Name)
	if err != nil {
		return Me{}, err
	}
	picture, err := avatarOf(p.AvatarURL)
	if err != nil {
		return Me{}, err
	}
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		u, err := s.callersAccount(ctx)
		if err != nil {
			return err
		}
		if u.IsNonHumanIdentity() {
			return identity.Refuse(connect.CodePermissionDenied, refusal.AccountNotHuman,
				"A non-human identity has no profile of its own to change.")
		}
		if err := s.show(ctx, u, name, picture); err != nil {
			return err
		}
		if p.Language == "" {
			return nil
		}
		return s.d.Languages.Choose(ctx, u.ID, p.Language)
	})
	if err != nil {
		return Me{}, err
	}
	return s.Me(ctx)
}

// show writes what an account shows of its person, where that is given and new, and tells the project's listeners. Of
// a child the project keeps less about it keeps no picture, and the rest goes through. The caller has the account
// locked.
func (s *Service) show(ctx context.Context, u identity.User, name, picture string) error {
	if picture != "" {
		less, err := s.d.Family.KeepsLess(ctx, &u)
		if err != nil {
			return fmt.Errorf("asking what the project keeps about a person: %w", err)
		}
		if less {
			picture = ""
			store.After(ctx, func(ctx context.Context) {
				observability.LoggerFor(ctx, s.d.Log).Info("profile_picture_dropped", zap.String("user_id", u.ID))
			})
		}
	}
	return s.setShown(ctx, u, name, picture)
}
