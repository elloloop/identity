package apps

import (
	"context"
	"errors"
	"fmt"
	"maps"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/pkg/jwt"
)

// idTokenPurpose is the purpose an id token names, so that nobody takes one for an access token of this service.
const idTokenPurpose = jwt.IDTokenPurpose

// subject is the person that tokens are about, as the owner of the app knows them.
type subject struct {
	known
	// Role is the person's in the app's owner: in that company, or in the project.
	Role string
}

// subjectOf reads the person of an app session. Nil is an account that may not be signed in to any more, or somebody
// who has no place in the company whose app it is.
func (s *Service) subjectOf(ctx context.Context, app identity.App, session identity.AppSession) (*subject, error) {
	knows, err := s.known(ctx, app, session)
	if err != nil || knows == nil {
		return nil, err
	}
	if app.TenantID == "" {
		standing, err := s.d.People.Standing(ctx, session.UserID)
		var gone *identity.Refusal
		if errors.As(err, &gone) {
			return nil, nil //nolint:nilnil // Nil is an account that is gone.
		}
		if err != nil {
			return nil, fmt.Errorf("reading the role of an app's person: %w", err)
		}
		return &subject{known: *knows, Role: standing.Role}, nil
	}
	place, err := s.d.Places.Get(ctx, identity.ProjectOf(ctx).ID, app.TenantID, session.UserID)
	if err != nil {
		return nil, fmt.Errorf("reading the place of an app's person: %w", err)
	}
	if place == nil || place.Status != identity.PlaceActive {
		return nil, nil //nolint:nilnil // Nil is somebody an app is told nothing about.
	}
	return &subject{known: *knows, Role: place.Role}, nil
}

// claimsFor returns what an app is told about a person: what its scopes let it read, and only what its owner knows.
//
// What a person has none of is left out, but for their groups: an app that asked for these gets an empty list, and never
// takes "not said" for "none". No app is told of a company that is not its owner, nor how many there are.
func claimsFor(app *Registered, session identity.AppSession, who subject, scopes []string) map[string]any {
	claims := map[string]any{"sub": session.UserID}
	say := func(name, value string) {
		if value != "" {
			claims[name] = value
		}
	}
	say("app_role", session.AppRole)
	for _, scope := range scopes {
		switch scope {
		case ScopeProfile:
			say("name", who.Account.Name)
			say("preferred_username", who.Account.Username)
			say("picture", who.Account.AvatarURL)
			if !who.Account.UpdatedAt.IsZero() {
				claims["updated_at"] = who.Account.UpdatedAt.Unix()
			}
		case ScopeEmail:
			if who.Address != "" { // It is always one that stands: proved, or given by the company whose domain it is on.
				claims["email"], claims["email_verified"] = who.Address, true
			}
		case ScopeGroups:
			claims["groups"] = append([]string{}, who.Groups...)
		case ScopeRoles:
			say("role", who.Role)
			say("tenant", app.App.TenantID)
		}
	}
	return claims
}

// idClaims returns what an id token says.
//
// Its sid is the id of the app session, which the word that it ended carries too and an app asks about. It is never the
// id of the person's own session.
func idClaims(issuer string, what issuing, nowMs int64) map[string]any {
	client, now := what.App.Client, nowMs/1000
	claims := claimsFor(what.App, what.Session, what.Subject, what.Request.Scopes)
	maps.Copy(claims, map[string]any{
		"iss":       issuer,
		"aud":       client.ID,
		"azp":       client.ID,
		"iat":       now,
		"exp":       min(now+client.IDTokenSeconds, what.Session.ExpiresAtMs/1000),
		"auth_time": what.Request.AuthTimeSec,
		"at_hash":   accessHash(what.Access),
		"sid":       what.Session.ID,
		"purpose":   idTokenPurpose,
	})
	if len(what.Request.AMR) > 0 {
		claims["amr"] = what.Request.AMR
	}
	if what.First && what.Request.Nonce != "" {
		claims["nonce"] = what.Request.Nonce
	}
	return claims
}

// accessHash is at_hash: it ties an id token to the access token it came with.
func accessHash(accessToken string) string { return jwt.AccessTokenHash(accessToken) }
