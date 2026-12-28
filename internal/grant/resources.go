package grant

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// The beginnings of what a service is given to ask with, which say what each is.
const (
	serviceIDPrefix     = "rs_"
	serviceSecretPrefix = "rssec_"
)

// mostResource is how long a resource may be, in bytes.
const mostResource = 2048

// AddService registers a service of a project, and returns the secret it asks with. No later call returns that secret.
func (s *Service) AddService(ctx context.Context, projectID, resource string, settings *ServiceSettings) (row identity.ResourceServer, secret string, err error) {
	var none identity.ResourceServer
	ctx, err = s.in(ctx, projectID)
	if err != nil {
		return none, "", err
	}
	if err := goodResource(resource); err != nil {
		return none, "", err
	}
	// Without settings it takes no program yet.
	says := ServiceSettings{Places: identity.PlacesBoth}
	if settings != nil {
		if err := goodSettings(*settings, identity.ProjectOf(ctx).Look.FirstLanguage()); err != nil {
			return none, "", err
		}
		says = *settings
	}
	scopes, err := scopesColumn(says.Scopes)
	if err != nil {
		return none, "", err
	}
	var bits [12]byte
	_, _ = rand.Read(bits[:]) // As in newSecret.
	secret, kept := newSecret(serviceSecretPrefix)
	now := s.now()
	row = identity.ResourceServer{
		ProjectID: identity.ProjectOf(ctx).ID, ID: serviceIDPrefix + base64.RawURLEncoding.EncodeToString(bits[:]),
		Resource: resource, SecretSHA256: kept, CreatedAtMs: now, SecretSetAtMs: now,
		Name: says.Name, Scopes: scopes, Places: says.Places, NonHuman: says.NonHuman,
		Revision: 1, UpdatedBy: byWhom(ctx), UpdatedAtMs: now,
	}
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		written, taken, err := s.d.Services.Insert(ctx, row, s.d.Limits.Services)
		switch {
		case err != nil:
			return fmt.Errorf("writing a service: %w", err)
		case taken:
			return identity.Refuse(connect.CodeAlreadyExists, refusal.ServiceTaken, "the project already has a service for this resource")
		case !written:
			return identity.Refuse(connect.CodeResourceExhausted, refusal.ServicesTooMany, "the project has the most services it may have")
		}
		return s.noteService(ctx, serviceRegistered, none, row)
	})
	if err != nil {
		return none, "", err
	}
	row.SecretSHA256 = nil
	return row, secret, nil
}

// scopesColumn writes the scopes of a service as they are kept.
func scopesColumn(scopes []identity.ServiceScope) (json.RawMessage, error) {
	if len(scopes) == 0 {
		return json.RawMessage(`[]`), nil
	}
	column, err := json.Marshal(scopes)
	if err != nil {
		return nil, fmt.Errorf("writing the scopes of a service: %w", err)
	}
	return column, nil
}

// ServicesOf lists the services of a project, in the order of their ids. No secret and no digest is in it.
func (s *Service) ServicesOf(ctx context.Context, projectID string) ([]identity.ResourceServer, error) {
	ctx, err := s.in(ctx, projectID)
	if err != nil {
		return nil, err
	}
	rows, err := s.d.Services.All(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading the services of a project: %w", err)
	}
	for i := range rows {
		rows[i].SecretSHA256 = nil
	}
	return rows, nil
}

// UpdateService writes what a service says of itself. A scope that is not in it any more is gone from every program at
// once. A new one is given to none, until a person says yes to it.
//
// A place or a kind of actor that the service no longer takes ends nothing here: every use reads what is there now, and
// the sweep ends what it shuts out.
func (s *Service) UpdateService(ctx context.Context, projectID, id string, settings ServiceSettings, was int64) (identity.ResourceServer, error) {
	var none identity.ResourceServer
	ctx, err := s.in(ctx, projectID)
	if err != nil {
		return none, err
	}
	if err := goodSettings(settings, identity.ProjectOf(ctx).Look.FirstLanguage()); err != nil {
		return none, err
	}
	scopes, err := scopesColumn(settings.Scopes)
	if err != nil {
		return none, err
	}
	var row identity.ResourceServer
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		before, err := s.serviceRow(ctx, id)
		if err != nil {
			return err
		}
		row = before
		row.Name, row.Scopes, row.Places, row.NonHuman = settings.Name, scopes, settings.Places, settings.NonHuman
		row.UpdatedBy, row.UpdatedAtMs = byWhom(ctx), s.now()
		written, err := s.d.Services.Settings(ctx, row, was)
		if err != nil {
			return fmt.Errorf("writing what a service says of itself: %w", err)
		}
		if !written {
			return identity.Refuse(connect.CodeAborted, refusal.ServiceRevisionStale,
				"somebody else has changed this service since it was read")
		}
		row.Revision = was + 1
		return s.noteService(ctx, serviceChanged, before, row)
	})
	if err != nil {
		return none, err
	}
	row.SecretSHA256 = nil
	return row, nil
}

// serviceRow reads one service of the project, and refuses where there is none.
func (s *Service) serviceRow(ctx context.Context, id string) (identity.ResourceServer, error) {
	if !isText(id) {
		return identity.ResourceServer{}, noSuchService()
	}
	row, err := s.d.Services.Get(ctx, id)
	if err != nil {
		return identity.ResourceServer{}, fmt.Errorf("reading a service: %w", err)
	}
	if row == nil {
		return identity.ResourceServer{}, noSuchService()
	}
	return *row, nil
}

func noSuchService() error {
	return identity.Refuse(connect.CodeNotFound, refusal.ServiceUnknown, "there is no such service")
}

// RotateSecret gives a service a new secret, and returns it once. The old one is worth nothing from that moment.
func (s *Service) RotateSecret(ctx context.Context, projectID, id string) (row identity.ResourceServer, secret string, err error) {
	var none identity.ResourceServer
	ctx, err = s.in(ctx, projectID)
	if err != nil {
		return none, "", err
	}
	if !isText(id) {
		return none, "", noSuchService()
	}
	secret, kept := newSecret(serviceSecretPrefix)
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		written, err := s.d.Services.Secret(ctx, id, kept, s.now())
		if err != nil {
			return fmt.Errorf("writing the new secret of a service: %w", err)
		}
		if !written {
			return noSuchService()
		}
		if row, err = s.serviceRow(ctx, id); err != nil {
			return err
		}
		return s.noteService(ctx, serviceNewSecret, row, row)
	})
	if err != nil {
		return none, "", err
	}
	row.SecretSHA256 = nil
	return row, secret, nil
}

// RemoveService removes a service, and ends every grant for it. Its people are told.
//
// What is more than one lot of grants is ended lot by lot before that, so that a service with many can be removed in the
// time a call has: one that is cut short has ended some, and ends the rest when it is sent again. The same resource
// registered again is another service, and none of what was ended comes back.
func (s *Service) RemoveService(ctx context.Context, projectID, id string) error {
	ctx, err := s.in(ctx, projectID)
	if err != nil {
		return err
	}
	service, err := s.serviceRow(ctx, id)
	if err != nil {
		return err
	}
	of := store.ProgramGrantsOf{Resource: service.Resource}
	end := identity.End{Why: endedServiceRemoved, By: byWhom(ctx)}
	lots, err := s.lotsOf(ctx, of)
	if err != nil {
		return err
	}
	if len(lots) > 1 {
		if _, err := s.endRest(ctx, lots[1:], end, ""); err != nil {
			return err
		}
	}
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		// Writing to the row first makes whoever is saying yes to it finish, and keeps the next one waiting. The secret it
		// writes over goes with the row. The row is removed last, as what tells the people reads its name there.
		_, unused := newSecret(serviceSecretPrefix)
		written, err := s.d.Services.Secret(ctx, id, unused, s.now())
		if err != nil {
			return fmt.Errorf("locking a service: %w", err)
		}
		if !written {
			return noSuchService()
		}
		was, err := s.serviceRow(ctx, id)
		if err != nil {
			return err
		}
		if _, err := s.endThese(ctx, of, end, ""); err != nil {
			return err
		}
		if _, err := s.d.Services.Delete(ctx, id); err != nil {
			return fmt.Errorf("removing a service: %w", err)
		}
		return s.noteService(ctx, serviceRemoved, was, identity.ResourceServer{})
	})
}

// goodResource refuses what cannot name a service (RFC 8707): it takes an https address with a host, or a urn, with no
// fragment and no user, that is at most mostResource long and written in characters that can be seen. No white space is
// taken, around it or in it, as a token names it byte for byte.
func goodResource(resource string) error {
	refused := identity.Refuse(connect.CodeInvalidArgument, refusal.ServiceResourceInvalid,
		"a resource is an https address with a host, or a urn, with no user, no fragment and no space")
	unseen := func(r rune) bool { return !isShown(r) || unicode.IsSpace(r) }
	if len(resource) > mostResource || !utf8.ValidString(resource) || slices.ContainsFunc([]rune(resource), unseen) ||
		strings.Contains(resource, "#") {
		return refused
	}
	at, err := url.Parse(resource)
	if err != nil || at.User != nil {
		return refused
	}
	if (at.Scheme == "https" && at.Hostname() != "") || (at.Scheme == "urn" && at.Opaque != "") {
		return nil
	}
	return refused
}

// goodSettings refuses settings that people could not read or that would open something by a mistake.
func goodSettings(settings ServiceSettings, firstLanguage string) error {
	if !plainText(settings.Name, mostNameRunes, false) {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.ServiceInvalid,
			"name: one line of 1 to 100 characters that can be seen")
	}
	switch settings.Places {
	case identity.PlacesBoth, identity.PlacesOwnSpace, identity.PlacesTenants:
	default:
		return identity.Refuse(connect.CodeInvalidArgument, refusal.ServiceInvalid,
			"places: people's own spaces, companies, or both")
	}
	return goodScopes(settings.Scopes, firstLanguage)
}
