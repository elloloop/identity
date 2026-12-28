package grant

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/elloloop/identity/internal/grant/document"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// registeringMs is the window that a network's registrations are counted in.
const registeringMs = int64(time.Hour / time.Millisecond)

// Register keeps a program that says who it is by itself (RFC 7591). It proves nothing by that, so its name is shown as
// its own word, no company can allow it by name, and its answer goes only to the computer the person sits at, unless the
// project says otherwise.
//
// Nothing it sends is a secret, and it is given none.
func (s *Service) Register(ctx context.Context, body []byte, network string) (Registered, error) {
	settings := identity.ProjectOf(ctx).Ways.Programs
	if !settings.On || !slices.Contains(settings.KnownBy, identity.ProgramByRegistration) {
		return Registered{}, identity.Refuse(connect.CodePermissionDenied, refusal.ProgramRegistrationOff,
			"No program can register itself here.")
	}
	if err := s.mayAsk(ctx, network); err != nil {
		return Registered{}, err
	}
	says, err := document.ReadRegistration(body)
	if err != nil {
		reason := refusal.ProgramRegistrationInvalid
		if errors.Is(err, document.ErrRedirects) {
			reason = refusal.ProgramRedirectInvalid
		}
		return Registered{}, identity.Refuse(connect.CodeInvalidArgument, reason, err.Error())
	}
	now, from := s.now(), networkKey(network)
	row := identity.Program{
		ProjectID: identity.ProjectOf(ctx).ID, ClientID: identity.RegisteredProgramPrefix + identity.NewID(),
		KnownBy: identity.ProgramByRegistration, Name: says.Name, RedirectURIs: append([]string{}, says.RedirectURIs...),
		AuthMethod: AuthNone, ShowsCodes: says.ShowsCodes, ReadAtMs: now, FirstSeenAtMs: now, FirstSeenFrom: from,
	}
	room, err := s.d.Programs.InsertWithin(ctx, row, store.RegistrationLimits{
		FromNetwork: settings.RegistrationsAnHour, SinceMs: now - registeringMs, Unused: s.d.Limits.Unused,
	})
	if err != nil {
		return Registered{}, fmt.Errorf("writing down a program that registers itself: %w", err)
	}
	if !room {
		return Registered{}, identity.Refuse(connect.CodeResourceExhausted, refusal.ProgramRegistrationsTooMany,
			"Too many programs registered themselves. Try again in an hour.").
			With(&errdetails.RetryInfo{RetryDelay: durationpb.New(time.Duration(registeringMs) * time.Millisecond)})
	}
	observability.LoggerFor(ctx, s.d.Log).Info("program_registered",
		refusal.ProjectID(row.ProjectID), zap.String("client_id", row.ClientID))
	s.d.Meters.Registered(ctx)
	return Registered{
		ClientID: row.ClientID, Name: row.Name, RedirectURIs: row.RedirectURIs, ShowsCodes: row.ShowsCodes, AtMs: now,
	}, nil
}

// mayAsk counts what a network asks of a project before anything is read for it: requests, codes to show and
// registrations together.
func (s *Service) mayAsk(ctx context.Context, network string) error {
	if s.d.Network.Allow(limitKey(ctx, networkKey(network)), time.UnixMilli(s.now())) {
		return nil
	}
	return identity.Refuse(connect.CodeResourceExhausted, refusal.ProgramsAskTooOften,
		"There were too many requests from your network. Wait a minute, then try again.")
}

// limitKey names what a limit counts in the project of the call, so that nothing asked of one project shuts another. The
// parts are kept apart by a zero byte, which is in no id, and who is counted comes last: a limiter that is full makes
// room among the keys of the same one.
func limitKey(ctx context.Context, parts ...string) string {
	return strings.Join(append([]string{identity.ProjectOf(ctx).ID}, parts...), "\x00")
}
