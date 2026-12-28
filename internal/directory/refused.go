package directory

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"sync"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/scim"
)

// auditedEveryMs is how often a directory's refused calls are written to the audit list. Somebody who guesses a token
// sends thousands, and one line that counts them says as much.
const auditedEveryMs = 60_000

// againAfterSeconds is when a directory is asked to send a message again that could not be looked at.
const againAfterSeconds = 30

// refusedCalls is when a directory's refused calls were last written to the audit list, and how many came since.
type refusedCalls struct {
	auditedAtMs int64
	since       int
}

// trail remembers refused calls for each directory that has a token. Only those are kept, so it never grows by what
// somebody types into a path.
type trail struct {
	mu   sync.Mutex
	last map[string]refusedCalls
}

// record counts one refused call, and says whether it is to be written now and how many came before it unwritten.
func (t *trail) record(directory string, nowMs int64) (before int, write bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	kept, there := t.last[directory]
	if there && nowMs-kept.auditedAtMs < auditedEveryMs {
		kept.since++
		t.last[directory] = kept
		return 0, false
	}
	t.last[directory] = refusedCalls{auditedAtMs: nowMs}
	return kept.since, true
}

// refuse answers a request that does not carry the directory's token, and leaves a trace of it: a line in the log for
// each, and in the audit list of that company or project a line now and then with how many there were. The answer is
// the same for every reason.
//
// The line names the directory by what whose has checked, and never by the request's own path. Where the directory has
// no token, or the project is off, there is no audit line: there is nothing to guess, and anybody could fill a list
// with them.
func (s *Service) refuse(ctx context.Context, w http.ResponseWriter, r *http.Request, a asked, reason refusal.Reason) {
	network := observability.SanitizeLogValue(r.Header.Get(clientIPHeader))
	refusal.Log(ctx, s.logger, refusal.MsgAuth, reason,
		refusal.ProjectID(observability.SanitizeLogValue(a.projectID)),
		refusal.TenantID(observability.SanitizeLogValue(a.tenantID)),
		zap.String("base_path", observability.SanitizeLogValue(a.base)),
		zap.String("client_ip", network))
	if reason == refusal.DirectoryTokenMissing || reason == refusal.DirectoryTokenUnknown {
		s.auditRefused(ctx, a, reason, network, observability.SanitizeLogValue(r.UserAgent()))
	}
	w.Header().Set("WWW-Authenticate", "Bearer")
	failed(w, http.StatusUnauthorized, wrongToken)
}

// auditRefused writes a refused call to the audit list of the directory's company or project, or only counts it where
// the last line is not old enough. A list that cannot be written is a fault of ours, and changes nothing about the
// answer: the caller gets nothing either way.
func (s *Service) auditRefused(ctx context.Context, a asked, reason refusal.Reason, network, userAgent string) {
	before, write := s.refused.record(a.projectID+"/"+a.tenantID, s.now())
	if !write {
		return
	}
	details, err := json.Marshal(map[string]any{"reason": string(reason), "refusals_not_recorded": before})
	if err == nil {
		err = s.events.Audit(ctx, identity.AuditEvent{
			EventType: string(audit.EventSCIMAuthFailed), TenantID: a.tenantID,
			IPAddress: network, UserAgent: userAgent, Details: details,
		})
	}
	if err != nil {
		observability.LoggerFor(ctx, s.logger).Error("directory_refusal_not_audited",
			refusal.ProjectID(a.projectID), refusal.TenantID(a.tenantID), zap.Error(err))
	}
}

// unavailable answers a request whose token could not be looked up: the directory tries again, and is not told that
// its token is wrong.
func (s *Service) unavailable(ctx context.Context, w http.ResponseWriter, a asked, err error) {
	observability.LoggerFor(ctx, s.logger).Error("directory_unavailable",
		refusal.ProjectID(a.projectID), refusal.TenantID(a.tenantID), zap.Error(err))
	observability.MarkFaultLogged(ctx, "unavailable", err)
	w.Header().Set("Retry-After", strconv.Itoa(againAfterSeconds))
	failed(w, http.StatusServiceUnavailable, "Please try again.")
}

// failed writes an answer in the form SCIM gives a failure, for a request the provider never sees.
func failed(w http.ResponseWriter, status int, detail string) {
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(status)
	answer := scim.ErrorResponse{Schemas: []string{scim.SchemaError}, Detail: detail, Status: strconv.Itoa(status)}
	_ = json.NewEncoder(w).Encode(answer) // An error here is a caller who has gone, and there is nobody left to tell.
}
