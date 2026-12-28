package grantweb

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"google.golang.org/genproto/googleapis/rpc/errdetails"

	"github.com/elloloop/identity/internal/grant"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

// wrong is an error as the standards write it (RFC 6749, 5.2).
type wrong struct {
	Error       string `json:"error"`
	Description string `json:"error_description,omitempty"`
}

// serverError is what is said of a fault of this service, and nothing more.
const serverError = "server_error"

// namesBasic is what an answer to a wrong proof says of the way to try again (RFC 7617).
const namesBasic = `Basic realm="oauth"`

// usualWait is when a program that asked too often may ask again, where the refusal does not say. What is counted here
// is counted by the minute.
const usualWait = time.Minute

// writeError answers a program with what is wrong, and writes down what the program is not told. proof says that it sent
// something to show who it is: where that is wrong, the answer names the way to send another.
func (s *Web) writeError(w http.ResponseWriter, r *http.Request, err error, proof bool) {
	refused, ok := errors.AsType[*identity.Refusal](err)
	if !ok {
		s.writeFault(w, r, err)
		return
	}
	word := grant.WireCode(refused.Reason)
	if word == "" {
		s.writeFault(w, r, fmt.Errorf("no program has a word for %s: %w", refused.Reason, err))
		return
	}
	status := statusOf(word, refused.Code == connect.CodeResourceExhausted)
	if refused.Reason == refusal.ProgramRegistrationOff {
		// RFC 7591 has no word for a server that takes none, so the status says that no other try would do.
		status = http.StatusForbidden
	}
	if status == http.StatusUnauthorized && proof {
		w.Header().Set("WWW-Authenticate", namesBasic)
	}
	if status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", strconv.Itoa(againInSeconds(refused)))
	}
	s.refuse(w, r, refused, status)
}

// refuse answers with a refusal's own word and sentence under a status, and writes its line.
func (s *Web) refuse(w http.ResponseWriter, r *http.Request, refused *identity.Refusal, status int) {
	s.noteRefused(r, refused)
	s.writeJSON(w, status, wrong{Error: grant.WireCode(refused.Reason), Description: plainly(refused.Say)})
}

// noteRefused writes the one line of a refusal. A program that waits for its person asks every few seconds and is told
// the same each time, so that is no line.
func (s *Web) noteRefused(r *http.Request, refused *identity.Refusal) {
	ctx, whom := r.Context(), refused.Whom
	observability.SetRefusal(ctx, refused.Code.String(), string(refused.Reason))
	if refused.Reason == refusal.ProgramCodeWaits || refused.Reason == refusal.ProgramCodeTooSoon {
		return
	}
	refusal.Log(ctx, s.log, refusal.MsgRPC, refused.Reason, refusal.Path(r.URL.Path),
		refusal.ProjectID(identity.ProjectOf(ctx).ID), refusal.TenantID(whom.TenantID),
		refusal.UserID(whom.UserID), refusal.SessionID(whom.SID), zap.String("why", whom.Why))
}

// writeFault answers for a fault of this service. The program learns that there was one, and the log learns the cause.
func (s *Web) writeFault(w http.ResponseWriter, r *http.Request, err error) {
	ctx := r.Context()
	observability.LoggerFor(ctx, s.log).Error("program_answer_failed",
		refusal.ProjectID(identity.ProjectOf(ctx).ID), refusal.Path(r.URL.Path), zap.Error(err))
	observability.MarkFaultLogged(ctx, connect.CodeInternal.String(), err)
	s.writeJSON(w, http.StatusInternalServerError, wrong{Error: serverError})
}

// statusOf returns the status that goes with an error's word.
func statusOf(word string, tooMany bool) int {
	switch word {
	case grant.WireCode(refusal.ProgramProofWrong):
		return http.StatusUnauthorized
	case grant.WireCode(refusal.ProgramSilent):
		if tooMany {
			return http.StatusTooManyRequests
		}
		return http.StatusServiceUnavailable
	case serverError:
		return http.StatusInternalServerError
	default:
		return http.StatusBadRequest
	}
}

// againInSeconds is for how long a program that asked too often should wait, in whole seconds and never none.
func againInSeconds(refused *identity.Refusal) int {
	wait := usualWait
	if says, ok := refused.Detail.(*errdetails.RetryInfo); ok {
		wait = says.GetRetryDelay().AsDuration()
	}
	return max(1, int((wait+time.Second-1)/time.Second))
}

// plainly returns a sentence in the characters that error_description may have: ASCII, with no double quote and no
// backslash (RFC 6749, 5.2).
func plainly(say string) string {
	return strings.Map(func(c rune) rune {
		switch {
		case c == '"' || c == '\u2018' || c == '\u2019':
			return '\''
		case c < ' ' || c > '~' || c == '\\':
			return -1
		default:
			return c
		}
	}, say)
}

// writeJSON writes an answer whole.
func (s *Web) writeJSON(w http.ResponseWriter, status int, answer any) {
	body, err := json.Marshal(answer) // Before anything is sent, so that nothing half made is.
	if err != nil {
		s.log.Error("program_answer_not_written", zap.Error(err))
		w.Header().Set("Cache-Control", "no-store") // What was to be kept is not what is sent.
		status, body = http.StatusInternalServerError, []byte(`{"error":"`+serverError+`"}`)
	}
	w.Header().Set("Content-Type", jsonType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(body) // An error here is a caller who has gone.
}
