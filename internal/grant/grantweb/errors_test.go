package grantweb

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/elloloop/identity/internal/grant"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// webWeb is the handlers with a log a test can read.
func webWeb() (*Web, *observer.ObservedLogs) {
	core, lines := observer.New(zapcore.DebugLevel)
	return New(&webPrograms{}, webPages{}, zap.New(core)), lines
}

// It serves uc.kept, s.secret and s.log.
func TestWriteError(t *testing.T) {
	t.Parallel()
	const say = "What is wrong, in a sentence."
	tooMany := identity.Refuse(connect.CodeResourceExhausted, refusal.ProgramRegistrationsTooMany, say)

	for name, tt := range map[string]struct {
		err    error
		proof  bool
		status int
		word   string
		basic  string
		again  string
		silent bool
	}{
		"a request that lacks something": {
			err:    identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramAnswerInvalid, say),
			status: http.StatusBadRequest, word: "invalid_request",
		},
		"a code that is over": {
			err:    identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramCodeDead, say),
			status: http.StatusBadRequest, word: "invalid_grant",
		},
		"a refusal inside another error": {
			err:    fmt.Errorf("trading a code: %w", identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramCodeDead, say)),
			status: http.StatusBadRequest, word: "invalid_grant",
		},
		"a wrong proof": {
			err:   identity.Refuse(connect.CodeUnauthenticated, refusal.ProgramProofWrong, say),
			proof: true, status: http.StatusUnauthorized, word: "invalid_client", basic: `Basic realm="oauth"`,
		},
		"a proof that is wanted, where none was sent": {
			err:    identity.Refuse(connect.CodeUnauthenticated, refusal.ProgramProofWrong, say),
			status: http.StatusUnauthorized, word: "invalid_client",
		},
		"a proof that was sent, where something else is wrong": {
			err:   identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramCodeDead, say),
			proof: true, status: http.StatusBadRequest, word: "invalid_grant",
		},
		"a host that does not answer": {
			err:    identity.Refuse(connect.CodeUnavailable, refusal.ProgramSilent, say),
			status: http.StatusServiceUnavailable, word: "temporarily_unavailable",
		},
		"asked too often": {
			err:    identity.Refuse(connect.CodeResourceExhausted, refusal.ProgramsAskTooOften, say),
			status: http.StatusTooManyRequests, word: "temporarily_unavailable", again: "60",
		},
		"too many, and for how long": {
			err:    tooMany.With(&errdetails.RetryInfo{RetryDelay: durationpb.New(time.Hour)}),
			status: http.StatusTooManyRequests, word: "temporarily_unavailable", again: "3600",
		},
		"a part of a second is a whole one": {
			err:    tooMany.With(&errdetails.RetryInfo{RetryDelay: durationpb.New(1500 * time.Millisecond)}),
			status: http.StatusTooManyRequests, word: "temporarily_unavailable", again: "2",
		},
		"never at once": {
			err:    tooMany.With(&errdetails.RetryInfo{}),
			status: http.StatusTooManyRequests, word: "temporarily_unavailable", again: "1",
		},
		"nobody registers itself here": {
			err:    identity.Refuse(connect.CodePermissionDenied, refusal.ProgramRegistrationOff, say),
			status: http.StatusForbidden, word: "access_denied",
		},
		"the person said no": {
			err:    identity.Refuse(connect.CodePermissionDenied, refusal.ProgramCodeDenied, say),
			status: http.StatusBadRequest, word: "access_denied",
		},
		"nobody answered yet": {
			err:    identity.Refuse(connect.CodeFailedPrecondition, refusal.ProgramCodeWaits, say),
			status: http.StatusBadRequest, word: "authorization_pending", silent: true,
		},
		"asked again too soon": {
			err:    identity.Refuse(connect.CodeResourceExhausted, refusal.ProgramCodeTooSoon, say),
			status: http.StatusBadRequest, word: "slow_down", silent: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, lines := webWeb()
			w := httptest.NewRecorder()
			s.writeError(w, webAsk(http.MethodPost, grant.TokenPath, "code=c0de"), tt.err, tt.proof)
			assert.Equal(t, tt.status, w.Code)
			assert.Equal(t, map[string]any{"error": tt.word, "error_description": say}, webRead(t, w))
			assert.Equal(t, tt.basic, w.Header().Get("WWW-Authenticate"))
			assert.Equal(t, tt.again, w.Header().Get("Retry-After"))
			if tt.silent {
				assert.Zero(t, lines.Len(), "a program asks again every few seconds")
				return
			}
			require.Equal(t, 1, lines.Len())
			assert.Equal(t, zapcore.WarnLevel, lines.All()[0].Level)
			assert.NotContains(t, webLines(t, lines), "c0de")
		})
	}

	t.Run("the line says who was refused, where and why", func(t *testing.T) {
		t.Parallel()
		s, lines := webWeb()
		s.writeError(httptest.NewRecorder(), webAsk(http.MethodPost, grant.TokenPath, "refresh_token=t0ken&client_secret=s3cret"),
			identity.Refuse(connect.CodePermissionDenied, refusal.ProgramNotLet, say).
				Of(identity.Whom{UserID: "u1", TenantID: "t1", Why: "company_said_no"}), true)
		require.Equal(t, 1, lines.Len())
		line := lines.All()[0]
		assert.Equal(t, refusal.MsgRPC, line.Message)
		assert.Equal(t, map[string]any{
			"reason": string(refusal.ProgramNotLet), "path": grant.TokenPath, "project_id": webProject,
			"tenant_id": "t1", "user_id": "u1", "why": "company_said_no",
		}, line.ContextMap(), "and nothing that was sent")
	})

	for name, err := range map[string]error{
		"a fault": errors.New("the database at 10.0.0.4 is away"),
		"a refusal that the standards have no word for": identity.Refuse(connect.CodeNotFound, refusal.ProgramGrantUnknown,
			"the database at 10.0.0.4 is away"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, lines := webWeb()
			w := httptest.NewRecorder()
			s.writeError(w, webAsk(http.MethodPost, grant.TokenPath, "code=c0de"), err, true)
			assert.Equal(t, http.StatusInternalServerError, w.Code)
			assert.JSONEq(t, `{"error":"server_error"}`, w.Body.String(), "nothing of the cause")
			assert.Empty(t, w.Header().Values("WWW-Authenticate"))
			require.Equal(t, 1, lines.Len())
			assert.Equal(t, zapcore.ErrorLevel, lines.All()[0].Level)
			written := webLines(t, lines)
			assert.Contains(t, written, "10.0.0.4", "the log has the cause")
			assert.Contains(t, written, webProject)
			assert.NotContains(t, written, "c0de")
		})
	}
}

// It serves uc.kept.
func TestStatusOf(t *testing.T) {
	t.Parallel()
	for word, status := range map[string]int{
		"invalid_client":          http.StatusUnauthorized,
		"temporarily_unavailable": http.StatusServiceUnavailable,
		"server_error":            http.StatusInternalServerError,
		"invalid_request":         http.StatusBadRequest,
		"invalid_grant":           http.StatusBadRequest,
		"invalid_scope":           http.StatusBadRequest,
		"invalid_target":          http.StatusBadRequest,
		"unauthorized_client":     http.StatusBadRequest,
		"unsupported_grant_type":  http.StatusBadRequest,
		"authorization_pending":   http.StatusBadRequest,
		"slow_down":               http.StatusBadRequest,
		"expired_token":           http.StatusBadRequest,
		"access_denied":           http.StatusBadRequest,
		"invalid_redirect_uri":    http.StatusBadRequest,
		"invalid_client_metadata": http.StatusBadRequest,
	} {
		assert.Equal(t, status, statusOf(word, false), word)
		if word != "temporarily_unavailable" {
			assert.Equal(t, status, statusOf(word, true), word)
		}
	}
	assert.Equal(t, http.StatusTooManyRequests, statusOf("temporarily_unavailable", true))
}

// It serves uc.kept.
func TestPlainly(t *testing.T) {
	t.Parallel()
	for say, want := range map[string]string{
		"":                         "",
		"The program's code (S2).": "The program's code (S2).",
		`the field "name"`:         "the field 'name'",
		"the program’s ‘name’":     "the program's 'name'",
		`a\b`:                      "ab",
		"one\r\nX-Header: two\x00": "oneX-Header: two",
		"caf\u00e9 \u202e":         "caf ",
	} {
		assert.Equal(t, want, plainly(say))
	}
}

// It serves uc.kept.
func TestWriteJSON(t *testing.T) {
	t.Parallel()
	t.Run("an answer", func(t *testing.T) {
		t.Parallel()
		s, lines := webWeb()
		w := httptest.NewRecorder()
		s.writeJSON(w, http.StatusCreated, askedCode{DeviceCode: "d", UserCode: "u", ExpiresIn: 600, Interval: 5})
		assert.Equal(t, http.StatusCreated, w.Code)
		assert.Equal(t, "application/json", w.Header().Get("Content-Type"))
		assert.Equal(t, "nosniff", w.Header().Get("X-Content-Type-Options"))
		assert.JSONEq(t, `{"device_code":"d","user_code":"u","verification_uri":"","expires_in":600,"interval":5}`, w.Body.String())
		assert.Zero(t, lines.Len())
	})
	t.Run("one that cannot be written", func(t *testing.T) {
		t.Parallel()
		s, lines := webWeb()
		w := httptest.NewRecorder()
		w.Header().Set("Cache-Control", "public, max-age=300")
		s.writeJSON(w, http.StatusOK, map[string]any{"made": func() {}})
		assert.Equal(t, http.StatusInternalServerError, w.Code)
		assert.JSONEq(t, `{"error":"server_error"}`, w.Body.String())
		assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
		assert.Equal(t, 1, lines.Len())
	})
}
