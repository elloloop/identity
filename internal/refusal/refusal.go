// Package refusal names why the server refused a call, and logs it.
//
// Every refusal of an authenticated call carries one stable code, a Reason,
// and is logged as one structured line: message MsgAuth from the HTTP
// middleware that judges a token before any handler runs, message MsgRPC from
// the services that judge the call itself. An operator searching the logs
// for "why was this caller refused" matches on the code, which never changes
// meaning, instead of on the error text a client was sent, which is worded for
// the caller and may say less than the log does.
//
// A reason is a decision, not an error type: where the audit trail already
// records a refusal with a reason, the log line carries the same one, from the
// constants here, so the two never disagree.
package refusal

import (
	"context"
	"strings"
	"unicode/utf8"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/elloloop/identity/internal/observability"
)

// The log messages a refusal is written under.
const (
	// MsgAuth is a request the HTTP middleware refused before any handler ran.
	MsgAuth = "auth_refused"
	// MsgRPC is a call a service refused.
	MsgRPC = "rpc_refused"
)

// Reason is the stable code of one kind of refusal. The Catalog lists them
// all, with their meaning; a code is never reused for another meaning.
type Reason string

// Field names of the identifying fields a refusal line carries. Each is
// written only when it is known.
const (
	fieldReason    = "reason"
	fieldProjectID = "project_id"
	fieldTenantID  = "tenant_id"
	fieldUserID    = "user_id"
	fieldSessionID = "session_id"
	fieldGate      = "gate"
	fieldProvider  = "provider"
	fieldPath      = "path"

	fieldTokenProjectID = "token_project_id"
)

// ProjectID is the project the request resolved to, or the one a credential
// named when the refusal is about the two differing.
func ProjectID(id string) zap.Field { return zap.String(fieldProjectID, id) }

// TokenProjectID is the project a refused access token was issued for, when
// that is not the one the request resolved to.
func TokenProjectID(id string) zap.Field { return zap.String(fieldTokenProjectID, id) }

// TenantID is the tenant a refused call acted in or asked to select.
func TenantID(id string) zap.Field { return zap.String(fieldTenantID, id) }

// UserID is the account a refused call was made as, when it is known.
func UserID(id string) zap.Field { return zap.String(fieldUserID, id) }

// SessionID is the session a refused call belonged to, when it is known.
func SessionID(id string) zap.Field { return zap.String(fieldSessionID, id) }

// Gate is the step a session was refused at (a sign-in, a refresh).
func Gate(gate string) zap.Field { return zap.String(fieldGate, gate) }

// The most bytes of a caller's text that a refusal line carries. The text is
// the caller's, and an unauthenticated caller can make it as long as the
// server reads a request line, once per refused request. A provider is a short
// name (google, apple); a path is a service and a method.
const (
	providerMaxBytes = 64
	pathMaxBytes     = 256
)

// bounded is text made valid UTF-8 and cut to max bytes at a character
// boundary.
func bounded(text string, max int) string {
	text = strings.ToValidUTF8(text, "\ufffd")
	if len(text) <= max {
		return text
	}
	cut := max
	for cut > 0 && !utf8.ValidString(text[:cut]) {
		cut--
	}
	return text[:cut]
}

// Provider is the identity provider a refused sign-in came through, as the
// caller named it: a name longer than providerMaxBytes is cut there, at a
// character boundary.
func Provider(name string) zap.Field {
	return zap.String(fieldProvider, bounded(name, providerMaxBytes))
}

// Path is the URL path of a refused request: the RPC it named, for a call.
// A path longer than pathMaxBytes is cut there, at a character boundary.
func Path(path string) zap.Field { return zap.String(fieldPath, bounded(path, pathMaxBytes)) }

// Log writes one refusal: a Warn line under msg (MsgAuth or MsgRPC) carrying
// reason, the active trace id and fields. A reason an unauthenticated caller
// can trigger at will (Sampled) is sampled per message and reason, so a flood
// of one cannot fill the disk or crowd out a line of another; every other
// reason is always written. A field with an empty string value
// is left out, so a caller passes what it has. It never carries a secret on
// its own account: callers pass identifiers, never a token, code, password or
// the text of a request. A nil logger records nothing.
func Log(ctx context.Context, logger *zap.Logger, msg string, reason Reason, fields ...zap.Field) {
	observability.MarkRefusalLogged(ctx, string(reason))
	if logger == nil || !admit(msg, reason) {
		return
	}
	inRequest := observability.OutcomeFromContext(ctx) != nil
	line := make([]zap.Field, 0, len(fields)+5)
	line = append(line, zap.String(fieldReason, string(reason)))
	if inRequest {
		line = append(line, zap.String("reason_code", string(reason)))
	}
	for _, f := range fields {
		if f.Type == zapcore.StringType && f.String == "" {
			continue
		}
		line = append(line, f)
	}
	if traceID := observability.TraceIDFromContext(ctx); traceID != "" {
		line = append(line, zap.String(observability.TraceIDLogField, traceID))
	}
	if inRequest || observability.TraceIDFromContext(ctx) != "" {
		line = append(line, observability.TraceContextField(ctx))
	}
	logger.Warn(msg, line...)
}
