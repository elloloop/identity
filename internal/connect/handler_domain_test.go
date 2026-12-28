package connect

import (
	"errors"
	"testing"

	"connectrpc.com/connect"
)

const authUserHeader = "X-Authenticated-User-Id"

// ── Fakes implementing the exported governance store interfaces ─────────

// ── Harness ─────────────────────────────────────────────────────────────

// withAuth returns a request whose header carries the verified caller id,
// as the auth middleware would inject after verifying the JWT.
func withAuth[T any](msg *T, userID string) *connect.Request[T] {
	req := connect.NewRequest(msg)
	req.Header().Set(authUserHeader, userID)
	return req
}

// ── nil service → Unimplemented ─────────────────────────────────────────

// ── CreateDomain happy path through the handler ─────────────────────────

// ── VerifyDomain happy path through the handler ─────────────────────────

// ── ListTenantDomains happy path ────────────────────────────────────────

// ── SetDomainJoin through the handler ───────────────────────────────────

func requireCode(t *testing.T, err error, want connect.Code) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error with code %v, got nil", want)
	}
	var ce *connect.Error
	if !errors.As(err, &ce) {
		t.Fatalf("expected *connect.Error, got %T: %v", err, err)
	}
	if ce.Code() != want {
		t.Fatalf("code = %v, want %v: %v", ce.Code(), want, err)
	}
}
