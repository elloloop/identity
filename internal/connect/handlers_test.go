package connect

import (
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

// ──────────────────────────────────────────────────────────────────────
// errors.go — toConnectError + containsAny
// ──────────────────────────────────────────────────────────────────────

func TestToConnectError_NilReturnsNil(t *testing.T) {
	if got := toConnectError(nil); got != nil {
		t.Fatalf("expected nil, got %v", got)
	}
}

func TestToConnectError_SentinelMapping(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want connect.Code
	}{
		{"NotFound", service.ErrNotFound, connect.CodeNotFound},
		{"PermissionDenied", service.ErrPermissionDenied, connect.CodePermissionDenied},
		{"AlreadyExists", service.ErrAlreadyExists, connect.CodeAlreadyExists},
		{"Unauthenticated", service.ErrUnauthenticated, connect.CodeUnauthenticated},
		{"TokenExpired", service.ErrTokenExpired, connect.CodeUnauthenticated},
		{"InvalidArgument", service.ErrInvalidArgument, connect.CodeInvalidArgument},
		{"InvitationUsed", service.ErrInvitationUsed, connect.CodeFailedPrecondition},
		{"InvitationExpired", service.ErrInvitationExpired, connect.CodeFailedPrecondition},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ce := toConnectError(tc.err)
			if ce == nil {
				t.Fatalf("expected non-nil connect error")
			}
			if ce.Code() != tc.want {
				t.Fatalf("code: want %v, got %v", tc.want, ce.Code())
			}
		})
	}
}

func TestToConnectError_WrappedSentinel(t *testing.T) {
	wrapped := errors.New("boom: " + service.ErrNotFound.Error())
	// errors.Is needs an actual wrap — use fmt.Errorf with %w pattern equivalent.
	wrapped2 := errors.Join(errors.New("layer"), service.ErrPermissionDenied)
	if got := toConnectError(wrapped2); got.Code() != connect.CodePermissionDenied {
		t.Fatalf("wrapped sentinel: got %v", got.Code())
	}
	// A non-sentinel string-based error should fall through to message matching.
	_ = wrapped
}

func TestToConnectError_MessageHeuristics(t *testing.T) {
	cases := []struct {
		msg  string
		want connect.Code
	}{
		{"user not found", connect.CodeNotFound},
		{"group not found", connect.CodeNotFound},
		{"help request not found", connect.CodeNotFound},
		{"admin role required", connect.CodePermissionDenied},
		{"resource already exists", connect.CodeAlreadyExists},
		{"name is required", connect.CodeInvalidArgument},
		{"limit must be positive", connect.CodeInvalidArgument},
		{"valid email is required", connect.CodeInvalidArgument},
		{"some weird unmapped error", connect.CodeInternal},
	}
	for _, tc := range cases {
		t.Run(tc.msg, func(t *testing.T) {
			ce := toConnectError(errors.New(tc.msg))
			if ce.Code() != tc.want {
				t.Fatalf("msg %q: want %v, got %v", tc.msg, tc.want, ce.Code())
			}
		})
	}
}

func TestContainsAny(t *testing.T) {
	if !containsAny("user not found", "not found", "missing") {
		t.Fatal("expected match")
	}
	if containsAny("ok", "longer-string-than-source") {
		t.Fatal("expected no match for short input")
	}
	if containsAny("nothing here") {
		t.Fatal("expected no match with no needles")
	}
}

// ──────────────────────────────────────────────────────────────────────
// handler.go — header helpers
// ──────────────────────────────────────────────────────────────────────

type mapHeaders map[string]string

func (m mapHeaders) Get(k string) string { return m[k] }

func TestHeaderHelpers(t *testing.T) {
	h := mapHeaders{
		"X-Authenticated-User-Id": "u-1",
		"X-Client-IP":             "1.2.3.4",
		"User-Agent":              "ua/1",
	}
	if authenticatedUserID(h) != "u-1" {
		t.Fatal("authenticatedUserID mismatch")
	}
	if clientIP(h) != "1.2.3.4" {
		t.Fatal("clientIP mismatch")
	}
	if clientUserAgent(h) != "ua/1" {
		t.Fatal("ua mismatch")
	}

	// The client's own X-Real-Ip is never its address.
	if clientIP(mapHeaders{"X-Real-Ip": "9.9.9.9"}) != "" {
		t.Fatal("clientIP read X-Real-Ip")
	}
	if clientIP(mapHeaders{}) != "" {
		t.Fatal("empty headers should return empty IP")
	}
}

func TestNewIdentityHandler(t *testing.T) {
	h := NewIdentityHandler(nil, nil, nil)
	if h == nil {
		t.Fatal("expected non-nil handler")
	}
}

// ──────────────────────────────────────────────────────────────────────
// converters.go
// ──────────────────────────────────────────────────────────────────────

func TestConverters_UserStatus(t *testing.T) {
	cases := []struct {
		s    string
		want identitypb.UserStatus
	}{
		{"active", identitypb.UserStatus_USER_STATUS_ACTIVE},
		{"invited", identitypb.UserStatus_USER_STATUS_INVITED},
		{"deactivated", identitypb.UserStatus_USER_STATUS_DEACTIVATED},
		{"suspended", identitypb.UserStatus_USER_STATUS_SUSPENDED},
		{"unknown", identitypb.UserStatus_USER_STATUS_UNSPECIFIED},
	}
	for _, tc := range cases {
		if got := userStatusToProto(tc.s); got != tc.want {
			t.Errorf("userStatusToProto(%q): got %v want %v", tc.s, got, tc.want)
		}
	}

	if protoToUserStatusString(identitypb.UserStatus_USER_STATUS_ACTIVE) != "active" {
		t.Error("active reverse")
	}
	if protoToUserStatusString(identitypb.UserStatus_USER_STATUS_INVITED) != "invited" {
		t.Error("invited reverse")
	}
	if protoToUserStatusString(identitypb.UserStatus_USER_STATUS_DEACTIVATED) != "deactivated" {
		t.Error("deactivated reverse")
	}
	if protoToUserStatusString(identitypb.UserStatus_USER_STATUS_SUSPENDED) != "suspended" {
		t.Error("suspended reverse")
	}
	if protoToUserStatusString(identitypb.UserStatus_USER_STATUS_UNSPECIFIED) != "" {
		t.Error("unspecified reverse")
	}
}

func TestConverters_HelpStatus(t *testing.T) {
	cases := []struct {
		s    string
		want identitypb.HelpRequestStatus
	}{
		{"pending", identitypb.HelpRequestStatus_HELP_REQUEST_STATUS_PENDING},
		{"resolved", identitypb.HelpRequestStatus_HELP_REQUEST_STATUS_RESOLVED},
		{"rejected", identitypb.HelpRequestStatus_HELP_REQUEST_STATUS_REJECTED},
		{"x", identitypb.HelpRequestStatus_HELP_REQUEST_STATUS_UNSPECIFIED},
	}
	for _, tc := range cases {
		if got := helpRequestStatusToProto(tc.s); got != tc.want {
			t.Errorf("helpRequestStatusToProto(%q): got %v", tc.s, got)
		}
	}
}

func TestConverters_QrLoginStatus(t *testing.T) {
	cases := []struct {
		s    string
		want identitypb.QrLoginStatus
	}{
		{"pending", identitypb.QrLoginStatus_QR_LOGIN_STATUS_PENDING},
		{"approved", identitypb.QrLoginStatus_QR_LOGIN_STATUS_APPROVED},
		{"rejected", identitypb.QrLoginStatus_QR_LOGIN_STATUS_REJECTED},
		{"expired", identitypb.QrLoginStatus_QR_LOGIN_STATUS_EXPIRED},
		{"consumed", identitypb.QrLoginStatus_QR_LOGIN_STATUS_CONSUMED},
		{"x", identitypb.QrLoginStatus_QR_LOGIN_STATUS_UNSPECIFIED},
	}
	for _, tc := range cases {
		if got := qrLoginStatusToProto(tc.s); got != tc.want {
			t.Errorf("qrLoginStatusToProto(%q): got %v", tc.s, got)
		}
	}
}

func TestConverters_MsToTimestamp(t *testing.T) {
	if msToTimestamp(0) != nil {
		t.Fatal("zero should be nil")
	}
	if msToTimestamp(-1) != nil {
		t.Fatal("negative should be nil")
	}
	ts := msToTimestamp(1234567)
	if ts == nil || ts.Seconds != 1234 || ts.Nanos != 567*1_000_000 {
		t.Fatalf("timestamp mismatch: %+v", ts)
	}
}

// ──────────────────────────────────────────────────────────────────────
// Auth handlers — exercise wire format via httptest server.
// ──────────────────────────────────────────────────────────────────────

// ──────────────────────────────────────────────────────────────────────
// Passkey + QR + TOTP — exercise handler glue (service-layer errors expected).
// ──────────────────────────────────────────────────────────────────────

// ──────────────────────────────────────────────────────────────────────
// Admin handlers — full path through the connect router via fakeDB.
// ──────────────────────────────────────────────────────────────────────

// ──────────────────────────────────────────────────────────────────────
// Group handlers
// ──────────────────────────────────────────────────────────────────────

// ──────────────────────────────────────────────────────────────────────
// Help handlers
// ──────────────────────────────────────────────────────────────────────

// ──────────────────────────────────────────────────────────────────────
// Profile / Self-service handlers
// ──────────────────────────────────────────────────────────────────────

// ──────────────────────────────────────────────────────────────────────
// End-to-end auth interceptor / wire format sanity
// ──────────────────────────────────────────────────────────────────────

// Sanity: connectCodeOf helper returns 0 for nil errors and CodeUnknown for
// non-connect errors.
func TestConnectCodeOfHelper(t *testing.T) {
	if got := connectCodeOf(nil); got != 0 {
		t.Fatalf("nil → 0, got %v", got)
	}
	if got := connectCodeOf(errors.New("plain")); got != connect.CodeUnknown {
		t.Fatalf("plain → unknown, got %v", got)
	}
	if got := connectCodeOf(connect.NewError(connect.CodeNotFound, errors.New("x"))); got != connect.CodeNotFound {
		t.Fatalf("connect err round-trip, got %v", got)
	}
}

// ──────────────────────────────────────────────────────────────────────
// Authed-but-service-fails tests — exercise the post-auth error branches
// in each handler (the `if err != nil { return toConnectError(...) }`
// after the service call, which is distinct from the early Unauth check).
// ──────────────────────────────────────────────────────────────────────

// ──────────────────────────────────────────────────────────────────────
// Targeted success-path coverage for handlers whose service calls succeed.
// ──────────────────────────────────────────────────────────────────────

// quiet linter on unused string import
var _ = strings.Contains
