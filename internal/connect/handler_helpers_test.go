package connect

import (
	"net/http"
	"testing"
)

// TestClientIP covers the trusted-proxy resolution order: the
// middleware-set X-Client-IP wins, with X-Forwarded-For then X-Real-Ip
// as fallbacks for tests / pre-middleware paths, and "" when none are
// present.
func TestClientIP(t *testing.T) {
	cases := []struct {
		name string
		hdr  http.Header
		want string
	}{
		{"the resolved address", http.Header{"X-Client-Ip": {"1.1.1.1"}, "X-Forwarded-For": {"2.2.2.2"}}, "1.1.1.1"},
		// The client sends these: without the middleware's address, nothing.
		{"forwarded-for is the client's word", http.Header{"X-Forwarded-For": {"2.2.2.2"}, "X-Real-Ip": {"3.3.3.3"}}, ""},
		{"real-ip is the client's word", http.Header{"X-Real-Ip": {"3.3.3.3"}}, ""},
		{"none present", http.Header{}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := clientIP(tc.hdr); got != tc.want {
				t.Fatalf("clientIP() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAuthenticatedUserIDAndUserAgent(t *testing.T) {
	h := http.Header{"X-Authenticated-User-Id": {"user-1"}, "User-Agent": {"non-human-identity/1.0"}}
	if got := authenticatedUserID(h); got != "user-1" {
		t.Fatalf("authenticatedUserID() = %q, want %q", got, "user-1")
	}
	if got := clientUserAgent(h); got != "non-human-identity/1.0" {
		t.Fatalf("clientUserAgent() = %q, want %q", got, "non-human-identity/1.0")
	}
	// Absent headers return "".
	if got := authenticatedUserID(http.Header{}); got != "" {
		t.Fatalf("authenticatedUserID(empty) = %q, want \"\"", got)
	}
}
