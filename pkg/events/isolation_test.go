package events

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A subscriber gets the payload as it is, signed under the secret of that
// subscription and no other, and any 2xx says that it has it.
func TestHTTPSender_SendsTheSignedPayload(t *testing.T) {
	const payload = `{"id":"ev-1","type":"user.created"}`
	var body []byte
	var header http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		header = r.Header.Clone()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	err := NewHTTPSender(srv.Client()).Deliver(context.Background(),
		&Delivery{EventID: "ev-1", ProjectID: "proj-1", SubscriptionID: "s1", Payload: []byte(payload)},
		Subscription{ID: "s1", ProjectID: "proj-1", URL: srv.URL, Secret: "its own"})
	if err != nil {
		t.Fatalf("204: %v", err)
	}
	if string(body) != payload {
		t.Fatalf("body = %s", body)
	}
	if got := header.Get(EventIDHeader); got != "ev-1" {
		t.Fatalf("%s = %q", EventIDHeader, got)
	}
	if got := header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q", got)
	}
	signature := header.Get(SignatureHeader)
	if !VerifySignature("its own", body, signature) {
		t.Fatalf("the signature %q does not verify under the subscription's secret", signature)
	}
	if VerifySignature("another", body, signature) {
		t.Fatal("the signature verifies under another secret")
	}
}

// The HTTP sender never follows a redirect its client refuses, and never
// echoes the response body into the delivery's error.
func TestHTTPSender_ErrorDoesNotEchoResponseBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, "internal-detail-from-receiver")
	}))
	defer srv.Close()
	err := NewHTTPSender(srv.Client()).Deliver(context.Background(), &Delivery{EventID: "ev-1", Payload: []byte(`{}`)},
		Subscription{ID: "s1", ProjectID: "proj-1", URL: srv.URL, Secret: "k"})
	if err == nil {
		t.Fatal("non-2xx: want error")
	}
	if strings.Contains(err.Error(), "internal-detail-from-receiver") {
		t.Fatalf("error echoes the response body: %v", err)
	}
}

// A delivery that fails before an answer names the endpoint's host, never
// its path or query: a project may put a token there, and the error is
// logged and stored as the delivery's last error.
func TestHTTPSender_ErrorNamesTheHostOnly(t *testing.T) {
	refused := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("connection refused")
	})}
	const endpoint = "https://hooks.example.com/identity/path-secret?token=query-secret"
	err := NewHTTPSender(refused).Deliver(context.Background(), &Delivery{EventID: "ev-1", Payload: []byte(`{}`)},
		Subscription{ID: "s1", ProjectID: "proj-1", URL: endpoint, Secret: "k"})
	if err == nil {
		t.Fatal("want an error")
	}
	for _, banned := range []string{"path-secret", "query-secret", "token="} {
		if strings.Contains(err.Error(), banned) {
			t.Fatalf("error %q repeats %q from the URL", err, banned)
		}
	}
	for _, want := range []string{"hooks.example.com", "Post", "connection refused"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not say %q", err, want)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
