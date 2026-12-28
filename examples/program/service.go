package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// What a program may do at this service. The project's owner registers the same two.
const (
	scopeRead  = "notes:read"
	scopeWrite = "notes:write"
)

// rememberedFor is how long an answer about a token may be used again. What somebody ended goes on that long at most.
const rememberedFor = 10 * time.Second

// service keeps one list of notes for each person and place, and lets programs read and add to it.
type service struct {
	settings settings
	http     *http.Client
	now      func() time.Time

	mu    sync.Mutex
	told  map[[32]byte]told
	notes map[string][]string
}

// worth is what a token is good for now, as the server that gave it says.
type worth struct {
	Active  bool   `json:"active"`
	Subject string `json:"sub"`
	Tenant  string `json:"tenant"`
	Client  string `json:"client_id"`
	Scope   string `json:"scope"`
}

// told is one answer, and until when it is used.
type told struct {
	worth worth
	until time.Time
}

// newService returns a service with no notes.
func newService(s settings, client *http.Client, now func() time.Time) *service {
	return &service{settings: s, http: client, now: now, told: map[[32]byte]told{}, notes: map[string][]string{}}
}

// ServeHTTP answers /notes, and says at /.well-known/oauth-protected-resource where programs may ask.
// Notes belong to the person and place of the token. Where the server that knows tokens is away, nobody is in.
func (s *service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	service := strings.TrimSuffix(s.settings.Service, "/")
	const document = "/.well-known/oauth-protected-resource"
	if r.URL.Path == document {
		writes(w, map[string]any{
			"resource": s.settings.Service, "authorization_servers": []string{s.settings.Issuer},
			"scopes_supported": []string{scopeRead, scopeWrite}, "bearer_methods_supported": []string{"header"},
		})
		return
	}
	if r.URL.Path != "/notes" {
		http.NotFound(w, r)
		return
	}
	need := scopeRead
	switch r.Method {
	case http.MethodGet:
	case http.MethodPost:
		need = scopeWrite
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	refuses := func(status int, word string) {
		challenge := `Bearer resource_metadata="` + service + document + `", scope="` + need + `"`
		if word != "" {
			challenge += `, error="` + word + `"`
		}
		w.Header().Set("WWW-Authenticate", challenge)
		w.WriteHeader(status)
	}
	token, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !found || token == "" || r.URL.Query().Has("access_token") {
		refuses(http.StatusUnauthorized, "")
		return
	}
	network, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		network = r.RemoteAddr
	}
	is, err := s.asks(r.Context(), token, network)
	switch {
	case err != nil:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	case !is.Active:
		refuses(http.StatusUnauthorized, "invalid_token")
		return
	case !slices.Contains(strings.Fields(is.Scope), need):
		refuses(http.StatusForbidden, "insufficient_scope")
		return
	}
	var note []byte
	if r.Method == http.MethodPost {
		if note, err = io.ReadAll(http.MaxBytesReader(w, r.Body, atMost)); err != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
	}
	owner := is.Subject + "\x00" + is.Tenant
	s.mu.Lock()
	if r.Method == http.MethodPost {
		s.notes[owner] = append(s.notes[owner], string(note))
	}
	notes := slices.Clone(s.notes[owner])
	s.mu.Unlock()
	writes(w, map[string]any{"notes": notes})
}

// asks returns what a token is worth, from what it was told in the last seconds or by asking.
// Answers are kept by the token's digest for rememberedFor, the ones that say no too. A fault is not kept.
func (s *service) asks(ctx context.Context, token, network string) (worth, error) {
	digest := sha256.Sum256([]byte(token))
	s.mu.Lock()
	kept, known := s.told[digest]
	s.mu.Unlock()
	if known && s.now().Before(kept.until) {
		return kept.worth, nil
	}
	form := url.Values{"token": {token}, "client_address": {network}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimSuffix(s.settings.Issuer, "/")+"/oauth/introspect", strings.NewReader(form.Encode()))
	if err != nil {
		return worth{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(s.settings.ID), url.QueryEscape(s.settings.Secret))
	res, err := s.http.Do(req)
	if err != nil {
		return worth{}, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return worth{}, errors.New("the server did not say what the token is worth")
	}
	var is worth
	if err := json.NewDecoder(io.LimitReader(res.Body, atMost)).Decode(&is); err != nil {
		return worth{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for key, old := range s.told {
		if !now.Before(old.until) {
			delete(s.told, key)
		}
	}
	for key := range s.told {
		if len(s.told) < mostRemembered {
			break
		}
		delete(s.told, key)
	}
	s.told[digest] = told{worth: is, until: now.Add(rememberedFor)}
	return is, nil
}

// mostRemembered is how many answers are kept at most.
const mostRemembered = 10_000

// writes answers with JSON.
func writes(w http.ResponseWriter, body any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body) // A caller that left changes nothing.
}
