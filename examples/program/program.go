package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// program acts for one person at one service.
type program struct {
	settings settings
	http     *http.Client
	// show is where the person reads which address to open.
	show io.Writer
}

// places are where the service sends its programs.
type places struct {
	Issuer      string   `json:"issuer"`
	Authorize   string   `json:"authorization_endpoint"`
	Token       string   `json:"token_endpoint"`
	Register    string   `json:"registration_endpoint"`
	Revoke      string   `json:"revocation_endpoint"`
	ByAddress   bool     `json:"client_id_metadata_document_supported"`
	Challenges  []string `json:"code_challenge_methods_supported"`
	NamesItself bool     `json:"authorization_response_iss_parameter_supported"`
	Scopes      []string `json:"scopes_supported"`
}

// tokens are what a yes was traded for. They are never printed.
type tokens struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
	Scope   string `json:"scope"`
	Seconds int    `json:"expires_in"`
}

// answer is what came back from the page.
type answer struct {
	code, verifier, back string
}

// acts goes the whole way once: it finds where to ask, says who it is, asks, trades, calls, renews, asks for more where
// the service says that it needs more, and leaves.
// A token that ran out is renewed once, a missing scope is asked for once, and the program leaves at the end.
func (p *program) acts(ctx context.Context) error {
	at, err := p.finds(ctx)
	if err != nil {
		return err
	}
	id, err := p.knows(ctx, at)
	if err != nil {
		return err
	}
	allow := func(scopes []string) (tokens, error) {
		back, err := p.asks(ctx, at, id, scopes)
		if err != nil {
			return tokens{}, err
		}
		return p.trades(ctx, at, url.Values{
			"grant_type": {"authorization_code"}, "code": {back.code}, "code_verifier": {back.verifier},
			"redirect_uri": {back.back}, "client_id": {id},
		})
	}
	held, err := allow([]string{scopeRead})
	if err != nil {
		return err
	}
	defer func() { p.leaves(ctx, at, id, held.Refresh) }()
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		status, challenge, err := p.calls(ctx, method, held.Access)
		if err == nil && status == http.StatusUnauthorized {
			next, refused := p.trades(ctx, at, url.Values{
				"grant_type": {"refresh_token"}, "refresh_token": {held.Refresh}, "client_id": {id},
			})
			if refused != nil {
				if refused.Error() == "invalid_grant" {
					return errors.New("you, or somebody for you, ended this: run it again if you want it back")
				}
				return refused
			}
			held = next
			status, challenge, err = p.calls(ctx, method, held.Access)
		}
		if err == nil && status == http.StatusForbidden && strings.Contains(challenge, "insufficient_scope") {
			more, refused := allow(strings.Fields(parameter(challenge, "scope")))
			if refused != nil {
				return refused
			}
			p.leaves(ctx, at, id, held.Refresh)
			held = more
			status, _, err = p.calls(ctx, method, held.Access)
		}
		if err != nil {
			return err
		}
		if status >= http.StatusMultipleChoices {
			return fmt.Errorf("the service answered %s with %d", method, status)
		}
	}
	return nil
}

// finds asks the service without a token, and follows what it answers to the place that says who may come in.
// The documents must name each other exactly, and the server must take S256 and name itself in answers.
func (p *program) finds(ctx context.Context) (places, error) {
	status, challenge, err := p.calls(ctx, http.MethodGet, "")
	if err != nil {
		return places{}, err
	}
	document := parameter(challenge, "resource_metadata")
	if status != http.StatusUnauthorized || document == "" {
		return places{}, errors.New("the service does not say where to ask")
	}
	var about struct {
		Resource string   `json:"resource"`
		Servers  []string `json:"authorization_servers"`
	}
	if err := p.reads(ctx, document, &about); err != nil {
		return places{}, err
	}
	if about.Resource != p.settings.Service || len(about.Servers) != 1 {
		return places{}, errors.New("the document is not about this service with one server")
	}
	issuer, err := url.Parse(about.Servers[0])
	if err != nil {
		return places{}, err
	}
	issuer.Path = "/.well-known/oauth-authorization-server" + strings.TrimSuffix(issuer.Path, "/")
	var at places
	if err := p.reads(ctx, issuer.String(), &at); err != nil {
		return places{}, err
	}
	switch {
	case at.Issuer != about.Servers[0]:
		return places{}, errors.New("the server's document names another issuer")
	case !slices.Contains(at.Challenges, "S256"):
		return places{}, errors.New("the server takes no S256")
	case !at.NamesItself:
		return places{}, errors.New("the server does not name itself in its answers")
	}
	return at, nil
}

// knows returns the id the program is known by: its own address where the server reads those and it has one, else one
// that it registers now, with the addresses of this computer that it may be answered at.
// It is its own address where the server reads those, and else a public registration made now.
func (p *program) knows(ctx context.Context, at places) (string, error) {
	if at.ByAddress && p.settings.Address != "" {
		return p.settings.Address, nil
	}
	if at.Register == "" {
		return "", errors.New("the server takes no program by its address and registers none")
	}
	body, err := json.Marshal(map[string]any{
		"client_name": "Notes program", "redirect_uris": []string{"http://127.0.0.1/back"},
		"token_endpoint_auth_method": "none", "grant_types": []string{"authorization_code", "refresh_token"},
	})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, at.Register, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	var made struct {
		ID string `json:"client_id"`
	}
	if err := p.takes(req, &made); err != nil {
		return "", err
	}
	if made.ID == "" {
		return "", errors.New("the server registered nothing")
	}
	return made.ID, nil
}

// asks sends the person to the page and waits, on this computer alone, for the browser to come back.
// It listens on this computer alone, and answers one request.
func (p *program) asks(ctx context.Context, at places, id string, scopes []string) (answer, error) {
	var listening net.ListenConfig
	listener, err := listening.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return answer{}, err
	}
	verifier, state := random(), random()
	back := "http://" + listener.Addr().String() + "/back"
	challenge := sha256.Sum256([]byte(verifier))
	page, err := url.Parse(at.Authorize)
	if err != nil {
		return answer{}, errors.Join(err, listener.Close())
	}
	page.RawQuery = url.Values{
		"response_type": {"code"}, "client_id": {id}, "redirect_uri": {back}, "resource": {p.settings.Service},
		"scope": {strings.Join(scopes, " ")}, "state": {state}, "code_challenge_method": {"S256"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])},
	}.Encode()
	type came struct {
		code string
		err  error
	}
	arrivals := make(chan came, 1)
	server := &http.Server{ReadHeaderTimeout: answersWithin, Handler: http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/back" || len(arrivals) > 0 {
				http.NotFound(w, r)
				return
			}
			code, err := arrived(r.URL.Query(), state, at.Issuer)
			select {
			case arrivals <- came{code, err}:
				_, _ = io.WriteString(w, "You can close this page.") // A browser that left changes nothing.
			default:
				http.NotFound(w, r)
			}
		})}
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	defer func() {
		finishing, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		if server.Shutdown(finishing) != nil {
			_ = server.Close() // Nothing more is waited for.
		}
	}()
	if _, err := fmt.Fprintf(p.show, "Open this address:\n%s\n", page); err != nil {
		return answer{}, err
	}
	select {
	case got := <-arrivals:
		return answer{code: got.code, verifier: verifier, back: back}, got.err
	case err := <-served:
		return answer{}, err
	case <-ctx.Done():
		return answer{}, ctx.Err()
	}
}

// arrived reads what the browser brought back.
// Each part must be there once. The words of an error are the server's, and are shown as text.
func arrived(query url.Values, state, issuer string) (string, error) {
	one := func(name string) (string, bool) {
		values := query[name]
		if len(values) != 1 || values[0] == "" {
			return "", false
		}
		return values[0], true
	}
	got, ok := one("state")
	if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(state)) != 1 {
		return "", errors.New("the answer is not to this question")
	}
	if from, ok := one("iss"); !ok || from != issuer {
		return "", errors.New("the answer is not from the server that was asked")
	}
	code, hasCode := one("code")
	word, hasError := one("error")
	switch {
	case hasCode == hasError:
		return "", errors.New("the answer has neither a code nor an error, or both")
	case hasError:
		return "", fmt.Errorf("the server said %q", word)
	}
	return code, nil
}

// trades sends a form to the address for tokens: a code for the first ones, a refresh token for the next.
// An error is the server's word, so that invalid_grant can be told from the rest. No token is in any.
func (p *program) trades(ctx context.Context, at places, form url.Values) (tokens, error) {
	form.Set("resource", p.settings.Service)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, at.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return tokens{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var got tokens
	if err := p.takes(req, &got); err != nil {
		return tokens{}, err
	}
	if got.Access == "" {
		return tokens{}, errors.New("the server gave no token")
	}
	return got, nil
}

// atMost is the most that is read of an answer.
const atMost = 64 << 10

// takes sends a request and reads its JSON answer. A refusal is an error that is the server's word.
func (p *program) takes(req *http.Request, into any) error {
	res, err := p.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	body := json.NewDecoder(io.LimitReader(res.Body, atMost))
	if res.StatusCode >= http.StatusMultipleChoices {
		var refused struct {
			Word string `json:"error"`
		}
		if body.Decode(&refused) != nil || refused.Word == "" {
			return fmt.Errorf("the server answered %d", res.StatusCode)
		}
		return errors.New(refused.Word)
	}
	if err := body.Decode(into); err != nil {
		return errors.New("the answer is no JSON")
	}
	return nil
}

// reads gets a document.
func (p *program) reads(ctx context.Context, address string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	return p.takes(req, into)
}

// calls reads or adds a note, and returns the status and what a refusal asks for.
func (p *program) calls(ctx context.Context, method, token string) (status int, challenge string, err error) {
	var body io.Reader
	if method == http.MethodPost {
		body = strings.NewReader("A note from a program.")
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(p.settings.Service, "/")+"/notes", body)
	if err != nil {
		return 0, "", err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := p.http.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = res.Body.Close() }()
	return res.StatusCode, res.Header.Get("WWW-Authenticate"), nil
}

// leaves takes the refresh token back. Where that fails the person can still end it, so it is only said.
func (p *program) leaves(ctx context.Context, at places, id, refresh string) {
	form := url.Values{"token": {refresh}, "client_id": {id}}
	finishing, cancel := context.WithTimeout(context.WithoutCancel(ctx), answersWithin)
	defer cancel()
	req, err := http.NewRequestWithContext(finishing, http.MethodPost, at.Revoke, strings.NewReader(form.Encode()))
	if err == nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		var res *http.Response
		if res, err = p.http.Do(req); err == nil {
			err = res.Body.Close()
			if res.StatusCode != http.StatusOK {
				err = fmt.Errorf("the server answered %d", res.StatusCode)
			}
		}
	}
	if err != nil {
		_, _ = fmt.Fprintln(p.show, "Leaving did not work, so end it on your account page:", err)
	}
}

// parameter is one value of a WWW-Authenticate header.
func parameter(challenge, name string) string {
	found := regexp.MustCompile(`\b` + name + `="([^"]*)"`).FindStringSubmatch(challenge)
	if found == nil {
		return ""
	}
	return found[1]
}

// random is 32 random bytes as text.
func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // It never fails.
	return base64.RawURLEncoding.EncodeToString(b)
}
