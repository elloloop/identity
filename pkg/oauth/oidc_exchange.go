package oauth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// This file is the single home for the OAuth authorization-code → token
// exchange shared by every OIDC-style Exchanger (Google, Microsoft, Apple,
// and the generic OIDC provider). The transport and error-mapping knowledge
// lives here ONCE; each provider file expresses only what is genuinely
// provider-specific (its endpoints, its client authentication, any extra
// request parameters, and its id_token claim rules).

// tokenResponse is the subset of an OAuth token-endpoint response the
// OIDC-style providers consume: id_token (verified downstream), access_token
// (used for a best-effort userinfo fetch) and the code of a provider-signalled
// error. Identity never stores provider tokens for ongoing API access, so what
// else a provider sends is left out, and cannot make an answer unreadable by
// being of another type than expected.
type tokenResponse struct {
	IDToken     string `json:"id_token"`
	AccessToken string `json:"access_token"`
	Error       string `json:"error"`
}

// codeExchangeForm builds the RFC 6749 authorization-code grant request body
// shared by every OIDC-style provider: code, client_id, client_secret,
// redirect_uri, grant_type, and the PKCE code_verifier when present. A
// provider that needs additional parameters (e.g. Microsoft's explicit
// `scope`) sets them on the returned form before calling oidcTokenExchange.
func codeExchangeForm(clientID, clientSecret string, params ExchangeParams) url.Values {
	form := url.Values{}
	form.Set("code", params.Code)
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)
	form.Set("redirect_uri", params.RedirectURI)
	form.Set("grant_type", "authorization_code")
	if params.CodeVerifier != "" {
		form.Set("code_verifier", params.CodeVerifier)
	}
	return form
}

// The error codes of RFC 6749, 4.1.2.1 and 5.2. Only these are put into an error, as whatever else stands where one
// belongs was written by the provider and may repeat what it was sent.
var tokenErrorCodes = []string{
	"invalid_request", "invalid_client", "invalid_grant", "unauthorized_client", "unsupported_grant_type",
	"invalid_scope", "access_denied", "unsupported_response_type", "server_error", "temporarily_unavailable",
}

// oidcTokenExchange POSTs an authorization-code grant to the provider's token
// endpoint and returns the parsed token response. It is the single definition
// of the "POST the form, bound-read the body, map HTTP / JSON / provider
// errors, require an id_token" rule shared by the OIDC-style exchangers. The
// caller supplies the fully-built form (each provider owns its own client
// authentication and any extra parameters); this helper owns only the
// transport and error-mapping knowledge. Every failure wraps
// ErrCodeExchangeFailed so callers map any exchange failure to one safe error.
// Beside it, a provider that is in trouble is ErrUnreachable, and one that does
// not take the client is ErrClientRefused.
func oidcTokenExchange(ctx context.Context, client *http.Client, tokenURL string, form url.Values) (*tokenResponse, error) {
	status, body, err := postTokenForm(ctx, client, tokenURL, form)
	if err != nil {
		return nil, err
	}
	return readTokenResponse(status, body)
}

// postTokenForm sends a form to a token endpoint and returns what it answered, whatever the status.
func postTokenForm(ctx context.Context, client *http.Client, tokenURL string, form url.Values) (status int, body []byte, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, nil, fmt.Errorf("%w: build request: %w", ErrCodeExchangeFailed, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %w: %w", ErrCodeExchangeFailed, ErrUnreachable, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %w: read body: %w", ErrCodeExchangeFailed, ErrUnreachable, err)
	}
	return resp.StatusCode, body, nil
}

// readTokenResponse returns the tokens in what a token endpoint answered, or why there are none. What the provider
// wrote is in none of its errors, so it says of a body that is no JSON only that.
func readTokenResponse(status int, body []byte) (*tokenResponse, error) {
	var tr tokenResponse
	notJSON := json.Unmarshal(body, &tr)
	switch {
	case tr.Error == "invalid_client", tr.Error == "unauthorized_client":
		return nil, fmt.Errorf("%w: %w: %s", ErrCodeExchangeFailed, ErrClientRefused, tr.Error)
	case providerInTrouble(status):
		return nil, fmt.Errorf("%w: %w: provider HTTP %d", ErrCodeExchangeFailed, ErrUnreachable, status)
	case slices.Contains(tokenErrorCodes, tr.Error):
		return nil, fmt.Errorf("%w: provider HTTP %d: %s", ErrCodeExchangeFailed, status, tr.Error)
	case tr.Error != "" || status != http.StatusOK:
		return nil, fmt.Errorf("%w: provider HTTP %d", ErrCodeExchangeFailed, status)
	case notJSON != nil:
		return nil, fmt.Errorf("%w: %w: the answer is not the JSON it should be", ErrCodeExchangeFailed, ErrUnreachable)
	case tr.IDToken == "":
		return nil, fmt.Errorf("%w: provider returned no id_token", ErrCodeExchangeFailed)
	}
	return &tr, nil
}

// providerInTrouble says whether a status is about the provider and not about what it was asked.
func providerInTrouble(status int) bool {
	return status >= http.StatusInternalServerError || status == http.StatusTooManyRequests
}
