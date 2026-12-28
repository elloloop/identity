package service

import (
	"strings"
	"time"
)

// OAuthOneTimeCodeTTL bounds how long the hosted-callback one-time code
// is valid for. A web app redeems it on the very next page load after the
// 302 to return_to; an app using the code page waits for the human to
// copy the code from the page and paste it in, which a minute covers when,
// as intended, the browser and the app are on the same desk. A tight window
// limits the replay surface. Not config-knobbed: a deployer-tunable here
// would invite someone to widen it into a security hole.
const OAuthOneTimeCodeTTL = 60 * time.Second

// oauthOneTimeCodeBytes is the entropy of a one-time code; the code is
// its hex encoding.
const oauthOneTimeCodeBytes = 32

// pkceBoundOAuthCodePrefix starts every one-time code minted for a sign-in
// whose app sent a code_challenge to /oauth/start. It is not secret and
// grants nothing: it lets the code page show only codes that are useless
// without the app's code_verifier.
const pkceBoundOAuthCodePrefix = "pkce_"

// PKCEBoundOAuthCode reports whether code has the shape of a one-time code
// minted for a sign-in bound to a PKCE challenge. Whether the code exists,
// or is still unspent, only RedeemOAuthCode can tell.
func PKCEBoundOAuthCode(code string) bool {
	random, ok := strings.CutPrefix(code, pkceBoundOAuthCodePrefix)
	if !ok || len(random) != 2*oauthOneTimeCodeBytes {
		return false
	}
	for _, c := range []byte(random) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// The error codes the hosted callback hands back to the app as
// return_to?error=<code>. The three account codes are given only for the
// account the provider proved, so they say nothing about any other account;
// access_denied, server_error and temporarily_unavailable are the RFC 6749
// codes. They are part of the wire contract.
const (
	HostedOAuthErrorEmailNotVerified = "email_not_verified"
	HostedOAuthErrorAccountDisabled  = "account_disabled"
	HostedOAuthErrorAccountLocked    = "account_locked"
	HostedOAuthErrorAccessDenied     = "access_denied"
	HostedOAuthErrorServer           = "server_error"
	HostedOAuthErrorUnavailable      = "temporarily_unavailable"
)
