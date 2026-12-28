//go:build browsere2e

package browsere2e

import (
	"context"
	"fmt"
	"testing"

	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/cdproto/webauthn"
	"github.com/chromedp/chromedp"
	"github.com/stretchr/testify/require"
)

// passkeyDeviceName is the label the ceremony registers the virtual
// authenticator under, asserted nowhere but kept out of the JS as a literal.
const passkeyDeviceName = "Virtual Authenticator"

// passkeyEnableVirtualAuthenticator turns on the CDP WebAuthn domain and adds a
// CTAP2 internal virtual authenticator that is backup-ELIGIBLE and
// backup-STATE-set. The backup flags are the whole point: PR #283 dropped the
// BE/BS flags at registration, so the login assertion (which an eligible
// authenticator always marks BE=1) no longer matched the stored credential and
// verification failed. Setting DefaultBackupEligibility/DefaultBackupState true
// reproduces a real platform passkey (e.g. iCloud Keychain) and exercises that
// replay path.
func passkeyEnableVirtualAuthenticator(t *testing.T, ctx context.Context) {
	t.Helper()
	opts := &webauthn.VirtualAuthenticatorOptions{
		Protocol:                    webauthn.AuthenticatorProtocolCtap2,
		Transport:                   webauthn.AuthenticatorTransportInternal,
		HasResidentKey:              true,
		HasUserVerification:         true,
		AutomaticPresenceSimulation: true,
		IsUserVerified:              true,
		DefaultBackupEligibility:    true,
		DefaultBackupState:          true,
	}
	err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		if err := webauthn.Enable().Do(ctx); err != nil {
			return fmt.Errorf("webauthn.Enable: %w", err)
		}
		if _, err := webauthn.AddVirtualAuthenticator(opts).Do(ctx); err != nil {
			return fmt.Errorf("AddVirtualAuthenticator: %w", err)
		}
		return nil
	}))
	require.NoError(t, err, "enable + add backup-eligible virtual authenticator")
}

// passkeyCeremonyResult is the shape the injected JS resolves to. Exactly one of
// (Error) / (AccessToken,...) is populated.
type passkeyCeremonyResult struct {
	Stage        string `json:"stage"`
	Error        string `json:"error"`
	AccessToken  string `json:"accessToken"`
	RefreshToken string `json:"refreshToken"`
	UserEmail    string `json:"userEmail"`
}

// passkeyCeremonyJS runs the entire register→login round-trip of a signed-in
// account from the page's own origin: BeginPasskeyRegistration → navigator.credentials
// .create → CompletePasskeyRegistration → BeginPasskeyLogin → navigator
// .credentials.get → CompletePasskeyLogin. It returns a result object so a
// server-side rejection surfaces as a readable failure with its stage instead
// of a bare timeout.
//
// The WebAuthn options the server emits carry base64url strings (challenge,
// user.id, credential ids); navigator.credentials needs ArrayBuffers, and the
// attestation/assertion must be re-serialized to the standard WebAuthn base64url
// JSON the go-webauthn parser expects. Both conversions live here.
func passkeyCeremonyJS(email, token string) string {
	return fmt.Sprintf(`
(async () => {
  const result = {stage: 'start'};
  const EMAIL = %q, TOKEN = %q, DEVICE = %q;

  function b64urlToBuf(s) {
    s = String(s).replace(/-/g, '+').replace(/_/g, '/');
    while (s.length %% 4) s += '=';
    const bin = atob(s);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes.buffer;
  }
  function bufToB64url(buf) {
    const bytes = new Uint8Array(buf);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  async function rpc(method, body, token) {
    const project = new URLSearchParams(window.location.search).get('project_key');
    const headers = {'Content-Type': 'application/json', 'X-Project-Key': project};
    if (token) headers['Authorization'] = 'Bearer ' + token;
    const r = await fetch('/identity.v1.IdentityService/' + method, {
      method: 'POST', headers, body: JSON.stringify(body),
    });
    let j = {};
    try { j = await r.json(); } catch (e) {}
    return {ok: r.ok, status: r.status, body: j};
  }

  try {
    // 1. Begin registration (authenticated) and run the create ceremony.
    result.stage = 'beginRegistration';
    const br = await rpc('BeginPasskeyRegistration', {deviceName: DEVICE}, TOKEN);
    if (!br.ok) { result.error = 'beginRegistration ' + br.status + ':' + JSON.stringify(br.body); return result; }
    const regChallengeId = br.body.challengeId || br.body.challenge_id;
    const creation = JSON.parse(br.body.optionsJson || br.body.options_json);
    const cpk = creation.publicKey;
    cpk.challenge = b64urlToBuf(cpk.challenge);
    cpk.user.id = b64urlToBuf(cpk.user.id);
    if (Array.isArray(cpk.excludeCredentials)) {
      cpk.excludeCredentials.forEach(c => { c.id = b64urlToBuf(c.id); });
    }
    result.stage = 'credentials.create';
    const att = await navigator.credentials.create({publicKey: cpk});
    const attJSON = JSON.stringify({
      id: att.id,
      rawId: bufToB64url(att.rawId),
      type: att.type,
      response: {
        attestationObject: bufToB64url(att.response.attestationObject),
        clientDataJSON: bufToB64url(att.response.clientDataJSON),
      },
    });

    // 2. Complete registration — stores the credential incl. backup flags.
    result.stage = 'completeRegistration';
    const cr = await rpc('CompletePasskeyRegistration',
      {challengeId: regChallengeId, credentialJson: attJSON, deviceName: DEVICE}, TOKEN);
    if (!cr.ok) { result.error = 'completeRegistration ' + cr.status + ':' + JSON.stringify(cr.body); return result; }

    // 3. Begin login (scoped to the email) and run the get ceremony.
    result.stage = 'beginLogin';
    const bl = await rpc('BeginPasskeyLogin', {email: EMAIL});
    if (!bl.ok) { result.error = 'beginLogin ' + bl.status + ':' + JSON.stringify(bl.body); return result; }
    const loginChallengeId = bl.body.challengeId || bl.body.challenge_id;
    const request = JSON.parse(bl.body.optionsJson || bl.body.options_json);
    const rpk = request.publicKey;
    rpk.challenge = b64urlToBuf(rpk.challenge);
    if (Array.isArray(rpk.allowCredentials)) {
      rpk.allowCredentials.forEach(c => { c.id = b64urlToBuf(c.id); });
    }
    result.stage = 'credentials.get';
    const asn = await navigator.credentials.get({publicKey: rpk});
    const asnJSON = JSON.stringify({
      id: asn.id,
      rawId: bufToB64url(asn.rawId),
      type: asn.type,
      response: {
        authenticatorData: bufToB64url(asn.response.authenticatorData),
        clientDataJSON: bufToB64url(asn.response.clientDataJSON),
        signature: bufToB64url(asn.response.signature),
        userHandle: asn.response.userHandle ? bufToB64url(asn.response.userHandle) : null,
      },
    });

    // 4. Complete login — verifies user-handle + replays backup flags.
    result.stage = 'completeLogin';
    const cl = await rpc('CompletePasskeyLogin', {challengeId: loginChallengeId, credentialJson: asnJSON});
    if (!cl.ok) { result.error = 'completeLogin ' + cl.status + ':' + JSON.stringify(cl.body); return result; }

    result.stage = 'done';
    result.accessToken = cl.body.accessToken || cl.body.access_token || '';
    result.refreshToken = cl.body.refreshToken || cl.body.refresh_token || '';
    result.userEmail = (cl.body.user && cl.body.user.email) || '';
    return result;
  } catch (e) {
    result.error = 'exception@' + result.stage + ':' + (e && e.message ? e.message : String(e));
    return result;
  }
})()
`, email, token, passkeyDeviceName)
}

// TestBrowser_Passkey_RegisterThenLogin_VirtualAuthenticator drives a real
// WebAuthn register→login round-trip through a Chrome virtual authenticator and
// asserts the login issues tokens. It is the regression test for PR #283: a
// successful CompletePasskeyLogin proves both that the assertion's user handle
// matched the real user id (not a placeholder) and that the backup-eligibility
// / backup-state flags survived registration and replayed at login — the
// virtual authenticator is configured backup-eligible specifically to exercise
// that flag path.
func TestBrowser_Passkey_RegisterThenLogin_VirtualAuthenticator(t *testing.T) {
	// Skip before the (slow, Docker-dependent) container boot when no browser is
	// present, matching the harness's skip pattern.
	requireChrome(t)

	page := startServer(t, true)
	ctx := newBrowser(t)

	// The virtual authenticator must exist before the page calls
	// navigator.credentials.create/get.
	passkeyEnableVirtualAuthenticator(t, ctx)

	email := uniqueEmail("passkey")
	const password = "Sup3rSecret!pw"

	_, token := page.signsUp(t, page.key, email, password)
	require.NoError(t, chromedp.Run(ctx, chromedp.Navigate(page.authURL)))

	var result passkeyCeremonyResult
	err := chromedp.Run(ctx,
		chromedp.Evaluate(passkeyCeremonyJS(email, token), &result,
			func(p *runtime.EvaluateParams) *runtime.EvaluateParams {
				return p.WithAwaitPromise(true)
			}),
	)
	require.NoError(t, err, "evaluate passkey ceremony")
	require.Empty(t, result.Error,
		"passkey ceremony failed at stage %q: %s", result.Stage, result.Error)

	require.Equal(t, "done", result.Stage)
	require.NotEmpty(t, result.AccessToken,
		"CompletePasskeyLogin must return an access token — proves the full "+
			"register→login round-trip incl. user-handle check and backup-flag replay")
	require.NotEmpty(t, result.RefreshToken,
		"CompletePasskeyLogin must return a refresh token")
	require.Equal(t, email, result.UserEmail,
		"the passkey login must resolve to the registering user")
}
