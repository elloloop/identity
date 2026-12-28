package docs_test

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
)

// The pages about signing in. Each test says what one page has to say, and fails while the page does not.

const (
	passwordPage     = "docs-site/src/pages/docs/auth/password.astro"
	passwordlessPage = "docs-site/src/pages/docs/auth/passwordless.astro"
	totpPage         = "docs-site/src/pages/docs/auth/totp.astro"
	passkeyPage      = "docs-site/src/pages/docs/auth/passkey.astro"
	phonePage        = "docs-site/src/pages/docs/auth/phone-verification.astro"
	recoveryPage     = "docs-site/src/pages/docs/auth/recovery-emails.astro"
	providersPage    = "docs-site/src/pages/docs/auth/oauth.astro"
	providersGuide   = "docs/oauth.md"
	anonymousPage    = "docs-site/src/pages/docs/auth/anonymous.astro"
	invitationsPage  = "docs-site/src/pages/docs/auth/invitations.astro"
	assurancePage    = "docs-site/src/pages/docs/auth/assurance.astro"
)

// TestPageSigningIn keeps the page on signing in complete: one way to do it for every kind of proof, and where each older call went.
func TestPageSigningIn(t *testing.T) {
	t.Parallel()
	holds(t, signingInPage, says{
		Calls: []string{
			"FindWays", "StartProof", "FinishProof",
			"InitiateQrLogin", "GetQrLoginSession", "ApproveQrLogin", "PollQrLogin",
			"BeginOAuthLogin", "BeginPasskeyLogin", "CompletePasskeyLogin", "ConfirmEmailChange", "LinkIdentity",
			"ListLinkedIdentities", "ListRecoveryEmails", "NativeOAuthLogin", "OAuthLogin", "PasswordLogin",
			"RedeemOAuthCode", "RemovePhone", "RemoveRecoveryEmail", "RequestEmailChange", "RequestEmailLoginCode",
			"RequestPhoneVerification", "RequestRecoveryEmail", "SendEmailVerification", "UnlinkIdentity", "VerifyEmail",
			"VerifyEmailLoginCode", "VerifyPhoneCode", "VerifyRecoveryEmail", "VerifyTotp",
		},
		Sections: []string{"Three calls", "The ways", "What comes back", "On another device", "The older calls"},
		Words:    []string{"proof_id", "after_proof_id", "make_account", "pick_user_id"},
	})
	page := mustReadPage(t, signingInPage)

	t.Run("a whole sign-in, as curl and in the client", func(t *testing.T) {
		t.Parallel()
		section := pageSection(page, "Three calls")
		assert.NotEmpty(t, signingSends(t, section, "StartProof"))
		assert.NotEmpty(t, signingSends(t, section, "FinishProof"))
		assert.Contains(t, section, "startProof({")
		assert.Contains(t, section, "finishProof({")
	})

	t.Run("each older call has its row, and no other call has one", func(t *testing.T) {
		t.Parallel()
		var rows []string
		for call := range olderRows(page) {
			rows = append(rows, call)
		}
		assert.ElementsMatch(t, signingOlder(t), rows)
	})

	t.Run("each way has its row", func(t *testing.T) {
		t.Parallel()
		var ways []string
		for number, way := range identitypb.Way_name {
			if number != 0 {
				ways = append(ways, way)
			}
		}
		assert.ElementsMatch(t, ways, companyRowNames(pageSection(page, "The ways")))
	})

	t.Run("each thing FinishProof answers has its row", func(t *testing.T) {
		t.Parallel()
		results := (&identitypb.FinishProofResponse{}).ProtoReflect().Descriptor().Oneofs().ByName("result").Fields()
		var names []string
		for i := range results.Len() {
			names = append(names, string(results.Get(i).Name()))
		}
		assert.ElementsMatch(t, names, companyRowNames(pageSection(page, "What comes back")))
	})

	t.Run("another device is let in with the number it shows", func(t *testing.T) {
		t.Parallel()
		section := pageSection(page, "On another device")
		assert.True(t, signingAnySends(signingSends(t, section, "ApproveQrLogin"), "number"))
		assert.True(t, signingAnySends(signingSends(t, section, "PollQrLogin"), "pollSecret"))
		assert.Contains(t, plainText(section), "let them type it, and never fill it in")
	})
}

// TestPagePassword keeps the page on passwords to the calls and the rules that hold now.
func TestPagePassword(t *testing.T) {
	t.Parallel()
	holds(t, passwordPage, says{
		Calls: []string{
			"PasswordSignup", "UsernameSignup", "StartProof", "FinishProof", "RequestPasswordReset",
			"ConfirmPasswordReset", "ChangePassword",
		},
		Sections: []string{"Sign up", "Log in", "Lockout", "Change password", "Forgot password", "Disabling password auth"},
		Not:      []string{"login_challenge_id"},
	})
	page := mustReadPage(t, passwordPage)

	t.Run("no reset goes where a tenant can read it", func(t *testing.T) {
		t.Parallel()
		section := pageSection(page, "Forgot password")
		assert.Contains(t, plainText(section), "never to one on a domain a tenant controls")
		assert.Contains(t, section, "/identity/docs/users/ways-in#adding-one", "what such a person does instead")
	})

	t.Run("one way to log in", func(t *testing.T) {
		t.Parallel()
		section := pageSection(page, "Log in")
		assert.NotEmpty(t, signingSends(t, section, "FinishProof"))
		assert.Empty(t, signingNames(section, signingOlder(t)))
	})
}

// TestPagePasswordless keeps the page on mailed codes to one mail with a code and a link.
func TestPagePasswordless(t *testing.T) {
	t.Parallel()
	went := []string{"RequestMagicLink", "RedeemMagicLink", "magic_link_tokens"}
	holds(t, passwordlessPage, says{
		Calls:    []string{"StartProof", "FinishProof"},
		Sections: []string{"One mail, a code and a link", "Limits", "When nobody has the address"},
		Words:    []string{"unheld", "make_account", "redirect_uri"},
		Not:      went,
	})
	page := mustReadPage(t, passwordlessPage)

	t.Run("the calls that went are nowhere, not even as older ones", func(t *testing.T) {
		t.Parallel()
		text := strings.ToLower(page.text)
		for _, word := range went {
			assert.NotContains(t, text, strings.ToLower(word))
		}
	})

	t.Run("the code and the link both finish it", func(t *testing.T) {
		t.Parallel()
		sent := signingSends(t, pageSection(page, "One mail"), "FinishProof")
		assert.True(t, signingAnySends(sent, "code"))
		assert.True(t, signingAnySends(sent, "linkSecret"))
	})
}

// TestPageTotp keeps the page on authenticators to a second step that is a proof like any other.
func TestPageTotp(t *testing.T) {
	t.Parallel()
	holds(t, totpPage, says{
		Calls: []string{
			"BeginTotpSetup", "VerifyTotpSetup", "StartProof", "FinishProof", "RegenerateRecoveryCodes", "DisableTotp",
		},
		Sections: []string{"Enrollment", "Login with TOTP", "Recovery codes", "Disabling TOTP"},
		Words:    []string{"after_proof_id", "next"},
		Not:      []string{"login_challenge_id"},
	})
	section := pageSection(mustReadPage(t, totpPage), "Login with TOTP")
	assert.True(t, signingAnySends(signingSends(t, section, "StartProof"), "afterProofId"))
	assert.Empty(t, signingNames(section, signingOlder(t)))
}

// TestPagePasskey keeps the page on passkeys to the new calls and to who may add one.
func TestPagePasskey(t *testing.T) {
	t.Parallel()
	holds(t, passkeyPage, says{
		Calls: []string{
			"BeginPasskeyRegistration", "CompletePasskeyRegistration", "BeginPasskeySignup", "CompletePasskeySignup",
			"StartProof", "FinishProof", "ListPasskeys", "DeletePasskey",
		},
		Sections: []string{"Configuration", "Add a passkey", "Passkey-first signup", "Login", "Managing passkeys"},
		Words:    []string{"passkey_options_json"},
		Not:      []string{"webauthn_challenges"},
	})
	section := pageSection(mustReadPage(t, passkeyPage), "Login")
	assert.Contains(t, plainText(section), "The options never depend on an address.")
	started := signingSends(t, section, "StartProof")
	assert.NotEmpty(t, started)
	assert.False(t, signingAnySends(started, "address"), "the example names nobody")
}

// TestPagePhone keeps the page on phone numbers to a number as a way in, not only as something to verify.
func TestPagePhone(t *testing.T) {
	t.Parallel()
	holds(t, phonePage, says{
		Calls: []string{"StartProof", "FinishProof", "AddIdentifier", "RemoveIdentifier", "ListIdentifiers"},
		Sections: []string{
			"On the deployment", "Per project", "Signing in with a number", "Adding and removing a number",
			"One account per number", "A tenant that asks for a phone",
		},
		Not: []string{"phone_number_claims"},
	})
}

// TestPageRecoveryEmails keeps the page on recovery addresses to identifiers that only recover.
func TestPageRecoveryEmails(t *testing.T) {
	t.Parallel()
	holds(t, recoveryPage, says{
		Calls: []string{"StartProof", "FinishProof", "AddIdentifier", "ListIdentifiers", "RemoveIdentifier"},
		Sections: []string{
			"Turning it on", "Adding and removing addresses", "Signing in with a recovery email", "The recovery hold",
			"Removing an address ends its sessions", "Notices",
		},
		Not: []string{"recovery_email_codes", "user_recovery_emails"},
	})
	page := mustReadPage(t, recoveryPage)
	assert.Empty(t, olderNameFaults(page, signingOlder(t)))

	t.Run("a held session may do what the server lets it, and no more", func(t *testing.T) {
		t.Parallel()
		section := pageSection(page, "The recovery hold")
		assert.Contains(t, section, "RecoveryHoldDetails")
		rows := companyRows(section)
		require.NotEmpty(t, rows)
		for _, row := range rows {
			require.Len(t, row, 2)
			may := !strings.Contains(plainText(row[0]), "does not")
			calls := callInCodeRe.FindAllStringSubmatch(row[1], -1)
			require.NotEmpty(t, calls, "a row that names no call: %s", row[0])
			for _, call := range calls {
				// It makes a token for no tenant and none for a tenant, so it is on both sides.
				if call[1] == "RefreshToken" {
					continue
				}
				rule, known := identity.Asks[call[1]]
				require.True(t, known, "%s is no call of the contract", call[1])
				assert.Equal(t, rule.Held || rule.Ask == identity.AskNothing, may, call[1])
			}
		}
	})
}

// TestPageOAuth keeps the page on providers to the new calls, for a browser and for an app.
func TestPageOAuth(t *testing.T) {
	t.Parallel()
	holds(t, providersPage, says{
		Calls: []string{
			"StartProof", "FinishProof", "AddIdentifier", "RemoveIdentifier", "AdminSetProjectOAuthProvider",
			"AdminListProjectOAuthProviders", "AdminDeleteProjectOAuthProvider", "AdminSetProjectOAuthHostClient",
		},
		Sections: []string{
			"Configuration", "Per-project providers", "In a browser", "In an app", "X", "Linking a provider",
			"The hosted pages",
		},
		Words: []string{"native_nonce", "redirect_url"},
		Not:   []string{"oauth_one_time_codes", "oauth_identities"},
	})
	page := mustReadPage(t, providersPage)

	t.Run("a browser, from the first call to the last", func(t *testing.T) {
		t.Parallel()
		section := pageSection(page, "In a browser")
		assert.True(t, signingAnySends(signingSends(t, section, "StartProof"), "redirectUri"))
		assert.True(t, signingAnySends(signingSends(t, section, "FinishProof"), "redirect"))
	})

	t.Run("an app, from the first call to the last", func(t *testing.T) {
		t.Parallel()
		section := pageSection(page, "In an app")
		started := signingSends(t, section, "StartProof")
		assert.NotEmpty(t, started)
		assert.False(t, signingAnySends(started, "redirectUri"), "with one, the answer is a page and no nonce")
		assert.Contains(t, section, "nativeNonce")
		assert.True(t, signingAnySends(signingSends(t, section, "FinishProof"), "idToken"))
	})

	t.Run("the hosted pages are for apps that have them already", func(t *testing.T) {
		t.Parallel()
		section := pageSection(page, "The hosted pages")
		assert.Contains(t, plainText(section), "This is for older apps.")
		assert.Contains(t, section, olderCallsLink)
	})
}

// TestPageOAuthGuide keeps the guide on providers in the repository to what the page of the site says.
func TestPageOAuthGuide(t *testing.T) {
	t.Parallel()
	holds(t, providersGuide, says{
		Calls: []string{"StartProof", "FinishProof"},
		Words: []string{"redirect_uri"},
		Not:   []string{"oauth_one_time_codes"},
	})
	guide := mustReadPage(t, providersGuide)
	assert.Contains(t, guide.text, "/identity/docs/auth/oauth)", "the page of the site")
	assert.NotContains(t, guide.text, "/identity.v1.IdentityService/", "the examples are on the page alone")
}

// TestPageAnonymous keeps the page on accounts without a name to how one becomes an account with a name.
func TestPageAnonymous(t *testing.T) {
	t.Parallel()
	holds(t, anonymousPage, says{
		Calls:    []string{"SignInAnonymously", "UpgradeAnonymousAccount", "AddIdentifier"},
		Sections: []string{"Enabling it", "Signing in", "Upgrading to a permanent account", "Retention"},
	})
	section := pageSection(mustReadPage(t, anonymousPage), "Upgrading to a permanent account")
	sent := signingSends(t, section, "UpgradeAnonymousAccount")
	assert.True(t, signingAnySends(sent, "proofId"), "with a proof")
	assert.True(t, signingAnySends(sent, "password"), "with a password")
}

// TestPageInvitations keeps the page on inviting a person into a project apart from inviting one into a tenant.
func TestPageInvitations(t *testing.T) {
	t.Parallel()
	holds(t, invitationsPage, says{
		Calls: []string{"InviteUser", "AcceptInvitation", "ResetUserPassword", "CompleteRequiredPasswordChange"},
		Sections: []string{
			"Invite mode", "Create-immediately mode", "Reset password", "First sign-in with a temporary password",
		},
		Words: []string{"tenants/members"},
	})
	page := mustReadPage(t, invitationsPage)
	headings := pageHeadings(page)
	require.NotEmpty(t, headings)
	assert.Contains(t, page.text[:headings[0].from], `href="/identity/docs/tenants/members"`,
		"somebody who wants to invite into a tenant is sent there before they read on")
	assert.Contains(t, plainText(pageSection(page, "Reset password")), "The admin sees neither the link nor a password")
}

// TestPageAssurance keeps the page on client attestation to the calls that ask for it now.
func TestPageAssurance(t *testing.T) {
	t.Parallel()
	holds(t, assurancePage, says{
		Calls: []string{
			"CreateAssuranceChallenge", "IssueAssuranceToken", "RefreshAssuranceToken", "StartProof", "PasswordSignup",
		},
		Sections: []string{"Flow", "Enforcement", "Per project", "Configuration"},
	})

	t.Run("the calls held to it are the server's", func(t *testing.T) {
		t.Parallel()
		held, err := signingAssured(filepath.Join(repoRoot(t), "internal", "connect"))
		require.NoError(t, err)
		require.NotEmpty(t, held)
		methods, err := loadIdentityMethods()
		require.NoError(t, err)
		section := pageSection(mustReadPage(t, assurancePage), "Enforcement")
		var named []string
		for _, name := range callInCodeRe.FindAllStringSubmatch(section, -1) {
			if methods[name[1]] != nil && !slices.Contains(named, name[1]) {
				named = append(named, name[1])
			}
		}
		assert.ElementsMatch(t, held, named)
	})
}

// signingOlder are the older calls that are still served.
func signingOlder(t *testing.T) []string {
	t.Helper()
	older, err := olderCallNames(filepath.Join(repoRoot(t), olderCallsFile))
	require.NoError(t, err)
	return older
}

// signingNames are those of the calls that a piece of a page names.
func signingNames(markup string, calls []string) []string {
	var named []string
	for _, call := range calls {
		if namesWord(markup, call) {
			named = append(named, call)
		}
	}
	return named
}

// signingSends is what the curl examples in a piece of an .astro page send with a call, one for each time.
func signingSends(t *testing.T, markup, call string) []map[string]any {
	t.Helper()
	var sent []map[string]any
	for _, block := range extractCodeBlocks(markup, true) {
		for _, command := range splitCurlCommands(block) {
			to := protoMethodURLRe.FindStringSubmatch(command)
			if to == nil || to[1] != call {
				continue
			}
			var body map[string]any
			require.NoError(t, json.Unmarshal([]byte(extractCurlJSON(command)), &body), "the example of %s", call)
			sent = append(sent, body)
		}
	}
	return sent
}

// signingAnySends says whether one of the examples sends a field.
func signingAnySends(sent []map[string]any, field string) bool {
	return slices.ContainsFunc(sent, func(body map[string]any) bool { return body[field] != nil })
}

// signingAssured are the calls whose handlers read the token of client attestation, themselves or by a helper of the
// package. Where a call stands both in a file of the calls and in one of the handlers before them, the first serves it.
func signingAssured(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	type handler struct {
		body   *ast.BlockStmt
		serves bool
	}
	calls := map[string]handler{}
	readers := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		if filepath.Ext(name) != ".go" || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			if !fn.Name.IsExported() {
				readers[fn.Name.Name] = readers[fn.Name.Name] || signingUses(fn.Body, map[string]bool{"HeaderName": true})
				continue
			}
			serves := strings.HasPrefix(name, "calls_")
			if fn.Recv != nil && (serves || !calls[fn.Name.Name].serves) {
				calls[fn.Name.Name] = handler{fn.Body, serves}
			}
		}
	}
	readers["HeaderName"] = true
	var held []string
	for call, by := range calls {
		if signingUses(by.body, readers) {
			held = append(held, call)
		}
	}
	slices.Sort(held)
	return held, nil
}

// signingUses says whether a piece of code uses one of the names.
func signingUses(code ast.Node, names map[string]bool) bool {
	uses := false
	ast.Inspect(code, func(n ast.Node) bool {
		if name, ok := n.(*ast.Ident); ok && names[name.Name] {
			uses = true
		}
		return !uses
	})
	return uses
}

func TestSigningNames(t *testing.T) {
	t.Parallel()
	calls := []string{"VerifyTotp", "PasswordLogin"}
	assert.Equal(t, []string{"PasswordLogin"}, signingNames("<p><code>PasswordLogin</code>, VerifyTotpSetup</p>", calls))
	assert.Empty(t, signingNames("", calls))
}

func TestSigningSends(t *testing.T) {
	t.Parallel()
	markup := "<Code lang=\"bash\" code={`curl https://auth.example.com/identity.v1.IdentityService/StartProof \\\\\n" +
		"  -d '{ \"way\": \"WAY_PASSKEY\" }'\n\n" +
		"curl https://auth.example.com/identity.v1.IdentityService/FinishProof \\\\\n" +
		"  -d '{ \"proofId\": \"p\", \"code\": \"482913\" }'`} />\n" +
		"<Code lang=\"json\" code={`{ \"proofId\": \"p\" }`} />"
	sent := signingSends(t, markup, "FinishProof")
	assert.Equal(t, []map[string]any{{"proofId": "p", "code": "482913"}}, sent)
	assert.True(t, signingAnySends(sent, "code"))
	assert.False(t, signingAnySends(sent, "password"))
	assert.Empty(t, signingSends(t, markup, "FindWays"))
	assert.False(t, signingAnySends(nil, "code"))
}

func TestSigningAssured(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	files := map[string]string{
		"calls_a.go": `package connect
func (c calls) StartProof() { c.assured("x") }
func (c calls) FindWays() { c.find() }
func (c calls) SignUp() { c.get(assurance.HeaderName) }
func (c calls) assured(name string) { c.get(assurance.HeaderName) }
func Named() { get(assurance.HeaderName) }`,
		"handler_a.go": `package connect
func (h *Handler) FindWays() { h.get(assurance.HeaderName) }
func (h *Handler) OnlyHere() { h.get(assurance.HeaderName) }`,
		"calls_a_test.go": "not even Go",
		"notes.txt":       "neither",
	}
	for name, text := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600))
	}
	held, err := signingAssured(dir)
	require.NoError(t, err)
	assert.Equal(t, []string{"OnlyHere", "SignUp", "StartProof"}, held)

	require.NoError(t, os.WriteFile(filepath.Join(dir, "broken.go"), []byte("package"), 0o600))
	_, err = signingAssured(dir)
	require.Error(t, err)
	_, err = signingAssured(filepath.Join(dir, "nowhere"))
	require.ErrorIs(t, err, os.ErrNotExist)
}
