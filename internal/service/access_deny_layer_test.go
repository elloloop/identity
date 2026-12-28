package service

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
)

// The deny layer ("work email only") subtracts from whatever the access mode
// admitted. These tests pin the three things that make it trustworthy: it
// refuses on BOTH signup and login, it cannot admit anyone the mode refused,
// and it is enforced at every door an address can enter or move through.

// workEmailOnlyJSON is the config an operator sets for "open to everyone at a
// company, closed to consumer mailboxes".
const workEmailOnlyJSON = `{"access":{"mode":"open","block_public_email_domains":true}}`

// ── the deny decision itself ─────────────────────────────────────────────

// ── composition with the mode ────────────────────────────────────────────

// ── validation: an inert field is a misconfiguration, not a no-op ────────

func TestAccessDenyLayer_ValidationRejectsInertConfig(t *testing.T) {
	t.Parallel()
	for name, cfgJSON := range map[string]string{
		"exemption with no deny layer":   `{"access":{"mode":"open","exempt_emails":["a@b.com"]}}`,
		"deny layer on a closed project": `{"access":{"mode":"closed","block_public_email_domains":true}}`,
		// An unset mode denies everyone under default-DENY exactly as "closed"
		// does, so a deny layer there is equally inert and must fail the same way.
		"deny layer with no mode":          `{"access":{"block_public_email_domains":true}}`,
		"blocked_domains given an address": `{"access":{"mode":"open","blocked_domains":["a@b.com"]}}`,
		"blocked_domains without a dot":    `{"access":{"mode":"open","blocked_domains":["localhost"]}}`,
		"blank blocked_domains entry":      `{"access":{"mode":"open","blocked_domains":["  "]}}`,
		"blank exemption entry": `{"access":{"mode":"open","block_public_email_domains":true,` +
			`"exempt_emails":["  "]}}`,
		"malformed exemption": `{"access":{"mode":"open","block_public_email_domains":true,` +
			`"exempt_emails":["not-an-email"]}}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseProjectConfig(cfgJSON)
			require.Error(t, err, "expected %s to be rejected", name)
		})
	}
}

func TestAccessDenyLayer_ValidConfigsParse(t *testing.T) {
	t.Parallel()
	for name, cfgJSON := range map[string]string{
		"open + block":            workEmailOnlyJSON,
		"invite + block":          `{"access":{"mode":"invite","block_public_email_domains":true}}`,
		"blocked_domains only":    `{"access":{"mode":"open","blocked_domains":["rival.example"]}}`,
		"block + valid exemption": `{"access":{"mode":"open","block_public_email_domains":true,"exempt_emails":["c@gmail.com"]}}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseProjectConfig(cfgJSON)
			require.NoError(t, err)
		})
	}
}

// An entry that canonicalization cannot normalize into an address's domain form
// can never match, so it is inert — and for a DENY rule inert means fail-OPEN:
// the operator sees the rule in their config and believes it is holding.
// Wildcards are the realistic case, since matching is exact-domain only.
func TestAccessDenyLayer_RejectsDomainEntriesThatCouldNeverMatch(t *testing.T) {
	t.Parallel()
	for _, entry := range []string{
		"*.rival.example",
		".rival.example",
		"rival..example",
		"rival.example..",
		"http://rival.example",
		"rival.example/path",
	} {
		t.Run(entry, func(t *testing.T) {
			_, err := ParseProjectConfig(
				`{"access":{"mode":"open","blocked_domains":["` + entry + `"]}}`,
			)
			require.Error(t, err, "entry %q matches nothing and must be refused, not stored", entry)
		})
	}
	// The same rule guards the allowlist, where an inert entry fails closed.
	_, err := ParseProjectConfig(`{"access":{"mode":"allowlist","allowed_domains":["*.corp.example"]}}`)
	require.Error(t, err)
}

// A malformed env policy is returned as an error, never silently downgraded —
// both callers depend on that to fail the boot or fall back to deny-all.
func TestNewDefaultProjectAccess_PropagatesValidationErrors(t *testing.T) {
	t.Parallel()
	// The default access mode is "closed", on which a deny layer is inert.
	_, err := NewDefaultProjectAccess(&config.Config{
		DefaultProjectAccessMode:              AccessModeClosed,
		DefaultProjectBlockPublicEmailDomains: true,
	})
	require.Error(t, err, "a deny layer on a mode that admits nobody must not boot")

	_, err = NewDefaultProjectAccess(&config.Config{
		DefaultProjectAccessMode:   AccessModeOpen,
		DefaultProjectExemptEmails: "someone@corp.example",
	})
	require.Error(t, err, "an exemption with no deny layer must not boot")
}

// ── the email-change door ────────────────────────────────────────────────

// ── one provider list, not two ───────────────────────────────────────────

// The default project's managed-account switches reach its policy, off by
// default, and the self-service one is refused without the first, as in
// config_json.
func TestNewDefaultProjectAccess_MapsManagedAccounts(t *testing.T) {
	t.Parallel()
	off, err := NewDefaultProjectAccess(&config.Config{DefaultProjectAccessMode: AccessModeInvite})
	require.NoError(t, err)
	require.False(t, off.AdmitManagedAccounts)
	require.False(t, off.AdmitManagedAccountsSelfService)

	on, err := NewDefaultProjectAccess(&config.Config{
		DefaultProjectAccessMode:                      AccessModeInvite,
		DefaultProjectAdmitManagedAccounts:            true,
		DefaultProjectAdmitManagedAccountsSelfService: true,
	})
	require.NoError(t, err)
	require.True(t, on.AdmitManagedAccounts)
	require.True(t, on.AdmitManagedAccountsSelfService)

	_, err = NewDefaultProjectAccess(&config.Config{
		DefaultProjectAccessMode:                      AccessModeInvite,
		DefaultProjectAdmitManagedAccountsSelfService: true,
	})
	require.ErrorContains(t, err, "admit_managed_accounts_self_service is only valid with admit_managed_accounts")
}
