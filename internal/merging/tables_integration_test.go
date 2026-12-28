package merging

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// The five lists say of every column that can name an account what a merge does with it, and why. A new column belongs
// in one of them, and where it moves, ends or goes, in a fixture below and in the code of the merge.

// mergeMoves are the columns that named either account and name the one that stays.
var mergeMoves = map[string]string{
	"account_languages.user_id":                   "a language only the other chose is the person's",
	"app_access.who":                              "a line that lets the person into an app goes on doing so",
	"app_passwords.user_id":                       "mail programs go on working",
	"credentials_under_tenant.user_id":            "a mark on a name goes with the name, and one on anything else is deleted with it",
	"directory_people.user_id":                    "the directory of a company goes on changing the person",
	"group_memberships.user_id":                   "the person is in the groups of both, and those of a company go with the place there",
	"guardian_deletion_receipts.child_user_id":    "it is the same child",
	"guardian_deletion_receipts.guardian_user_id": "it is the same guardian",
	"guardian_edges.child_user_id":                "it is the same child",
	"guardian_edges.guardian_user_id":             "it is the same guardian",
	"guardian_invitations.accepted_by_user_id":    "a repeat of the answer reads the same",
	"guardian_invitations.invited_by_user_id":     "whoever accepts is let in only while the sender is a guardian",
	"identifiers.user_id":                         "the names are what a merge is for",
	"identity_verifications.user_id":              "it is the same person who was checked",
	"non_human_identity_keys.first_added_by":      "it is who answers for the key",
	"oidc_consents.user_id":                       "the person is not asked again",
	"parental_consents.child_user_id":             "it is the same child",
	"parental_consents.consenting_user_id":        "it is the same guardian",
	"parental_consents.revoked_by_user_id":        "it says whether a guardian left a child or was put out",
	"platform_admin_grants.user_id":               "the person keeps what they may do",
	"project_members.user_id":                     "the person keeps what they may do",
	"project_owner_admissions.user_id":            "the person can still accept",
	"sign_in_connections.trier_user_id":           "it is whose sign-in shows that the connection works",
	"tenant_invitations.invited_by":               "whoever accepts is let in only while the sender may invite",
	"tenant_invitations.user_id":                  "the person can still set the account up",
	"tenant_member_removals.user_id":              "whom a company removed does not come back by a second account",
	"tenant_memberships.user_id":                  "the person keeps their places",
	"tenant_rules.break_glass_user_ids":           "the owner can still come in past the rule",
	"user_invitations.invited_by":                 "whoever accepts is let in only while the sender may invite",
	"user_invitations.user_id":                    "the person can still accept",
	"users.owner_user_id":                         "the person keeps their non-human identities",
	"users.pending_owner_user_id":                 "the person can still accept one that was offered",
}

// mergeOneEach are those of mergeMoves whose table has one row for an account, so that two become one.
var mergeOneEach = map[string]bool{
	"account_languages.user_id": true, "platform_admin_grants.user_id": true, "project_members.user_id": true,
}

// mergeEnds are the columns whose rows work no more for the account that goes. live finds those of an account that
// still do; its $2 is the account.
var mergeEnds = map[string]struct{ live, why string }{
	"app_sessions.user_id":        {"user_id = $2 AND ended_at_ms = 0", "it was opened from a session that ended"},
	"oidc_authorizations.user_id": {"user_id = $2 AND revoked_at_ms = 0", "what it opens was asked for by the account that is gone"},
	"non_human_identity_creation_receipts.caller_id": {
		"caller_id = $2 AND NOT invalidated", "it answers a repeat of a caller who is gone",
	},
	"non_human_identity_creation_receipts.owner_id": {
		"owner_id = $2 AND NOT invalidated", "it would answer with an owner who is gone",
	},
	"non_human_identity_keys.identity_id": {
		"identity_id = $2 || '-robot' AND revoked_at_ms = 0", "whoever holds the key got it from the account that is gone",
	},
	"non_human_identity_sessions.identity_id": {
		"identity_id = $2 || '-robot' AND sid IN (SELECT sid FROM sessions WHERE project_id = $1 AND revoked_at_ms = 0)",
		"it was opened with a key that ended",
	},
	"passkey_challenges.user_id":    {"user_id = $2", "the passkey would open an account that is gone"},
	"password_reset_tokens.user_id": {"user_id = $2 AND consumed_at_ms = 0", "it would set a password of an account that is gone"},
	"program_grants.acts_as_user_id": {
		"acts_as_user_id = $2 || '-robot' AND ended_at_ms = 0", "it was the account that is gone that let the program act",
	},
	"program_grants.user_id": {
		"user_id = $2 AND ended_at_ms = 0", "it was the account that is gone that let the program act",
	},
	"proof_attempts.user_id": {"user_id = $2 AND used_at_ms = 0", "it would open an account that is gone"},
	"qr_login_sessions.user_id": {
		"user_id = $2 AND status IN ('pending', 'approved')", "it would open an account that is gone",
	},
	"refresh_tokens.user_id": {
		"user_id = $2 AND sid IN (SELECT sid FROM sessions WHERE project_id = $1 AND revoked_at_ms = 0)",
		"it renews a session that ended",
	},
	"sessions.user_id": {"user_id = $2 AND revoked_at_ms = 0", "it is of an account that is gone"},
}

// mergeDrops are the columns of which the account that goes has no row left.
var mergeDrops = map[string]string{
	"attached_logins.user_id":            "it opened an account that is gone",
	"guardian_invitations.child_user_id": "nobody manages an account that is merged",
	"managed_help_notices.user_id":       "nobody is left to be told twice",
	"passkeys.user_id":                   "a way to sign in is never given to another account",
	"recovery_codes.user_id":             "the survivor has an authenticator here; TestAMergeKeepsTheSecondStep has one without",
	"totp_secrets.user_id":               "the survivor has an authenticator here; TestAMergeKeepsTheSecondStep has one without",
}

// mergeLeaves are the columns that say who it was at the time, and tables nothing reads any more.
var mergeLeaves = map[string]string{
	"admin_help_requests.resolved_by":            "who it was then",
	"non_human_identity_authorizations.owner_id": "it is void from then on, and says who gave it",
	"apps.updated_by":                            "who it was then",
	"audit_events.actor":                         "who it was then",
	"audit_events.target":                        "who it was then",
	"client_requests.user_id":                    "it answers a repeat from a session that ended, and is deleted by its age",
	"directory_tokens.set_by":                    "who it was then",
	"groups.created_by":                          "who it was then",
	"kept_addresses.kept_by":                     "who it was then",
	"message_words.updated_by":                   "who it was then",
	"non_human_identity_keys.created_by":         "who it was then",
	"outgoing_messages.user_id":                  "whom it was sent to",
	"platform_admin_grants.granted_by":           "who it was then",
	"program_asks.user_id":                       "the person asks again if they still want it",
	"program_grants.ended_by":                    "who it was then",
	"program_requests.user_id":                   "nobody can answer it or trade the answer any more, and it is deleted by its age",
	"program_words.set_by":                       "who it was then",
	"project_resource_servers.updated_by":        "who it was then",
	"sign_in_connections.created_by":             "who it was then",
	"sign_in_connections.tried_by":               "who it was then",
	"tenant_looks.updated_by":                    "who it was then",
	"tenant_memberships.role_granted_by":         "who it was then",
	"tenant_rules.updated_by":                    "who it was then",
	"tenant_saml_keys.made_by":                   "who it was then",
	"tenants.created_by":                         "who it was then",
	"users.invited_by":                           "who it was then",
	"users.merged_into_user_id":                  "an account that was merged before leads here in two steps",

	"email_change_tokens.user_id":       "nothing reads it",
	"email_verification_tokens.user_id": "nothing reads it",
	"login_challenges.user_id":          "nothing reads it",
	"oauth_identities.user_id":          "nothing reads it",
	"oauth_one_time_codes.user_id":      "nothing reads it",
	"phone_number_claims.user_id":       "nothing reads it",
	"phone_verification_codes.user_id":  "nothing reads it",
	"recovery_email_codes.user_id":      "nothing reads it",
	"user_recovery_emails.user_id":      "nothing reads it",
}

// mergeShut are those of mergeLeaves whose table the database takes no new row for, so the test has none.
var mergeShut = map[string]bool{
	"oauth_identities.user_id": true, "phone_number_claims.user_id": true, "user_recovery_emails.user_id": true,
}

// mergeOthers are the columns that look as if they named an account and do not.
var mergeOthers = map[string]string{
	"admin_help_requests.user_agent":                             "a browser",
	"app_access.who_kind":                                        "whether who is a person, a group or a role",
	"audit_events.actor_address":                                 "an address, as it was written then",
	"audit_events.user_agent":                                    "a browser",
	"directory_people.user_name":                                 "what the directory calls the person",
	"domains.mailboxes_said_by":                                  "whether the product or the company said it",
	"non_human_identity_assertions.identity_id":                  "a non-human identity",
	"non_human_identity_authorizations.non_human_identity_id":    "a non-human identity",
	"non_human_identity_creation_receipts.non_human_identity_id": "a non-human identity",
	"non_human_identity_sessions.user_agent":                     "a program",
	"non_human_identity_states.identity_id":                      "a non-human identity",
	"non_human_identity_states.owner_tenant_id":                  "a company",
	"oauth_identities.provider_user_id":                          "an account at a provider",
	"parental_consents.consent_user_agent":                       "a browser",
	"parental_consents.factors":                                  "how a guardian proved who they are",
	"program_requests.acts_as_user_id":                           "a non-human identity",
	"programs.known_by":                                          "whether it has an address or registered itself",
	"qr_login_sessions.new_device_user_agent":                    "a browser",
	"refresh_tokens.user_agent":                                  "a browser",
	"tenant_memberships.suspended_by":                            "whether a person or the directory did it",
	"users.username":                                             "a name, and an older one that nothing reads",
}

// mergeRows write what mergeFill has no helper of the bench for. $1 is the project and $2 the account. What an account
// has hangs on things of its own, so nothing of the two is joined but where an account has one row at most.
//
// The approvals are the last, as the database ends them with nearly every change before them.
var mergeRows = []string{
	`UPDATE tenants SET created_by = $2 WHERE project_id = $1 AND id = $2 || '-co'`,
	`INSERT INTO tenant_rules (project_id, tenant_id, members, guests, break_glass_user_ids, version, updated_by, updated_at_ms)
		VALUES ($1, $2 || '-co', '{}', '{}', ARRAY[$2]::text[], 1, $2, 1)`,
	`INSERT INTO tenant_looks (project_id, tenant_id, updated_by, updated_at_ms) VALUES ($1, $2 || '-co', $2, 1)`,
	`INSERT INTO tenant_saml_keys (project_id, tenant_id, sealed_key, certificate, made_at_ms, made_by)
		VALUES ($1, $2 || '-co', 'sealed', '\x01', 1, $2)`,
	`INSERT INTO tenant_member_removals (project_id, tenant_id, user_id, removed_at_ms) VALUES ($1, $2 || '-co', $2, 1)`,
	`INSERT INTO directory_tokens (project_id, tenant_id, set_by, set_at_ms) VALUES ($1, $2 || '-co', $2, 1)`,
	`INSERT INTO directory_people (project_id, id, tenant_id, user_id, active, updated_at_ms)
		VALUES ($1, $2 || '-entry', $2 || '-co', $2, true, 1)`,
	`INSERT INTO sign_in_connections (id, project_id, tenant_id, name, protocol, settings, state, tried_by, trier_user_id, version, created_by, created_at_ms)
		VALUES ($2 || '-sso', $1, $2 || '-co', 'Acme', 'oidc', '{}', 'draft', $2, $2, 1, $2, 1)`,
	`INSERT INTO tenant_invitations (id, project_id, tenant_id, token_hash, email, invited_by, expires_at_ms, created_at_ms)
		VALUES ($2 || '-sent', $1, $2 || '-co', $2 || '-sent', 'dave@example.com', $2, 9000000000000, 1)`,
	`INSERT INTO tenant_invitations (id, project_id, tenant_id, token_hash, email, user_id, expires_at_ms, created_at_ms)
		VALUES ($2 || '-setup', $1, $2 || '-co', $2 || '-setup', '', $2, 9000000000000, 1)`,
	`INSERT INTO user_invitations (id, project_id, token_hash, email, user_id, invited_by, expires_at_ms, created_at_ms)
		VALUES ($2 || '-invited', $1, $2 || '-invited', $2 || '@example.com', $2, $2, 9000000000000, 1)`,
	`INSERT INTO credentials_under_tenant (project_id, user_id, kind, credential_id, tenant_id, added_at_ms)
		SELECT $1, $2, 'identifier', id, $2 || '-co', 1 FROM identifiers WHERE project_id = $1 AND user_id = $2`,
	`INSERT INTO attached_logins (id, project_id, tenant_id, user_id, kind, value, added_at_ms, last_used_at_ms)
		VALUES ($2 || '-attached', $1, $2 || '-co', $2, 'email', $2 || '@acme.example', 1, 1)`,
	`INSERT INTO kept_addresses (project_id, tenant_id, value, address, domain, kept_by, created_at_ms, updated_at_ms)
		VALUES ($1, $2 || '-co', 'help@' || $2 || '.example', 'help@' || lower($2) || '.example', lower($2) || '.example', $2, 1, 1)`,
	`INSERT INTO managed_help_notices (id, project_id, tenant_id, user_id, source_key, created_at_ms)
		VALUES ($2 || '-notice', $1, $2 || '-co', $2, 'a request', 1)`,

	`INSERT INTO users (id, project_id, status, merged_into_user_id, invited_by, created_at_ms, updated_at_ms)
		VALUES ($2 || '-earlier', $1, 'deactivated', $2, $2, 1, 1)`,
	`INSERT INTO users (id, project_id, created_at_ms, updated_at_ms) VALUES ($2 || '-child', $1, 1, 1)`,
	`INSERT INTO users (id, project_id, created_at_ms, updated_at_ms) VALUES ($2 || '-parent', $1, 1, 1)`,
	`INSERT INTO guardian_edges (project_id, guardian_user_id, child_user_id, created_at_ms) VALUES ($1, $2, $2 || '-child', 1)`,
	`INSERT INTO guardian_edges (project_id, guardian_user_id, child_user_id, created_at_ms) VALUES ($1, $2 || '-parent', $2, 1)`,
	`INSERT INTO guardian_deletion_receipts (project_id, guardian_user_id, child_user_id, completed_at_ms)
		VALUES ($1, $2, $2 || '-child before', 1)`,
	`INSERT INTO guardian_deletion_receipts (project_id, guardian_user_id, child_user_id, completed_at_ms)
		VALUES ($1, $2 || '-parent before', $2, 1)`,
	`INSERT INTO parental_consents (id, project_id, child_user_id, consenting_user_id, granted_at_ms, revoked_at_ms, revoked_by_user_id)
		VALUES ($2 || '-agreed', $1, $2 || '-child', $2, 1, 2, $2)`,
	`INSERT INTO parental_consents (id, project_id, child_user_id, consenting_user_id, granted_at_ms)
		VALUES ($2 || '-allowed', $1, $2, $2 || '-parent', 1)`,
	`INSERT INTO guardian_invitations (id, project_id, child_user_id, email, invited_by_user_id, token_sha256, status, created_at_ms, expires_at_ms)
		VALUES ($2 || '-asks', $1, $2 || '-child', 'dave@example.com', $2, sha256(convert_to($2 || '-asks', 'UTF8')), 'open', 1, 9000000000000)`,
	`INSERT INTO guardian_invitations (id, project_id, child_user_id, email, invited_by_user_id, token_sha256, status, accepted_by_user_id,
			created_at_ms, expires_at_ms, ended_at_ms)
		VALUES ($2 || '-was asked', $1, $2 || '-child', $2 || '@example.com', $2 || '-parent', sha256(convert_to($2 || '-was asked', 'UTF8')),
			'accepted', $2, 1, 9000000000000, 2)`,
	`INSERT INTO guardian_invitations (id, project_id, child_user_id, email, invited_by_user_id, token_sha256, status, created_at_ms, expires_at_ms)
		VALUES ($2 || '-asked for', $1, $2, 'dave@example.com', $2 || '-parent', sha256(convert_to($2 || '-asked for', 'UTF8')), 'open', 1,
			9000000000000)`,
	`INSERT INTO identity_verifications (id, project_id, verification_id, user_id, provider, status, created_at_ms, updated_at_ms)
		VALUES ($2 || '-checked', $1, $2 || '-checked', $2, 'a provider', 'verified', 1, 1)`,

	`INSERT INTO project_members (project_id, user_id, role, created_at_ms) VALUES ($1, $2, 'admin', 1)`,
	`INSERT INTO project_owner_admissions (id, project_id, method, email, user_id, invitation_id, expires_at_ms, created_at_ms)
		VALUES ($2 || '-owner', $1, 'invitation', $2 || '@example.com', $2, $2 || '-owner', 9000000000000, 1)`,
	`INSERT INTO platform_admin_grants (project_id, user_id, granted_by, created_at_ms) VALUES ($1, $2, 'somebody', 1)`,
	`INSERT INTO platform_admin_grants (project_id, user_id, granted_by, created_at_ms) VALUES ($1, $2 || '-child', $2, 1)`,
	`INSERT INTO groups (id, project_id, name, created_by, created_at_ms, updated_at_ms) VALUES ($2 || '-group', $1, $2, $2, 1, 1)`,
	`INSERT INTO group_memberships (project_id, group_id, user_id, created_at_ms) VALUES ($1, $2 || '-group', $2, 1)`,
	`INSERT INTO groups (id, project_id, tenant_id, name, created_by, created_at_ms, updated_at_ms)
		VALUES ($2 || '-of-co', $1, $2 || '-co', 'Finance', $2, 1, 1)`,
	`INSERT INTO group_memberships (project_id, group_id, user_id, created_at_ms) VALUES ($1, $2 || '-of-co', $2, 1)`,
	`INSERT INTO account_languages (project_id, user_id, language, chosen, updated_at_ms) VALUES ($1, $2, 'de', true, 1)`,
	`INSERT INTO message_words (project_id, kind, language, body, version, updated_by, updated_at_ms)
		VALUES ($1, 'of ' || $2, 'de', 'Hallo', 1, $2, 1)`,
	`INSERT INTO admin_help_requests (id, project_id, email, status, resolved_by, created_at_ms)
		VALUES ($2 || '-help', $1, 'dave@example.com', 'resolved', $2, 1)`,
	`INSERT INTO audit_events (id, project_id, event_type, actor, target, occurred_at_ms) VALUES ($2 || '-line', $1, 'an event', $2, $2, 1)`,
	`INSERT INTO client_requests (project_id, user_id, procedure, client_request_id, result_id, request_digest, created_at_ms)
		VALUES ($1, $2, 'a call', 'a request', 'an id', 'a digest', 1)`,
	`INSERT INTO outgoing_messages (id, project_id, kind, channel, user_id, to_digest, language, created_at_ms)
		VALUES ($2 || '-mail', $1, 'a message', 'mail', $2, '\x01', 'en', 1)`,

	`INSERT INTO sessions (id, project_id, sid, user_id, created_at_ms) VALUES ($2 || '-session', $1, $2 || '-sid', $2, 1)`,
	`INSERT INTO refresh_tokens (id, project_id, token_hash, user_id, sid, expires_at_ms, created_at_ms)
		VALUES ($2 || '-token', $1, $2 || '-token', $2, $2 || '-sid', 9000000000000, 1)`,
	`INSERT INTO proof_attempts (id, project_id, use, way, user_id, created_at_ms, expires_at_ms)
		VALUES ($2 || '-begun', $1, 'sign_in', 'password', $2, 1, 9000000000000)`,
	`INSERT INTO proof_attempts (id, project_id, use, way, user_id, created_at_ms, expires_at_ms, proved_at_ms, used_at_ms)
		VALUES ($2 || '-used', $1, 'sign_in', 'password', $2, 1, 9000000000000, 2, 3)`,
	`INSERT INTO qr_login_sessions (id, project_id, session_id, status, user_id, expires_at_ms, created_at_ms, updated_at_ms)
		VALUES ($2 || '-scan', $1, $2 || '-scan', 'approved', $2, 9000000000000, 1, 1)`,
	`INSERT INTO password_reset_tokens (id, project_id, token_hash, user_id, expires_at_ms, created_at_ms)
		VALUES ($2 || '-reset', $1, $2 || '-reset', $2, 9000000000000, 1)`,
	`INSERT INTO passkey_challenges (id, project_id, challenge, user_id, challenge_type, expires_at_ms, created_at_ms)
		VALUES ($2 || '-challenge', $1, $2 || '-challenge', $2, 'registration', 9000000000000, 1)`,

	`INSERT INTO oidc_clients (project_id, id, name, type, redirect_uris, scopes, require_pkce, require_consent, access_token_seconds,
			id_token_seconds, revision, created_at_ms, updated_at_ms)
		VALUES ($1, $2 || '-app', 'Beta', 'public', '[]', '[]', true, true, 3600, 3600, 1, 1, 1)`,
	`INSERT INTO oidc_consents (project_id, user_id, client_id, client_revision, scopes, granted_at_ms)
		VALUES ($1, $2, $2 || '-app', 1, '["openid"]', 1)`,
	`INSERT INTO oidc_authorizations (project_id, id, client_id, client_revision, redirect_uri, scopes, created_at_ms, expires_at_ms,
			status, user_id, retain_until_ms, revision)
		VALUES ($1, $2 || '-request', $2 || '-app', 1, 'https://example.com', '[]', 1, 9000000000000, 'approved', $2, 9000000000000, 1)`,
	`INSERT INTO apps (project_id, client_id, updated_by, updated_at_ms) VALUES ($1, $2 || '-app', $2, 1)`,
	`INSERT INTO app_access (project_id, client_id, position, who_kind, who) VALUES ($1, $2 || '-app', 0, 'person', $2)`,
	`INSERT INTO app_sessions (id, project_id, client_id, user_id, sid, began_at_ms, expires_at_ms)
		VALUES ($2 || '-opened', $1, $2 || '-app', $2, $2 || '-sid', 1, 9000000000000)`,

	`INSERT INTO project_resource_servers (project_id, id, resource, secret_sha256, created_at_ms, secret_set_at_ms, updated_by, updated_at_ms)
		VALUES ($1, $2 || '-service', 'https://example.com/' || $2, sha256(convert_to($2 || '-secret', 'UTF8')), 1, 1, $2, 1)`,
	`INSERT INTO program_words (project_id, tenant_id, client_id, word, set_by, set_at_ms) VALUES ($1, $2 || '-co', $2 || '-program', 'refused', $2, 1)`,
	`INSERT INTO program_asks (project_id, tenant_id, client_id, user_id, asked_at_ms) VALUES ($1, $2 || '-co', $2 || '-program', $2, 1)`,
	`INSERT INTO program_requests (id, project_id, client_id, resource, scopes, redirect_uri, challenge, asked_at_ms, expires_at_ms, user_id,
			answer, acts_as_user_id, given, proofs)
		VALUES ($2 || '-asked', $1, $2 || '-program', 'https://example.com/' || $2, '{read}', 'http://127.0.0.1/', 'a challenge', 1,
			9000000000000, $2, 'yes', $2 || '-robot', '{read}', '[]')`,
	`INSERT INTO program_grants (id, project_id, user_id, client_id, resource, scopes, proofs, made_at_ms)
		VALUES ($2 || '-let', $1, $2, $2 || '-program', 'https://example.com/' || $2, '{read}', '[]', 1)`,
	`INSERT INTO program_grants (id, project_id, user_id, acts_as_user_id, tenant_id, client_id, resource, scopes, proofs, made_at_ms)
		VALUES ($2 || '-let as', $1, $2, $2 || '-robot', $2 || '-co', $2 || '-program', 'https://example.com/' || $2, '{read}', '[]', 1)`,
	`INSERT INTO program_grants (id, project_id, user_id, client_id, resource, scopes, proofs, made_at_ms, ended_at_ms, ended_why, ended_by)
		VALUES ($2 || '-over', $1, $2, $2 || '-program', 'https://example.com/' || $2, '{read}', '[]', 1, 2, 'by_human', $2)`,

	`INSERT INTO email_change_tokens (id, project_id, token_hash, user_id, expires_at_ms, created_at_ms)
		VALUES ($2 || '-change', $1, $2 || '-change', $2, 9000000000000, 1)`,
	`INSERT INTO email_verification_tokens (id, project_id, token_hash, user_id, email, expires_at_ms, created_at_ms)
		VALUES ($2 || '-verify', $1, $2 || '-verify', $2, 'dave@example.com', 9000000000000, 1)`,
	`INSERT INTO login_challenges (id, project_id, challenge_id, user_id, expires_at_ms, created_at_ms)
		VALUES ($2 || '-login', $1, $2 || '-login', $2, 9000000000000, 1)`,
	`INSERT INTO oauth_one_time_codes (id, project_id, code_hash, user_id, expires_at_ms, created_at_ms)
		VALUES ($2 || '-once', $1, $2 || '-once', $2, 9000000000000, 1)`,
	`INSERT INTO phone_verification_codes (id, project_id, user_id, phone_number, code_hash, expires_at_ms, created_at_ms)
		VALUES ($2 || '-phone', $1, $2, '+15550100', $2 || '-phone', 9000000000000, 1)`,
	`INSERT INTO recovery_email_codes (id, project_id, user_id, email, code_hash, expires_at_ms, created_at_ms)
		VALUES ($2 || '-recovery', $1, $2, 'dave@example.com', $2 || '-recovery', 9000000000000, 1)`,

	`INSERT INTO sessions (id, project_id, sid, user_id, created_at_ms) VALUES ($2 || '-run', $1, $2 || '-run', $2 || '-robot', 1)`,
	`INSERT INTO non_human_identity_sessions (project_id, sid, identity_id, key_id, created_at_ms, renewed_at_ms)
		VALUES ($1, $2 || '-run', $2 || '-robot', 'a key', 1, 1)`,
	`INSERT INTO non_human_identity_creation_receipts (project_id, caller_id, request_id, fingerprint, owner_id, non_human_identity_id)
		VALUES ($1, $2, 'a request', 'a digest', $2, $2 || '-robot')`,
	`INSERT INTO oauth_clients (project_id, id, kind, registration_json, revision, created_at_ms, updated_at_ms, consent_revision)
		VALUES ($1, $2 || '-client', 'native_public', '{}', 1, 1, 1, 1)`,
	`INSERT INTO non_human_identity_authorizations (project_id, id, client_id, owner_id, data_json, revision, expires_at_ms)
		VALUES ($1, $2 || '-approval', $2 || '-client', $2, '{}', 1, 9000000000000)`,
}

// mergeFill gives each of these people a row in every column a merge has to do with.
func (b *mergeBench) mergeFill(ctx context.Context, t *testing.T, names ...string) {
	t.Helper()
	carol := b.person(ctx, t, "carol")
	for _, name := range names {
		who := b.person(ctx, t, name)
		address := b.knows(ctx, t, who, mergeEmail(name+"@example.com"), mergeMain)
		b.passwordIs(ctx, t, who)
		b.passkey(ctx, t, who)
		b.authenticator(ctx, t, who, "a code")
		b.appPassword(ctx, t, who, address.ID, "the phone of "+name)
		b.place(ctx, t, b.company(ctx, t, name+"-co"), who, identity.RoleMember, mergeBy(address.ID),
			func(p *identity.TenantMembership) { p.RoleGrantedBy = who })
		b.key(ctx, t, b.robot(ctx, t, name+"-robot", who, ""), who)
		offered := b.robot(ctx, t, name+"-offered", carol, "")
		require.NoError(t, b.d.NonHumans.SetOffer(ctx, identity.ProjectOf(ctx).ID, offered, who, b.clock.Load()))
	}
	b.olderClients(ctx, t)
	for _, row := range mergeRows {
		for _, name := range names {
			b.exec(ctx, t, row, identity.ProjectOf(ctx).ID, identity.ProjectOf(ctx).ID+"-"+name)
		}
	}
}

// mergeColumns reads from the database every column that can name an account: what refers to users, and each text or
// list of texts with a name like one.
func (b *mergeBench) mergeColumns(ctx context.Context, t *testing.T) []string {
	t.Helper()
	rows, err := b.db.Query(ctx, `
		SELECT c.table_name::text || '.' || c.column_name::text
		FROM information_schema.columns AS c
		JOIN information_schema.tables AS t USING (table_schema, table_name)
		WHERE c.table_schema = current_schema() AND t.table_type = 'BASE TABLE'
			AND (c.data_type IN ('text', 'character varying') OR c.udt_name IN ('_text', '_varchar'))
			AND c.column_name ~ '(user|owner|actor|target|guardian|child|caller|trier|adder|who|identity_id)|_by$'
		UNION
		SELECT r.relname::text || '.' || a.attname::text
		FROM pg_constraint AS f
		JOIN pg_class AS r ON r.oid = f.conrelid
		JOIN pg_attribute AS a ON a.attrelid = f.conrelid AND a.attnum = ANY(f.conkey)
		WHERE f.contype = 'f' AND f.confrelid = 'users'::regclass AND a.attname <> 'project_id'
		ORDER BY 1`)
	require.NoError(t, err)
	found, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	require.NotEmpty(t, found)
	return found
}

// mergeNamed counts the rows of tables that have each value in a column. A row with a list counts once for each in it.
func mergeNamed(t *testing.T, tables map[string][]string, column string) map[string]int {
	t.Helper()
	table, name, _ := strings.Cut(column, ".")
	found := map[string]int{}
	for _, line := range tables[table] {
		var row map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &row))
		switch value := row[name].(type) {
		case string:
			found[value]++
		case []any:
			for _, one := range value {
				text, _ := one.(string)
				found[text]++
			}
		}
	}
	return found
}

func TestEveryTableThatNamesAnAccountIsSettled(t *testing.T) {
	t.Parallel()
	b, ctx := newMergeBench(t)

	listed := map[string]int{}
	for _, column := range mergeListed() {
		listed[column]++
	}
	columns := b.mergeColumns(ctx, t)
	for _, column := range columns {
		assert.Equal(t, 1, listed[column], "%s has to be in one of the five lists", column)
	}
	for column := range listed {
		assert.Contains(t, columns, column, "a list has a column that names no account, or is not there")
	}

	b.mergeFill(ctx, t, "ada", "alan", "bob")
	project := identity.ProjectOf(ctx).ID
	ada, alan, bob := project+"-ada", project+"-alan", project+"-bob"
	hers := b.signedIn(ctx, t, ada)
	live := func(column string) map[string]int {
		found := map[string]int{}
		for _, who := range []string{ada, alan, bob} {
			found[who] = b.count(ctx, t, mergeTable(column), mergeEnds[column].live, who)
		}
		return found
	}
	wasLive := map[string]map[string]int{}
	for column := range mergeEnds {
		wasLive[column] = live(column)
	}
	before := b.tables(ctx, t)
	require.NoError(t, b.Merge(hers, ada, alan, false))
	after := b.tables(ctx, t)

	// counts is how many rows named each of the three in a column, and how many do now. Each had one to begin with, as the
	// test would show nothing otherwise.
	counts := func(column string) (was, is map[string]int) {
		was, is = mergeNamed(t, before, column), mergeNamed(t, after, column)
		for _, who := range []string{ada, alan, bob} {
			assert.Positive(t, was[who], "%s has no row for %s", column, who)
		}
		assert.Equal(t, was[bob], is[bob], "%s: bob has nothing to do with it", column)
		return was, is
	}
	for column, why := range mergeMoves {
		was, is := counts(column)
		want := was[ada] + was[alan]
		if mergeOneEach[column] {
			want = 1
		}
		assert.Equal(t, want, is[ada], "%s moves: %s", column, why)
		assert.Zero(t, is[alan], "%s moves: %s", column, why)
	}
	for column, ends := range mergeEnds {
		was, is := wasLive[column], live(column)
		for who, n := range was {
			assert.Positive(t, n, "%s has no live row for %s", column, who)
		}
		assert.Equal(t, map[string]int{ada: was[ada], alan: 0, bob: was[bob]}, is, "%s ends: %s", column, ends.why)
	}
	for column, why := range mergeDrops {
		was, is := counts(column)
		assert.Zero(t, is[alan], "%s goes: %s", column, why)
		assert.Equal(t, was[ada], is[ada], "%s: what the survivor has stays", column)
	}
	for column, why := range mergeLeaves {
		if mergeShut[column] {
			assert.Empty(t, before[mergeTable(column)], "%s takes rows, so the test has to give it some", column)
			continue
		}
		was, is := counts(column)
		assert.Equal(t, was[alan], is[alan], "%s stays: %s", column, why)
		assert.GreaterOrEqual(t, is[ada], was[ada], "%s stays: %s", column, why)
	}

	assert.Empty(t, b.account(ctx, t, alan).PasswordHash)
	assert.Equal(t, ada, b.account(ctx, t, alan).MergedIntoUserID)
	assert.Equal(t, 1, b.count(ctx, t, "proof_attempts", "user_id = $2 AND used_at_ms > 0", alan), "a proof that was used is history")

	assert.Zero(t, b.count(ctx, t, "non_human_identity_authorizations", "owner_id = $2 AND revoked_at_ms = 0", alan), "an approval of an account that is gone")

	// A table that is history alone has every row it had.
	changed := map[string]bool{"non_human_identity_authorizations": true} // Each of its rows is voided.
	for column := range mergeMoves {
		changed[mergeTable(column)] = true
	}
	for column := range mergeEnds {
		changed[mergeTable(column)] = true
	}
	for column := range mergeDrops {
		changed[mergeTable(column)] = true
	}
	for column := range mergeLeaves {
		if table := mergeTable(column); !changed[table] && !mergeShut[column] {
			assert.Subset(t, after[table], before[table], table)
		}
	}
	for table, lines := range mergeNaming(before, bob) {
		assert.Subset(t, after[table], lines, "%s: bob has nothing to do with it", table)
	}
}

// mergeListed are the columns of the five lists, each as often as it is in one.
func mergeListed() []string {
	var columns []string
	for _, list := range []map[string]string{mergeMoves, mergeDrops, mergeLeaves, mergeOthers} {
		columns = append(columns, slices.Collect(maps.Keys(list))...)
	}
	return append(columns, slices.Collect(maps.Keys(mergeEnds))...)
}

// mergeTable is the table of a column.
func mergeTable(column string) string {
	table, _, _ := strings.Cut(column, ".")
	return table
}
