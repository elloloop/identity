-- One of everything the older tables hold: an account of every kind, a company with every kind of rule, and every kind
-- of clash between two names. It is written at version 98, one version before the new tables are there, and the tests
-- of the check and of the copy both read it. It runs as one text, so as one transaction.
--
-- Every id begins with its project and says who it is and never an address or a number, as a finding is printed by its
-- id. Passwords, passkeys, authenticators, recovery codes and refresh tokens are words that open nothing: a test puts
-- real ones in their place. Times are milliseconds. A company verified its domain at 50, so an address that was proved
-- at 60 was proved after it, and one proved at 10 before.
--
-- These stop the move until somebody puts them right:
--   shop-wendy     an address that is not plain ASCII
--   shop-xavier    a number without its "+"
--   shop-theta     a rule with a word that is no way in
--   shop-zeta      a sign-in at an issuer that many organisations share, with nothing that ties it to one
--   shop-eta       a sign-in in the shape of no protocol
--   shop-epsilon   a rule that takes only a sign-in of the company's own, which nobody has used yet
--   market-lambda  a rule that takes only what its project does not offer
-- A setting that no project may have would stop it too, and is in no project here.

INSERT INTO projects (id, storage_scope_id, name, status, config_json, created_at_ms, updated_at_ms) VALUES
	('shop', 'shop', 'Shop', 'active', '{"access": {"mode": "open"}, "phone": {"reassign_after_seconds": 60}}', 1, 1),
	('market', 'market', 'Market', 'active', '{
		"access": {"mode": "open"},
		"login": {"allowed_methods": "password,email_otp,oauth"},
		"oauth": {"google": {"source": "host_default"}},
		"phone": {"sms": {"source": "host_default"}},
		"branding": {"source": "host_default"},
		"return_urls": {"source": "host_default"},
		"email_delivery": {"source": "host_default"}
	}', 1, 1);

-- The other project. Its Alice has the address and the Google account of the one in shop, and is somebody else there.

SELECT set_config('app.current_project_id', 'market', true);

INSERT INTO users (id, project_id, email, email_verified, email_verified_at_ms, username, password_hash, name, created_at_ms, updated_at_ms) VALUES
	('market-alice', 'market', 'alice@acme.example', true, 60, '', 'password', 'Alice', 10, 10),
	('market-carol', 'market', '', false, 0, 'carol', 'password', 'Carol', 10, 10);

INSERT INTO oauth_identities (id, project_id, user_id, provider, provider_user_id, email_at_link_time, created_at_ms) VALUES
	('market-alice-google', 'market', 'market-alice', 'google', 'at-google-alice', 'alice@acme.example', 60);

INSERT INTO tenants (id, project_id, name, primary_domain, status, created_by, created_at_ms, updated_at_ms) VALUES
	('market-acme', 'market', 'Acme', 'acme.example', 'claimed', 'market-alice', 10, 10),
	('market-lambda', 'market', 'Lambda', '', 'claimed', '', 10, 10);

INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, status, verified_at_ms, created_at_ms, updated_at_ms) VALUES
	('market-acme-domain', 'market', 'market-acme', 'acme.example', 'dns_txt', 'verified', 50, 10, 50);

INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, source, role, status, created_at_ms, updated_at_ms) VALUES
	('market-alice-acme', 'market', 'market-acme', 'market-alice', 'created', 'owner', 'active', 10, 10),
	('market-carol-lambda', 'market', 'market-lambda', 'market-carol', 'added', 'member', 'active', 10, 10);

INSERT INTO login_policies (id, project_id, tenant_id, allowed_methods, created_at_ms, updated_at_ms) VALUES
	('market-lambda-rule', 'market', 'market-lambda', 'passkey', 10, 20);

INSERT INTO oidc_clients (project_id, id, name, type, redirect_uris, scopes, require_pkce, require_consent, access_token_seconds,
	id_token_seconds, disabled, revision, created_at_ms, updated_at_ms) VALUES
	('market', 'market-wiki', 'Wiki', 'public', '[]', '["openid"]', true, false, 300, 300, false, 1, 1, 1);

-- The shop: people.

SELECT set_config('app.current_project_id', 'shop', true);

INSERT INTO users (id, project_id, email, email_verified, email_verified_at_ms, phone_number, phone_verified, phone_verified_at_ms,
	username, password_hash, name, status, created_at_ms, updated_at_ms) VALUES
	-- Alice has one of each way.
	('shop-alice', 'shop', 'Alice@Acme.Example', true, 60, '', false, 0, '', 'password', 'Alice Adams', 'active', 10, 10),
	-- Bob has an authenticator beside the password.
	('shop-bob', 'shop', 'bob@beta.example', true, 60, '', false, 0, '', 'password', 'Bob Brown', 'active', 10, 10),
	-- Carol has only a username, and Dan only a phone.
	('shop-carol', 'shop', '', false, 0, '', false, 0, 'carol', 'password', 'Carol', 'active', 10, 10),
	('shop-dan', 'shop', '', false, 0, '+12025550101', true, 60, '', '', 'Dan', 'active', 10, 10),
	-- Erin never proved the address.
	('shop-erin', 'shop', 'erin@example.com', false, 0, '', false, 0, '', 'password', 'Erin', 'active', 10, 10),
	-- Grace and Gwen have one address once the tag is left out. Grace proved it, and Gwen has a username too.
	('shop-grace', 'shop', 'grace@example.com', true, 60, '', false, 0, '', 'password', 'Grace', 'active', 20, 20),
	('shop-gwen', 'shop', 'Grace+news@example.com', false, 0, '', false, 0, 'gwen', 'password', 'Gwen', 'active', 10, 10),
	-- Heidi and Ivan have one number. Ivan proved it later, and Heidi is the one who claimed it.
	('shop-heidi', 'shop', '', false, 0, '+12025550102', true, 60, '', '', 'Heidi', 'active', 10, 10),
	('shop-ivan', 'shop', 'ivan@example.com', true, 60, '+12025550102', true, 90, '', 'password', 'Ivan', 'active', 10, 10),
	-- Judy and Julia have one username but for the case. Judy was there first.
	('shop-judy', 'shop', '', false, 0, '', false, 0, 'judy', 'password', 'Judy', 'active', 10, 10),
	('shop-julia', 'shop', 'julia@example.com', true, 60, '', false, 0, 'Judy', 'password', 'Julia', 'active', 20, 20),
	-- Ken gets the account back with an address that Ivan signs in with.
	('shop-ken', 'shop', 'ken@example.com', true, 60, '', false, 0, '', '', 'Ken', 'active', 10, 10),
	-- Mallory wrote down an address of Alice's, and has no other name.
	('shop-mallory', 'shop', 'alice+mallory@acme.example', false, 0, '', false, 0, '', 'password', 'Mallory', 'active', 5, 5),
	-- Nina's account was merged into Olga's.
	('shop-nina', 'shop', 'nina@example.com', true, 60, '', false, 0, 'nina', 'password', 'Nina', 'active', 10, 10),
	('shop-olga', 'shop', 'olga@example.com', true, 60, '', false, 0, '', 'password', 'Olga', 'active', 10, 10),
	-- One of each state in which nobody signs in, and one that waits to be deleted.
	('shop-peggy', 'shop', 'peggy@example.com', true, 60, '', false, 0, 'peggy', 'password', 'Peggy', 'deactivated', 10, 10),
	('shop-quinn', 'shop', 'quinn@example.com', true, 60, '', false, 0, '', 'password', 'Quinn', 'suspended', 10, 10),
	('shop-rupert', 'shop', 'rupert@example.com', false, 0, '', false, 0, '', '', 'Rupert', 'invited', 10, 10),
	('shop-zoe', 'shop', 'zoe@example.com', true, 60, '', false, 0, '', 'password', 'Zoe', 'pending_parental_consent', 10, 10),
	('shop-yara', 'shop', 'yara@example.com', true, 60, '', false, 0, '', 'password', 'Yara', 'pending_deletion', 10, 10),
	-- A directory made Sybil's account and maybe Trent's. Only of Sybil's there is a record.
	('shop-sybil', 'shop', 'sybil@acme.example', true, 60, '', false, 0, '', '', 'Sybil Stone', 'active', 10, 10),
	('shop-trent', 'shop', 'trent@example.com', true, 60, '', false, 0, '', 'password', 'Trent', 'active', 10, 10),
	-- Una is a child, and Olga the guardian.
	('shop-una', 'shop', '', false, 0, '', false, 0, 'una', 'password', 'Una', 'active', 10, 10),
	-- Victor proved the address before the company verified its domain.
	('shop-victor', 'shop', 'victor@gamma.example', true, 10, '', false, 0, '', 'password', 'Victor', 'active', 5, 5),
	-- Walter is a member of a company, and has no name but a phone.
	('shop-walter', 'shop', '', false, 0, '+12025550103', true, 60, '', '', 'Walter', 'active', 10, 10),
	-- What the move cannot read.
	('shop-wendy', 'shop', 'wendy@büro.example', true, 60, '', false, 0, '', 'password', 'Wendy', 'active', 10, 10),
	('shop-xavier', 'shop', '', false, 0, '2025550104', true, 60, '', '', 'Xavier', 'active', 10, 10);

UPDATE users SET merged_into_user_id = 'shop-olga' WHERE id = 'shop-nina';
UPDATE users SET deactivated_at_ms = 70 WHERE id = 'shop-peggy';
UPDATE users SET invited_by = 'shop-alice', invited_at_ms = 40 WHERE id = 'shop-rupert';
UPDATE users SET deletion_scheduled_at_ms = 32503680000000 WHERE id = 'shop-yara';
UPDATE users SET external_id = 'E-1' WHERE id = 'shop-sybil';
UPDATE users SET external_id = 'E-2' WHERE id = 'shop-trent';

INSERT INTO users (id, project_id, email, is_anonymous, anonymous_last_seen_ms, created_at_ms, updated_at_ms) VALUES
	('shop-visitor', 'shop', '', true, 60, 10, 10);

INSERT INTO users (id, project_id, email, name, identity_kind, owner_user_id, created_at_ms, updated_at_ms) VALUES
	('shop-robot', 'shop', '', 'Build', 'non_human', 'shop-alice', 10, 10);
INSERT INTO non_human_identity_states (project_id, identity_id) VALUES ('shop', 'shop-robot');
INSERT INTO non_human_identity_keys (project_id, id, identity_id, name, algorithm, public_key, created_by, created_at_ms, expires_at_ms) VALUES
	('shop', 'shop-key-1', 'shop-robot', 'build', 'eddsa', '\x01', 'shop-alice', 20, 32503680000000),
	('shop', 'shop-key-2', 'shop-robot', 'build', 'eddsa', '\x02', 'shop-robot', 30, 32503680000000);

INSERT INTO guardian_edges (project_id, guardian_user_id, child_user_id, created_at_ms) VALUES ('shop', 'shop-olga', 'shop-una', 10);

INSERT INTO audit_events (id, project_id, event_type, target, success, details, occurred_at_ms) VALUES
	('shop-sybil-made', 'shop', 'user_invited', 'shop-sybil', true, '{"source": "scim"}', 10),
	('shop-rupert-asked', 'shop', 'user_invited', 'shop-rupert', true, '{"source": "admin"}', 40);

-- What they sign in with.

INSERT INTO oauth_identities (id, project_id, user_id, provider, provider_user_id, email_at_link_time, created_at_ms) VALUES
	('shop-alice-google', 'shop', 'shop-alice', 'google', 'at-google-alice', 'alice@acme.example', 60),
	('shop-nobodys-google', 'shop', 'market-alice', 'google', 'at-google-nobody', 'lost@example.com', 60);

INSERT INTO phone_number_claims (project_id, phone_number, user_id, claimed_at_ms) VALUES
	('shop', '+12025550101', 'shop-dan', 60),
	('shop', '+12025550102', 'shop-heidi', 60),
	('shop', '+12025550103', 'shop-walter', 60);

INSERT INTO user_recovery_emails (id, project_id, user_id, email, verified_at_ms) VALUES
	('shop-alice-back', 'shop', 'shop-alice', 'alice@example.com', 70),
	('shop-ken-back', 'shop', 'shop-ken', 'ivan@example.com', 70);

INSERT INTO passkeys (id, project_id, credential_id, user_id, public_key, created_at_ms) VALUES
	('shop-alice-passkey', 'shop', 'passkey', 'shop-alice', 'passkey', 60);

INSERT INTO totp_secrets (id, project_id, user_id, secret_encrypted, verified, created_at_ms) VALUES
	('shop-bob-authenticator', 'shop', 'shop-bob', 'authenticator', true, 60);

INSERT INTO recovery_codes (id, project_id, user_id, code_hash, created_at_ms) VALUES
	('shop-bob-code-1', 'shop', 'shop-bob', 'code-1', 60),
	('shop-bob-code-2', 'shop', 'shop-bob', 'code-2', 60);

-- Alice's session was kept. Dan's was not, and only a refresh token knows of it. Grace's has ended.
INSERT INTO sessions (id, project_id, sid, user_id, created_at_ms, revoked_at_ms) VALUES
	('shop-alice-laptop', 'shop', 'shop-alice-laptop', 'shop-alice', 80, 0),
	('shop-grace-laptop', 'shop', 'shop-grace-laptop', 'shop-grace', 80, 90);

INSERT INTO refresh_tokens (id, project_id, token_hash, user_id, sid, expires_at_ms, created_at_ms, session_started_at_ms, auth_time_ms) VALUES
	('shop-alice-token', 'shop', 'token-alice', 'shop-alice', 'shop-alice-laptop', 32503680000000, 80, 80, 80),
	('shop-dan-token', 'shop', 'token-dan', 'shop-dan', '', 32503680000000, 80, 80, 80);

-- The shop: companies.

INSERT INTO tenants (id, project_id, name, primary_domain, status, created_by, created_at_ms, updated_at_ms) VALUES
	('shop-acme', 'shop', 'Acme', 'acme.example', 'claimed', 'shop-alice', 10, 10),
	('shop-beta', 'shop', 'Beta', 'beta.example', 'claimed', 'shop-bob', 10, 10),
	('shop-gamma', 'shop', 'Gamma', 'gamma.example', 'claimed', 'shop-olga', 10, 10),
	('shop-delta', 'shop', 'Delta', '', 'claimed', 'shop-judy', 10, 10),
	('shop-epsilon', 'shop', 'Epsilon', '', 'claimed', '', 10, 10),
	('shop-zeta', 'shop', 'Zeta', '', 'claimed', '', 10, 10),
	('shop-eta', 'shop', 'Eta', '', 'claimed', '', 10, 10),
	('shop-theta', 'shop', 'Theta', '', 'claimed', '', 10, 10),
	('shop-iota', 'shop', 'Iota', '', 'latent', '', 10, 10),
	('shop-kappa', 'shop', 'Kappa', '', 'suspended', '', 10, 10);

INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, status, verified_at_ms, created_at_ms, updated_at_ms) VALUES
	('shop-acme-domain', 'shop', 'shop-acme', 'acme.example', 'dns_txt', 'verified', 50, 10, 50),
	('shop-beta-domain', 'shop', 'shop-beta', 'beta.example', 'dns_txt', 'verified', 50, 10, 50),
	('shop-gamma-domain', 'shop', 'shop-gamma', 'gamma.example', 'dns_txt', 'verified', 50, 10, 50),
	('shop-iota-domain', 'shop', 'shop-iota', 'iota.example', 'dns_txt', 'pending', 0, 10, 10);

INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, source, role, status, created_at_ms, updated_at_ms) VALUES
	('shop-alice-acme', 'shop', 'shop-acme', 'shop-alice', 'created', 'owner', 'active', 10, 10),
	('shop-sybil-acme', 'shop', 'shop-acme', 'shop-sybil', 'domain', 'member', 'active', 10, 10),
	('shop-erin-acme', 'shop', 'shop-acme', 'shop-erin', 'invited', 'member', 'inactive', 10, 10),
	('shop-bob-beta', 'shop', 'shop-beta', 'shop-bob', 'created', 'owner', 'active', 10, 10),
	('shop-grace-beta', 'shop', 'shop-beta', 'shop-grace', 'invited', 'member', 'active', 10, 10),
	('shop-olga-gamma', 'shop', 'shop-gamma', 'shop-olga', 'created', 'owner', 'active', 10, 10),
	('shop-victor-gamma', 'shop', 'shop-gamma', 'shop-victor', 'domain', 'member', 'active', 10, 10),
	('shop-judy-delta', 'shop', 'shop-delta', 'shop-judy', 'created', 'owner', 'active', 10, 10),
	('shop-carol-delta', 'shop', 'shop-delta', 'shop-carol', 'added', 'member', 'active', 10, 10),
	('shop-walter-delta', 'shop', 'shop-delta', 'shop-walter', 'added', 'member', 'active', 10, 10),
	('shop-trent-epsilon', 'shop', 'shop-epsilon', 'shop-trent', 'invited', 'admin', 'active', 10, 10),
	('shop-gwen-delta', 'shop', 'shop-delta', 'shop-gwen', 'invited', 'member', 'active', 10, 10),
	('shop-ivan-kappa', 'shop', 'shop-kappa', 'shop-ivan', 'invited', 'member', 'active', 10, 10);

-- Acme and Iota have no rule.
INSERT INTO login_policies (id, project_id, tenant_id, allowed_methods, sso_required, require_2fa, sso_connection_json, created_at_ms, updated_at_ms) VALUES
	('shop-beta-rule', 'shop', 'shop-beta', '', false, true, '{}', 10, 20),
	('shop-gamma-rule', 'shop', 'shop-gamma', '', false, false,
		'{"oidc": {"issuer": "https://login.gamma.example", "client_id": "gamma-client", "client_secret": "gamma-secret"}}', 10, 20),
	('shop-delta-rule', 'shop', 'shop-delta', 'password', false, false, '{}', 10, 20),
	('shop-epsilon-rule', 'shop', 'shop-epsilon', 'sso', true, false,
		'{"oidc": {"issuer": "https://login.epsilon.example", "client_id": "epsilon-client"}}', 10, 20),
	('shop-zeta-rule', 'shop', 'shop-zeta', '', false, false,
		'{"issuer": "https://login.microsoftonline.com/common/v2.0", "client_id": "zeta-client"}', 10, 20),
	('shop-eta-rule', 'shop', 'shop-eta', '', false, false, '{"button": "Eta"}', 10, 20),
	('shop-theta-rule', 'shop', 'shop-theta', 'password,magic', false, false, '{}', 10, 20),
	('shop-kappa-rule', 'shop', 'shop-kappa', 'sso', true, false, '{"saml": {"metadata_url": "https://login.kappa.example/metadata"}}', 10, 20);

INSERT INTO tenant_invitations (id, project_id, tenant_id, token_hash, email, status, expires_at_ms, created_at_ms) VALUES
	('shop-rupert-invitation', 'shop', 'shop-acme', 'invitation', 'rupert@example.com', 'pending', 32503680000000, 40);

-- The shop: apps, and what Walter allowed one of them.

INSERT INTO oidc_clients (project_id, id, name, type, redirect_uris, scopes, require_pkce, require_consent, access_token_seconds,
	id_token_seconds, disabled, revision, created_at_ms, updated_at_ms) VALUES
	('shop', 'shop-wiki', 'Wiki', 'public', '[]', '["openid"]', true, false, 300, 300, false, 1, 1, 1),
	('shop', 'shop-off', 'Old wiki', 'public', '[]', '["openid"]', true, false, 300, 300, true, 1, 1, 1);

INSERT INTO oauth_clients (project_id, id, kind, registration_json, revision, consent_revision, created_at_ms, updated_at_ms) VALUES
	('shop', 'shop-tool', 'native_public', '{"name": "Tool", "redirect_uris": ["http://127.0.0.1/back"], "resources": [{"resource": "https://files.example", "scopes": ["read"]}], "grant_types": ["authorization_code", "refresh_token"], "disabled": false}', 1, 1, 1, 1);
INSERT INTO non_human_identity_authorizations (project_id, id, client_id, owner_id, data_json, revision, expires_at_ms) VALUES
	('shop', 'shop-given', 'shop-tool', 'shop-walter', '{}', 1, 32503680000000);
