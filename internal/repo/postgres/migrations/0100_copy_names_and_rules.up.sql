-- 0100_copy_names_and_rules.up.sql
--
-- Fills the tables of 0099 from the older ones. Every address, number,
-- username and provider link of an account becomes a row of identifiers.
-- Each place in a company hangs on one of them, each company's login policy
-- becomes its rule and its own sign-in a draft, every live session gets the
-- one proof it is worth, and each app keeps the line that says who opens it.
-- From then on the older tables are not written: triggers at the end of
-- this file refuse the names and rules a server of the release before still
-- writes, which nobody would read.
--
-- A name two accounts have goes to one of them. An address goes to the one
-- it was proved for, and of two to the one that proved it first. A number
-- goes to the one that claimed it, and then to the one that proved it last,
-- as operators give numbers out again. A username goes to the older account.
-- The other account keeps everything else, and its lost name stays as a row
-- that was taken back. `identity migrate check` names every such account
-- beforehand.
--
-- An address that nobody proved is one of two things. Whoever signed up only
-- typed theirs, so it goes to whoever proves it. One that a company, an admin
-- or a directory gave belongs to the account they made: whoever proves it
-- gets into that account, and switching that account off keeps them out.
--
-- An account that a directory of the project switched off, and nobody else,
-- is 'suspended' from here on, as a directory brings back only such a one.
-- It keeps its names, since whoever comes back has to find their account.
-- One that somebody else switched off too, or of which no record says who
-- did, stays 'deactivated' and gets no names: people bring it back.
--
-- Nothing is guessed. An address that has no form to compare it by, a
-- number that is none, or a word in a login policy that no way in has stops
-- the file before it copies a row. At its end it counts, for every project,
-- that what was copied and what was left out for a reason is all there was,
-- and any difference stops it too.
--
-- Every statement is about a whole project and none about one account, so a
-- project of a million takes one pass over each of its tables. The tables
-- are under forced row security, so each project is copied with its own id
-- in app.current_project_id. What this file needs only while it runs is
-- named identity_older_… and is dropped at its end.
--
-- Locks: EXCLUSIVE on the older tables, all of them first, so whoever reads
-- goes on, whoever writes waits, and no row is written that was not copied.
-- Nobody holds a row of them for a change either, which a foreign key of a
-- new row would wait for. On projects it is SHARE ROW EXCLUSIVE and the key
-- of each row, as every row that anybody adds anywhere looks its project up.
-- Nothing after it takes a stronger one on a table that is read: the
-- triggers that have nothing to do any more are emptied or switched off, as
-- dropping one would shut readers out.
--
-- It waits at most ten seconds for a lock, and begins no new try after ten.
-- Then, or when a check stops it, the file rolls back whole and version 100
-- is left dirty: `identity migrate force 99`, then `identity migrate` again.
SET LOCAL lock_timeout = '10s';
SET LOCAL statement_timeout = 0;
-- One statement reads a whole project, so it never goes row by row.
SET LOCAL enable_nestloop = off;
SET LOCAL jit = off;
SET LOCAL work_mem = '128MB';
SET LOCAL maintenance_work_mem = '256MB';

-- A server writes these tables in more than one order. So whoever waits for
-- one that the file holds may hold the next it needs, and the database would
-- end one of the two. The file waits long only while it holds nothing. For
-- the others it waits less, all together, than the second after which the
-- database looks for such a pair. Where one is not to be had it lets go of
-- all, and begins with that one.
DO $$
DECLARE
 wanted TEXT[] := ARRAY['projects', 'tenants', 'users', 'user_recovery_emails', 'oauth_identities', 'phone_number_claims', 'login_policies',
     'tenant_memberships', 'domains', 'refresh_tokens', 'sessions', 'passkeys', 'totp_secrets', 'recovery_codes', 'oidc_clients',
     'non_human_identity_keys'];
 give_up TIMESTAMPTZ := clock_timestamp() + interval '10 seconds';
 first_wanted TEXT := wanted[1];
 wants TEXT;
BEGIN
 LOOP
  BEGIN
   FOREACH wants IN ARRAY array_prepend(first_wanted, wanted) LOOP
    EXECUTE format('LOCK TABLE %I IN %s MODE', wants, CASE wants WHEN 'projects' THEN 'SHARE ROW EXCLUSIVE' ELSE 'EXCLUSIVE' END);
    PERFORM set_config('lock_timeout', '50ms', true);
   END LOOP;
   PERFORM id FROM projects FOR KEY SHARE;
   RETURN;
  EXCEPTION WHEN lock_not_available THEN
   IF clock_timestamp() > give_up THEN
    RAISE;
   END IF;
   first_wanted := wants;
  END;
 END LOOP;
END $$;
SET LOCAL lock_timeout = '10s';

-- What the file reads the older rows with.

-- The form of an address that two spellings of it share: without case, a
-- tag and, at Gmail, the dots. It is the one the server compares, for plain
-- ASCII. NULL is what is no address: not one "@", no name, or no domain.
CREATE FUNCTION identity_older_address(typed TEXT) RETURNS TEXT
    LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE AS $$
DECLARE
 part TEXT[] := string_to_array(lower(btrim(typed, E' \t\n\x0B\f\r') COLLATE "C"), '@');
 mailbox TEXT;
 server TEXT;
BEGIN
 IF cardinality(part) <> 2 THEN
  RETURN NULL;
 END IF;
 mailbox := split_part(part[1], '+', 1);
 server := part[2];
 IF right(server, 1) = '.' THEN
  server := left(server, -1);
 END IF;
 IF server = 'googlemail.com' THEN
  server := 'gmail.com';
 END IF;
 IF server = 'gmail.com' THEN
  mailbox := replace(mailbox, '.', '');
 END IF;
 IF mailbox = '' OR server = '' THEN
  RETURN NULL;
 END IF;
 RETURN mailbox || '@' || server;
END; $$;

-- The address as its holder knows it, which mail is sent to: only its case,
-- the space around it and a dot after its domain are gone.
CREATE FUNCTION identity_older_spelling(typed TEXT) RETURNS TEXT
    LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE AS $$
DECLARE
 spelled TEXT := lower(btrim(typed, E' \t\n\x0B\f\r') COLLATE "C");
BEGIN
 IF right(spelled, 1) = '.' THEN
  RETURN left(spelled, -1);
 END IF;
 RETURN spelled;
END; $$;

-- Why an account gets no names, or '' where it gets them. A suspended
-- account, an invited one, and one that waits for a guardian or for its
-- deletion can come back, and get them.
CREATE FUNCTION identity_older_left_out(identity_kind TEXT, is_anonymous BOOLEAN, merged_into_user_id TEXT, status TEXT) RETURNS TEXT
    LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
 SELECT CASE
  WHEN identity_kind = 'non_human' THEN 'not a human'
  WHEN is_anonymous THEN 'anonymous'
  WHEN merged_into_user_id <> '' THEN 'merged away'
  WHEN status = 'deactivated' THEN 'deactivated'
  ELSE ''
 END
$$;

-- The ways a login policy lists, in the words of the rules. None is every
-- way of the project. NULL is a list that cannot be read: it has a word
-- that is no way, or says something and names none.
CREATE FUNCTION identity_older_ways(allowed TEXT) RETURNS TEXT[]
    LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE AS $$
DECLARE
 word TEXT;
 way TEXT;
 ways TEXT[] := '{}';
BEGIN
 FOREACH word IN ARRAY string_to_array(lower(allowed), ',') LOOP
  word := btrim(word, E' \t\n\x0B\f\r');
  CONTINUE WHEN word = '';
  way := CASE word
   WHEN 'email_otp' THEN 'email_code'
   WHEN 'oauth' THEN 'provider'
   WHEN 'sso' THEN 'company'
   WHEN 'password' THEN 'password'
   WHEN 'passkey' THEN 'passkey'
  END;
  IF way IS NULL THEN
   RETURN NULL;
  END IF;
  IF way <> ALL (ways) THEN
   ways := array_append(ways, way);
  END IF;
 END LOOP;
 IF cardinality(ways) = 0 AND btrim(allowed, E' \t\n\x0B\f\r') <> '' THEN
  RETURN NULL;
 END IF;
 RETURN ways;
END; $$;

-- A company's own sign-in, as it wrote it down, in the shape the server
-- reads. It is there under "oidc" or "saml", or all of it is at the top.
-- OpenID Connect goes before SAML. No protocol is where it is neither, or
-- where a value is of another kind than it must be. A client secret is not
-- carried: it stands there in the clear, and the key to seal it with is the
-- server's.
CREATE FUNCTION identity_older_sign_in(older JSONB, OUT protocol TEXT, OUT settings JSONB)
    LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE AS $$
DECLARE
 part JSONB;
 claims JSONB;
BEGIN
 IF jsonb_typeof(older) <> 'object'
   OR COALESCE(jsonb_typeof(older->'oidc'), 'null') NOT IN ('object', 'null')
   OR COALESCE(jsonb_typeof(older->'saml'), 'null') NOT IN ('object', 'null') THEN
  RETURN;
 END IF;
 FOREACH part IN ARRAY ARRAY[older->'oidc'->'issuer', older->'oidc'->'client_id', older->'issuer', older->'client_id',
   older->'saml'->'metadata_xml', older->'saml'->'metadata_url', older->'metadata_xml', older->'metadata_url'] LOOP
  IF COALESCE(jsonb_typeof(part), 'null') NOT IN ('string', 'null') THEN
   RETURN;
  END IF;
 END LOOP;
 FOREACH claims IN ARRAY ARRAY[older->'oidc'->'must_match', older->'must_match'] LOOP
  IF COALESCE(jsonb_typeof(claims), 'null') = 'null' THEN
   CONTINUE;
  END IF;
  IF jsonb_typeof(claims) <> 'object' THEN
   RETURN;
  END IF;
  IF EXISTS (SELECT 1 FROM jsonb_each(claims) AS claim WHERE jsonb_typeof(claim.value) NOT IN ('string', 'null')) THEN
   RETURN;
  END IF;
 END LOOP;

 FOREACH part IN ARRAY ARRAY[older->'oidc', older] LOOP
  IF COALESCE(part->>'issuer', '') <> '' AND COALESCE(part->>'client_id', '') <> '' THEN
   protocol := 'oidc';
   settings := jsonb_build_object('oidc', jsonb_strip_nulls(jsonb_build_object(
    'issuer', part->>'issuer',
    'client_id', part->>'client_id',
    'address_claim', CASE WHEN jsonb_typeof(part->'address_claim') = 'string' THEN NULLIF(part->>'address_claim', '') END,
    'must_match', NULLIF(jsonb_strip_nulls(part->'must_match'), '{}'::jsonb))), 'health', '{}'::jsonb);
   RETURN;
  END IF;
 END LOOP;
 FOREACH part IN ARRAY ARRAY[older->'saml', older] LOOP
  IF COALESCE(part->>'metadata_url', '') ~* '^https://[^/?#]' THEN
   protocol := 'saml';
   settings := jsonb_build_object('saml', jsonb_build_object('metadata_xml', '', 'metadata_url', part->>'metadata_url'), 'health', '{}'::jsonb);
   RETURN;
  END IF;
  IF btrim(COALESCE(part->>'metadata_xml', ''), E' \t\n\x0B\f\r') <> '' THEN
   protocol := 'saml';
   settings := jsonb_build_object('saml', jsonb_build_object('metadata_xml', part->>'metadata_xml'), 'health', '{}'::jsonb);
   RETURN;
  END IF;
 END LOOP;
END; $$;

-- Who switched off the accounts that a directory of the project made. why is
-- '' where the directory did and nobody else.
--
-- A directory left its own line each time it said that somebody is out, also
-- where they were out already. So the last line does not say who switched an
-- account off. The directory did where it left a line since the account was
-- last brought back, and nobody else left one. An admin and a company also
-- wrote the time into the account, which a directory never did, so they are
-- known where their line was lost. An account made for somebody who was out
-- from the start has no line, and nobody changed it since.
--
-- No line is missing for its age: they go in the order they were written,
-- and the one that says the directory made the account is still there.
CREATE FUNCTION identity_older_switched_off(in_project TEXT) RETURNS TABLE (user_id TEXT, status TEXT, why TEXT)
    LANGUAGE sql STABLE AS $$
 WITH told AS (
  SELECT e.target, e.occurred_at_ms, e.details->>'source' = 'scim' AS is_scim, e.actor = 'system:scim' AS by_scim,
    e.event_type = 'user_invited' AS made, e.event_type IN ('user_deactivated', 'guardian_child_deactivated') AS is_off,
    max(e.occurred_at_ms) FILTER (WHERE e.event_type IN ('user_reactivated', 'guardian_child_reactivated')) OVER (PARTITION BY e.target) AS back_at_ms
   FROM audit_events e
   WHERE e.project_id = in_project AND (e.success OR e.event_type = 'user_invited')
     AND e.event_type IN ('user_invited', 'user_deactivated', 'user_reactivated', 'guardian_child_deactivated', 'guardian_child_reactivated')
 ), summed AS (
  SELECT t.target, COALESCE(max(t.back_at_ms), 0) AS back_at_ms, bool_or(t.made AND t.is_scim) AS made, bool_and(t.made) AS untouched,
    bool_or(t.is_off AND t.is_scim AND t.by_scim AND t.occurred_at_ms > COALESCE(t.back_at_ms, 0)) AS by_directory,
    bool_or(t.is_off AND NOT COALESCE(t.is_scim AND t.by_scim, false) AND t.occurred_at_ms >= COALESCE(t.back_at_ms, 0)) AS by_others
   FROM told t GROUP BY t.target
 )
 SELECT u.id, u.status, CASE
   WHEN s.by_others OR (u.deactivated_at_ms > 0 AND u.deactivated_at_ms >= s.back_at_ms) THEN 'switched off by somebody else too'
   WHEN s.by_directory OR (s.untouched AND u.updated_at_ms = u.created_at_ms) THEN ''
   ELSE 'no record of who did it' END
  FROM users u JOIN summed s ON s.target = u.id AND s.made
  WHERE u.project_id = in_project AND u.external_id <> '' AND u.status IN ('deactivated', 'suspended')
    AND u.identity_kind <> 'non_human' AND NOT u.is_anonymous AND u.merged_into_user_id = '' AND u.managed_by_tenant_id = '';
$$;

-- It comes before everything that reads the accounts, as those that a
-- directory can bring back get their names.
DO $$
DECLARE
 project TEXT;
BEGIN
 FOR project IN SELECT p.id FROM projects p ORDER BY p.id LOOP
  PERFORM set_config('app.current_project_id', project, true);
  UPDATE users u SET status = 'suspended'
   FROM identity_older_switched_off(project) o
   WHERE u.project_id = project AND u.id = o.user_id AND o.why = '' AND o.status = 'deactivated';
 END LOOP;
 PERFORM set_config('app.current_project_id', '', true);
END $$;

-- What stands in the way is told for every project at once, before a name or
-- a rule is written.
DO $$
DECLARE
 project TEXT;
 n BIGINT;
 who TEXT;
 stands TEXT := '';
BEGIN
 FOR project IN SELECT p.id FROM projects p ORDER BY p.id LOOP
  PERFORM set_config('app.current_project_id', project, true);

  SELECT count(*) INTO n FROM (
   SELECT u.email AS address FROM users u
    WHERE u.project_id = project AND u.email <> ''
      AND identity_older_left_out(u.identity_kind, u.is_anonymous, u.merged_into_user_id, u.status) = ''
   UNION ALL
   SELECT u.recovery_email FROM users u
    WHERE u.project_id = project AND u.recovery_email <> ''
      AND identity_older_left_out(u.identity_kind, u.is_anonymous, u.merged_into_user_id, u.status) = ''
   UNION ALL
   SELECT r.email FROM user_recovery_emails r JOIN users u ON u.project_id = project AND u.id = r.user_id
    WHERE r.project_id = project
      AND identity_older_left_out(u.identity_kind, u.is_anonymous, u.merged_into_user_id, u.status) = '') kept
   WHERE btrim(kept.address) ~ '[^\x21-\x7e]' OR identity_older_address(kept.address) IS NULL;
  IF n > 0 THEN
   stands := stands || format(E'\nproject %s: %s addresses that cannot be read. identity migrate check lists their accounts.', project, n);
  END IF;

  SELECT count(*), string_agg(odd.id, ', ' ORDER BY odd.id) FILTER (WHERE odd.nth <= 20) INTO n, who FROM (
   SELECT u.id, row_number() OVER (ORDER BY u.id) AS nth FROM users u
    WHERE u.project_id = project AND u.phone_number <> '' AND u.phone_number !~ '^\+[1-9][0-9]{7,14}$'
      AND identity_older_left_out(u.identity_kind, u.is_anonymous, u.merged_into_user_id, u.status) = '') odd;
  IF n > 0 THEN
   stands := stands || format(E'\nproject %s: %s phone numbers that are not "+" and 8 to 15 digits. The accounts, 20 at most: %s.', project, n, who);
  END IF;

  SELECT count(*), string_agg(p.tenant_id, ', ' ORDER BY p.tenant_id) INTO n, who
   FROM login_policies p JOIN tenants t ON t.project_id = project AND t.id = p.tenant_id
   WHERE p.project_id = project AND identity_older_ways(p.allowed_methods) IS NULL;
  IF n > 0 THEN
   stands := stands || format(E'\nproject %s: %s login policies whose allowed_methods has a word that is no way in, or none. The companies: %s.', project, n, who);
  END IF;
 END LOOP;
 PERFORM set_config('app.current_project_id', '', true);
 IF stands <> '' THEN
  RAISE EXCEPTION 'nothing was copied, as this has to be put right first:%', stands USING ERRCODE = 'data_exception';
 END IF;
END $$;

-- The groups. Each fills one thing for one project, in one statement.

-- The address each account signs in with. One that was proved at a time
-- nobody wrote down counts from the account's beginning: never later than
-- it was, so an address that may have been proved before a company verified
-- its domain has to be proved again.
--
-- One that nobody proved signs in all the same where it was given: by the
-- company that made the account, by an admin whose invitation waits or is
-- written down, or by a directory that made the account or moved it to
-- another address. The holder cannot have typed another over it, as an
-- account changes its own address only by a proof. It goes before one that
-- somebody typed. A company's own account says which company gave it.
CREATE FUNCTION identity_older_copy_addresses(in_project TEXT, now_ms BIGINT) RETURNS VOID LANGUAGE plpgsql AS $$
#variable_conflict use_column
BEGIN
 INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, use, is_main, state, added_at_ms, proved_at_ms,
   taken_back_at_ms, offered_by_tenant_id)
 SELECT replace(gen_random_uuid()::text, '-', ''), in_project, ranked.user_id, 'email', ranked.value, ranked.address,
   split_part(ranked.address, '@', 2), 'sign_in', ranked.nth = 1,
   CASE WHEN ranked.nth > 1 THEN 'taken_back' WHEN ranked.proved OR ranked.given THEN 'active' ELSE 'unproved' END,
   ranked.made_at_ms, ranked.proved_at_ms, CASE WHEN ranked.nth > 1 THEN now_ms ELSE 0 END, ranked.managed_by_tenant_id
  FROM (
   SELECT typed.*, row_number() OVER (
     PARTITION BY typed.value
     ORDER BY typed.proved DESC, typed.proved OR typed.given DESC, typed.proved_at_ms, typed.made_at_ms, typed.user_id) AS nth
    FROM (
     SELECT u.id AS user_id, identity_older_address(u.email) AS value, identity_older_spelling(u.email) AS address,
       u.email_verified AS proved, u.created_at_ms AS made_at_ms, u.managed_by_tenant_id,
       u.managed_by_tenant_id <> '' OR u.status = 'invited' OR told.target IS NOT NULL AS given,
       CASE WHEN NOT u.email_verified THEN 0 WHEN u.email_verified_at_ms > 0 THEN u.email_verified_at_ms ELSE u.created_at_ms END AS proved_at_ms
      FROM users u
      LEFT JOIN (
       SELECT DISTINCT e.target FROM audit_events e
        WHERE e.project_id = in_project
          AND (e.event_type = 'user_invited' OR e.event_type = 'email_unverified' AND e.details->>'source' = 'scim')) told ON told.target = u.id
      WHERE u.project_id = in_project AND u.email <> ''
        AND identity_older_left_out(u.identity_kind, u.is_anonymous, u.merged_into_user_id, u.status) = '') typed) ranked;
END; $$;

-- The addresses that only get an account back. A row keeps its id, which
-- the refresh tokens of a session it opened name. The older single one of
-- users was never proved, so it gets nobody's account back.
--
-- An address that signs in to the same account needs no second row. One
-- that signs in to another account stays with that one, as signing in goes
-- before getting back.
CREATE FUNCTION identity_older_copy_recovery_addresses(in_project TEXT, now_ms BIGINT) RETURNS VOID LANGUAGE plpgsql AS $$
#variable_conflict use_column
BEGIN
 INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, use, state, added_at_ms, proved_at_ms,
   last_used_at_ms, hold_started_at_ms, taken_back_at_ms)
 SELECT CASE WHEN ranked.row_id <> '' THEN ranked.row_id ELSE replace(gen_random_uuid()::text, '-', '') END,
   in_project, ranked.user_id, 'email', ranked.value, ranked.address, split_part(ranked.address, '@', 2), 'recovery',
   CASE WHEN ranked.signs_in_elsewhere OR ranked.nth > 1 THEN 'taken_back' WHEN ranked.proved THEN 'active' ELSE 'unproved' END,
   ranked.made_at_ms, ranked.proved_at_ms, ranked.last_used_at_ms, ranked.hold_started_at_ms,
   CASE WHEN ranked.signs_in_elsewhere OR ranked.nth > 1 THEN now_ms ELSE 0 END
  FROM (
   SELECT once.*, holder.id IS NOT NULL AS signs_in_elsewhere, row_number() OVER (
     PARTITION BY once.value ORDER BY once.proved DESC, once.proved_at_ms, once.made_at_ms, once.user_id) AS nth
    FROM (
     SELECT DISTINCT ON (typed.user_id, typed.value) typed.* FROM (
       SELECT r.id AS row_id, r.user_id, identity_older_address(r.email) AS value, identity_older_spelling(r.email) AS address, u.email AS signs_in_with,
         true AS proved, r.verified_at_ms AS proved_at_ms, r.verified_at_ms AS made_at_ms, r.last_sign_in_at_ms AS last_used_at_ms, r.hold_started_at_ms
        FROM user_recovery_emails r JOIN users u ON u.project_id = in_project AND u.id = r.user_id
        WHERE r.project_id = in_project
          AND identity_older_left_out(u.identity_kind, u.is_anonymous, u.merged_into_user_id, u.status) = ''
       UNION ALL
       SELECT '', u.id, identity_older_address(u.recovery_email), identity_older_spelling(u.recovery_email), u.email,
         false, 0, u.created_at_ms, 0, 0
        FROM users u
        WHERE u.project_id = in_project AND u.recovery_email <> ''
          AND identity_older_left_out(u.identity_kind, u.is_anonymous, u.merged_into_user_id, u.status) = '') typed
      WHERE typed.value IS DISTINCT FROM identity_older_address(typed.signs_in_with)
      ORDER BY typed.user_id, typed.value, typed.proved DESC, typed.proved_at_ms, typed.made_at_ms, typed.row_id) once
    LEFT JOIN identifiers holder ON holder.project_id = in_project AND holder.kind = 'email' AND holder.source = ''
      AND holder.value = once.value AND holder.state <> 'taken_back') ranked;
END; $$;

-- The phone numbers. The claim says which account a number signs in to, as
-- long as that account still has it.
CREATE FUNCTION identity_older_copy_phones(in_project TEXT, now_ms BIGINT) RETURNS VOID LANGUAGE plpgsql AS $$
#variable_conflict use_column
BEGIN
 INSERT INTO identifiers (id, project_id, user_id, kind, value, use, is_main, state, added_at_ms, proved_at_ms, taken_back_at_ms)
 SELECT replace(gen_random_uuid()::text, '-', ''), in_project, ranked.user_id, 'phone', ranked.value, 'sign_in',
   ranked.nth = 1 AND main.id IS NULL,
   CASE WHEN ranked.nth > 1 THEN 'taken_back' WHEN ranked.proved THEN 'active' ELSE 'unproved' END,
   ranked.made_at_ms, ranked.proved_at_ms, CASE WHEN ranked.nth > 1 THEN now_ms ELSE 0 END
  FROM (
   SELECT held.*, row_number() OVER (
     PARTITION BY held.value ORDER BY held.claimed DESC, held.proved DESC, held.proved_at_ms DESC, held.user_id) AS nth
    FROM (
     SELECT u.id AS user_id, u.phone_number AS value, c.user_id IS NOT NULL AS claimed, u.phone_verified AS proved, u.created_at_ms AS made_at_ms,
       CASE WHEN NOT u.phone_verified THEN 0 WHEN u.phone_verified_at_ms > 0 THEN u.phone_verified_at_ms ELSE u.created_at_ms END AS proved_at_ms
      FROM users u
      LEFT JOIN phone_number_claims c ON c.project_id = in_project AND c.phone_number = u.phone_number AND c.user_id = u.id
      WHERE u.project_id = in_project AND u.phone_number <> ''
        AND identity_older_left_out(u.identity_kind, u.is_anonymous, u.merged_into_user_id, u.status) = '') held) ranked
  LEFT JOIN identifiers main ON main.project_id = in_project AND main.user_id = ranked.user_id AND main.is_main;
END; $$;

-- The usernames. Whoever made the account had it, so it is proved from the
-- account's beginning. A company's own account has it from its company.
CREATE FUNCTION identity_older_copy_usernames(in_project TEXT, now_ms BIGINT) RETURNS VOID LANGUAGE plpgsql AS $$
#variable_conflict use_column
BEGIN
 INSERT INTO identifiers (id, project_id, user_id, kind, value, use, is_main, state, added_at_ms, proved_at_ms, taken_back_at_ms, offered_by_tenant_id)
 SELECT replace(gen_random_uuid()::text, '-', ''), in_project, ranked.user_id, 'username', ranked.value, 'sign_in',
   ranked.nth = 1 AND main.id IS NULL, CASE WHEN ranked.nth > 1 THEN 'taken_back' ELSE 'active' END,
   ranked.made_at_ms, ranked.made_at_ms, CASE WHEN ranked.nth > 1 THEN now_ms ELSE 0 END, ranked.managed_by_tenant_id
  FROM (
   SELECT u.id AS user_id, lower(u.username) AS value, u.created_at_ms AS made_at_ms, u.managed_by_tenant_id,
     row_number() OVER (PARTITION BY lower(u.username) ORDER BY u.created_at_ms, u.id) AS nth
    FROM users u
    WHERE u.project_id = in_project AND u.username <> ''
      AND identity_older_left_out(u.identity_kind, u.is_anonymous, u.merged_into_user_id, u.status) = '') ranked
  LEFT JOIN identifiers main ON main.project_id = in_project AND main.user_id = ranked.user_id AND main.is_main;
END; $$;

-- The accounts at providers. A link signs in by the provider's own id, so
-- one whose address cannot be read is carried without it.
CREATE FUNCTION identity_older_copy_provider_links(in_project TEXT, now_ms BIGINT) RETURNS VOID LANGUAGE plpgsql AS $$
#variable_conflict use_column
BEGIN
 INSERT INTO identifiers (id, project_id, user_id, kind, source, value, address, domain, use, is_main, state, added_at_ms, proved_at_ms)
 SELECT linked.id, in_project, linked.user_id, 'provider', linked.provider, linked.provider_user_id, linked.address,
   split_part(linked.address, '@', 2), 'sign_in', linked.nth = 1 AND main.id IS NULL, 'active', linked.created_at_ms, linked.created_at_ms
  FROM (
   SELECT o.id, o.user_id, o.provider, o.provider_user_id, o.created_at_ms,
     CASE WHEN btrim(o.email_at_link_time) ~ '[^\x21-\x7e]' OR identity_older_address(o.email_at_link_time) IS NULL THEN ''
      ELSE identity_older_spelling(o.email_at_link_time) END AS address,
     row_number() OVER (PARTITION BY o.user_id ORDER BY o.created_at_ms, o.id) AS nth
    FROM oauth_identities o JOIN users u ON u.project_id = in_project AND u.id = o.user_id
    WHERE o.project_id = in_project
      AND identity_older_left_out(u.identity_kind, u.is_anonymous, u.merged_into_user_id, u.status) = '') linked
  LEFT JOIN identifiers main ON main.project_id = in_project AND main.user_id = linked.user_id AND main.is_main;
END; $$;

-- The places in companies. Each hangs on the address its member signs in
-- with, or else on their username. Nobody changed the place, so nothing
-- else of it does, its time of change included.
CREATE FUNCTION identity_older_copy_places(in_project TEXT, now_ms BIGINT) RETURNS VOID LANGUAGE plpgsql AS $$
#variable_conflict use_column
BEGIN
 UPDATE tenant_memberships m SET identifier_id = named.id
  FROM (
   SELECT DISTINCT ON (i.user_id) i.user_id, i.id FROM identifiers i
    WHERE i.project_id = in_project AND i.kind IN ('email', 'username') AND i.source = '' AND i.state <> 'taken_back' AND i.use = 'sign_in'
    ORDER BY i.user_id, i.kind) named
  WHERE m.project_id = in_project AND m.user_id = named.user_id;
END; $$;

-- The credentials that are a company's and not a person's own. An account
-- the company made has only such. So has one where every address, of either
-- use, is on that company's verified domains, that has a place there, and
-- that has no number and no provider link: nobody but the company could ever
-- let a person into it. That is not so where an address was proved before
-- the company verified its domain: whoever had the account then came in
-- without the company, and the company's mail must not open it. What is not
-- certain is the person's own, so nobody is shut out of their account.
--
-- It reads the older tables, so an address that went to another account
-- still counts as one the person had. A deactivated account is marked too:
-- it can be switched on again.
CREATE FUNCTION identity_older_copy_marks(in_project TEXT, now_ms BIGINT) RETURNS VOID LANGUAGE plpgsql AS $$
#variable_conflict use_column
BEGIN
 INSERT INTO credentials_under_tenant (project_id, user_id, kind, credential_id, tenant_id, added_at_ms)
 WITH people AS (
  SELECT u.id, u.managed_by_tenant_id, u.created_at_ms, u.email, u.recovery_email, u.phone_number, u.password_hash <> '' AS has_password,
    CASE WHEN NOT u.email_verified THEN 0 WHEN u.email_verified_at_ms > 0 THEN u.email_verified_at_ms ELSE u.created_at_ms END AS proved_at_ms
   FROM users u
   WHERE u.project_id = in_project
     AND identity_older_left_out(u.identity_kind, u.is_anonymous, u.merged_into_user_id, u.status) IN ('', 'deactivated')
 ), held AS (
  SELECT p.id AS user_id, split_part(identity_older_spelling(p.email), '@', 2) AS domain, p.proved_at_ms FROM people p WHERE p.email <> ''
  UNION ALL
  SELECT p.id, split_part(identity_older_spelling(p.recovery_email), '@', 2), 0 FROM people p WHERE p.recovery_email <> ''
  UNION ALL
  SELECT r.user_id, split_part(identity_older_spelling(r.email), '@', 2), r.verified_at_ms FROM user_recovery_emails r WHERE r.project_id = in_project
 ), within AS (
  SELECT h.user_id, min(d.tenant_id) AS tenant_id
   FROM held h
   LEFT JOIN domains d ON d.project_id = in_project AND d.status = 'verified' AND lower(d.domain COLLATE "C") = h.domain
   GROUP BY h.user_id
   HAVING count(*) = count(d.tenant_id) AND min(d.tenant_id) = max(d.tenant_id)
    AND count(*) FILTER (WHERE h.proved_at_ms > 0 AND h.proved_at_ms < d.verified_at_ms) = 0
 ), owned AS (
  SELECT p.id AS user_id, p.managed_by_tenant_id AS tenant_id, p.has_password, p.created_at_ms FROM people p WHERE p.managed_by_tenant_id <> ''
  UNION ALL
  SELECT p.id, w.tenant_id, p.has_password, p.created_at_ms
   FROM people p
   JOIN within w ON w.user_id = p.id
   JOIN tenant_memberships m ON m.project_id = in_project AND m.tenant_id = w.tenant_id AND m.user_id = p.id AND m.status IN ('active', 'suspended')
   LEFT JOIN (SELECT DISTINCT o.user_id FROM oauth_identities o WHERE o.project_id = in_project) linked ON linked.user_id = p.id
   WHERE p.managed_by_tenant_id = '' AND p.phone_number = '' AND linked.user_id IS NULL
 )
 SELECT in_project, o.user_id, 'password', '', o.tenant_id, o.created_at_ms FROM owned o WHERE o.has_password
 UNION ALL
 SELECT in_project, o.user_id, 'passkey', k.credential_id, o.tenant_id, k.created_at_ms
  FROM owned o JOIN passkeys k ON k.project_id = in_project AND k.user_id = o.user_id
 UNION ALL
 SELECT in_project, o.user_id, 'authenticator', '', o.tenant_id, min(s.created_at_ms)
  FROM owned o JOIN totp_secrets s ON s.project_id = in_project AND s.user_id = o.user_id AND s.verified
  GROUP BY o.user_id, o.tenant_id
 UNION ALL
 SELECT in_project, o.user_id, 'recovery_codes', '', o.tenant_id, min(c.created_at_ms)
  FROM owned o JOIN recovery_codes c ON c.project_id = in_project AND c.user_id = o.user_id AND NOT c.used
  GROUP BY o.user_id, o.tenant_id;
END; $$;

-- The people a directory of the project made. An outside id alone does not
-- say so, as it may have been typed by hand, and a directory must not find
-- such an account: only one with a record that a directory made it counts.
-- The directory was answered with the account's id, so that is the id its
-- next message names the person by.
CREATE FUNCTION identity_older_copy_directory_people(in_project TEXT, now_ms BIGINT) RETURNS VOID LANGUAGE plpgsql AS $$
#variable_conflict use_column
BEGIN
 INSERT INTO directory_people (project_id, id, tenant_id, external_id, user_id, identifier_id, user_name, given_name, family_name,
   address, domain, active, updated_at_ms)
 SELECT in_project, person.id, '', person.external_id, person.id, person.identifier_id, person.email,
   CASE WHEN strpos(person.name, ' ') = 0 THEN person.name
    ELSE btrim(left(person.name, length(person.name) - strpos(reverse(person.name), ' '))) END,
   CASE WHEN strpos(person.name, ' ') = 0 THEN '' ELSE right(person.name, strpos(reverse(person.name), ' ') - 1) END,
   CASE WHEN person.nth = 1 THEN person.address ELSE '' END,
   CASE WHEN person.nth = 1 AND person.address <> '' THEN split_part(identity_older_spelling(person.email), '@', 2) ELSE '' END,
   person.status = 'active', person.updated_at_ms
  FROM (
   SELECT made.*, row_number() OVER (
     PARTITION BY made.address ORDER BY made.identifier_id <> '' DESC, made.status = 'active' DESC, made.id) AS nth
    FROM (
     SELECT u.id, u.external_id, u.email, btrim(u.name) AS name, u.status, u.updated_at_ms, COALESCE(i.id, '') AS identifier_id,
       COALESCE(CASE WHEN btrim(u.email) !~ '[^\x21-\x7e]' THEN identity_older_address(u.email) END, '') AS address
      FROM users u
      JOIN (
       SELECT DISTINCT e.target FROM audit_events e
        WHERE e.project_id = in_project AND e.event_type = 'user_invited' AND e.details->>'source' = 'scim') told ON told.target = u.id
      LEFT JOIN identifiers i ON i.project_id = in_project AND i.kind = 'email' AND i.source = '' AND i.state <> 'taken_back'
        AND i.use = 'sign_in' AND i.user_id = u.id
      WHERE u.project_id = in_project AND u.external_id <> ''
        AND identity_older_left_out(u.identity_kind, u.is_anonymous, u.merged_into_user_id, u.status) IN ('', 'deactivated')) made) person;
END; $$;

-- The apps. An app without a line opens for nobody, so each gets the line
-- that keeps it as it is: open to everybody of the project. Its owner sees
-- the line and may take it away.
CREATE FUNCTION identity_older_copy_apps(in_project TEXT, now_ms BIGINT) RETURNS VOID LANGUAGE plpgsql AS $$
#variable_conflict use_column
BEGIN
 INSERT INTO apps (project_id, client_id, updated_by, updated_at_ms)
 SELECT in_project, c.id, '', c.updated_at_ms FROM oidc_clients c WHERE c.project_id = in_project;
 INSERT INTO app_access (project_id, client_id, position, who_kind)
 SELECT in_project, a.client_id, 0, 'everyone' FROM apps a WHERE a.project_id = in_project;
END; $$;

-- The companies' rules. A login policy asked the same of everybody and
-- nothing of the address, so members and guests get one door.
--
-- The list of a policy was about the first step alone, and an authenticator
-- was always the second where two were asked. A rule takes no way that it
-- does not name, so one that lists its ways and asks for two steps names it.
--
-- Whose addresses are proved by a provider has to say by which, and the
-- older policy did not. So a rule proves them by a code, or by the company's
-- own sign-in where that is the only way in.
--
-- Past the rule may come whoever made the company, while they are an owner
-- of it, and else every owner.
CREATE FUNCTION identity_older_copy_rules(in_project TEXT, now_ms BIGINT) RETURNS VOID LANGUAGE plpgsql AS $$
#variable_conflict use_column
BEGIN
 INSERT INTO tenant_rules (project_id, tenant_id, members, guests, break_glass_user_ids, password_min_length, address_ways,
   version, updated_by, updated_at_ms)
 SELECT in_project, policy.tenant_id, policy.door, policy.door, COALESCE(glass.user_ids, '{}'), policy.password_min_length,
   CASE WHEN policy.ways = ARRAY['company'] THEN ARRAY['company'] ELSE ARRAY['email_code'] END,
   1, '', policy.updated_at_ms
  FROM (
   SELECT p.tenant_id, p.password_min_length, p.updated_at_ms, p.ways, jsonb_strip_nulls(jsonb_build_object(
     'ways', NULLIF(to_jsonb(CASE WHEN p.require_2fa AND p.ways && ARRAY['email_code', 'password', 'provider', 'company']
       THEN array_append(p.ways, 'authenticator') ELSE p.ways END), '[]'::jsonb),
     'address', 'any',
     'two_steps', NULLIF(p.require_2fa, false),
     'again_after_seconds', NULLIF(p.session_absolute_timeout_seconds, 0),
     'idle_seconds', NULLIF(p.session_idle_timeout_seconds, 0),
     'verified_phone', NULLIF(p.require_verified_phone, false),
     'phone_calling_codes', NULLIF(to_jsonb(p.phone_calling_codes), '[]'::jsonb))) AS door
    FROM (
     SELECT q.*, CASE WHEN q.sso_required THEN ARRAY['company'] ELSE identity_older_ways(q.allowed_methods) END AS ways
      FROM login_policies q WHERE q.project_id = in_project) p
    JOIN tenants t ON t.project_id = in_project AND t.id = p.tenant_id) policy
  LEFT JOIN (
   SELECT t.id AS tenant_id,
     CASE WHEN bool_or(u.id = t.created_by) THEN ARRAY[t.created_by] ELSE array_agg(u.id ORDER BY u.id) END AS user_ids
    FROM tenants t
    JOIN tenant_memberships m ON m.project_id = in_project AND m.tenant_id = t.id AND m.role = 'owner' AND m.status = 'active'
    JOIN users u ON u.project_id = in_project AND u.id = m.user_id AND u.status = 'active'
     AND identity_older_left_out(u.identity_kind, u.is_anonymous, u.merged_into_user_id, u.status) = ''
    WHERE t.project_id = in_project
    GROUP BY t.id, t.created_by) glass ON glass.tenant_id = policy.tenant_id;
END; $$;

-- The companies' own sign-ins. Nobody ever came in by one, so each is a
-- draft: an owner tries it, and only then turns it on. An issuer that many
-- organisations share takes a claim that says which one, and whoever turns
-- on a draft without it is told so.
CREATE FUNCTION identity_older_copy_sign_ins(in_project TEXT, now_ms BIGINT) RETURNS VOID LANGUAGE plpgsql AS $$
#variable_conflict use_column
BEGIN
 INSERT INTO sign_in_connections (id, project_id, tenant_id, name, protocol, settings, state, version, created_by, created_at_ms)
 SELECT replace(gen_random_uuid()::text, '-', ''), in_project, wrote.tenant_id,
   COALESCE(NULLIF(wrote.company, ''), NULLIF(wrote.primary_domain, ''), 'Company sign-in'),
   (wrote.sign_in).protocol, (wrote.sign_in).settings, 'draft', 1, '', wrote.created_at_ms
  FROM (
   SELECT p.tenant_id, p.created_at_ms, t.primary_domain, identity_older_sign_in(p.sso_connection_json) AS sign_in,
     btrim(left(btrim(regexp_replace(t.name, '[\x01-\x1f\x7f-\x9f]+', ' ', 'g')), 100)) AS company
    FROM login_policies p JOIN tenants t ON t.project_id = in_project AND t.id = p.tenant_id
    WHERE p.project_id = in_project AND p.sso_connection_json <> '{}'::jsonb) wrote
  WHERE (wrote.sign_in).protocol IS NOT NULL;
END; $$;

-- The sessions. Where the server kept none, each chain of refresh tokens has
-- one that is live, and that one names the session from then on. A session
-- that was ended stays ended, and tokens that are used up or over are left
-- alone.
--
-- Then every live session gets one proof: an earlier way, which is one step
-- and never two. One that an address opened which only gets the account back
-- names that address, so taking it off ends the session.
CREATE FUNCTION identity_older_copy_sessions(in_project TEXT, now_ms BIGINT) RETURNS VOID LANGUAGE plpgsql AS $$
#variable_conflict use_column
BEGIN
 UPDATE refresh_tokens t SET sid = t.id
  WHERE t.project_id = in_project AND t.sid = '' AND t.consumed_at_ms = 0 AND t.expires_at_ms > now_ms;

 INSERT INTO sessions (id, project_id, sid, user_id, created_at_ms)
 SELECT replace(gen_random_uuid()::text, '-', ''), in_project, chain.sid, chain.user_id, chain.began_at_ms
  FROM (
   SELECT DISTINCT ON (t.sid) t.sid, t.user_id,
     CASE WHEN t.session_started_at_ms > 0 THEN t.session_started_at_ms ELSE t.created_at_ms END AS began_at_ms
    FROM refresh_tokens t
    WHERE t.project_id = in_project AND t.sid <> '' AND t.consumed_at_ms = 0 AND t.expires_at_ms > now_ms
    ORDER BY t.sid, t.created_at_ms, t.id) chain
 ON CONFLICT (project_id, sid) DO NOTHING;

 INSERT INTO session_proofs (project_id, sid, attempt_id, identifier_id, way, proved_at_ms)
 SELECT in_project, s.sid, s.sid, COALESCE(opened.identifier_id, ''), 'earlier', s.created_at_ms
  FROM sessions s
  LEFT JOIN (
   SELECT t.sid, min(i.id) AS identifier_id
    FROM refresh_tokens t
    JOIN identifiers i ON i.id = t.recovery_email_id
    WHERE t.project_id = in_project AND t.sid <> '' AND t.recovery_email_id <> '' AND i.project_id = in_project
      AND i.id = ANY (ARRAY(
       SELECT DISTINCT o.recovery_email_id FROM refresh_tokens o WHERE o.project_id = in_project AND o.recovery_email_id <> ''))
    GROUP BY t.sid) opened ON opened.sid = s.sid
  WHERE s.project_id = in_project AND s.revoked_at_ms = 0;
END; $$;

-- Who first added each key of a non-human identity. A key an identity made
-- itself, to take the place of its last one, is by whoever added that. Where
-- the first of them is gone it is the identity's owner, who answered for it,
-- since the oldest that is left. Revoked keys are part of it, as a chain may
-- go through one.
CREATE FUNCTION identity_older_copy_key_adders(in_project TEXT, now_ms BIGINT) RETURNS VOID LANGUAGE plpgsql AS $$
#variable_conflict use_column
BEGIN
 WITH RECURSIVE in_order AS (
  SELECT k.id, k.identity_id, k.created_by, k.created_at_ms,
    lag(k.id) OVER (PARTITION BY k.identity_id ORDER BY k.created_at_ms, k.id) AS before_id
   FROM non_human_identity_keys k WHERE k.project_id = in_project
 ), chain AS (
  SELECT k.id, CASE WHEN k.created_by = k.identity_id THEN u.owner_user_id ELSE k.created_by END AS added_by, k.created_at_ms AS added_at_ms
   FROM in_order k JOIN users u ON u.project_id = in_project AND u.id = k.identity_id
   WHERE k.created_by <> k.identity_id OR k.before_id IS NULL
  UNION ALL
  SELECT k.id, c.added_by, c.added_at_ms
   FROM chain c JOIN in_order k ON k.before_id = c.id
   WHERE k.created_by = k.identity_id
 )
 UPDATE non_human_identity_keys k SET first_added_by = c.added_by, first_added_at_ms = c.added_at_ms
  FROM chain c WHERE k.project_id = in_project AND k.id = c.id;
END; $$;

-- What there was and what there is, one row for each thing and reason. Rows
-- with no reason are what had to be copied, and newer counts what was. The
-- other rows were left out for that reason. Where newer is NULL the row is
-- only told.
CREATE FUNCTION identity_older_counts(in_project TEXT, now_ms BIGINT)
    RETURNS TABLE (thing TEXT, reason TEXT, older BIGINT, newer BIGINT) LANGUAGE plpgsql AS $$
#variable_conflict use_column
BEGIN
 -- Names.
 RETURN QUERY
 WITH had AS (
  SELECT identity_older_left_out(u.identity_kind, u.is_anonymous, u.merged_into_user_id, u.status) AS why,
    count(*) FILTER (WHERE u.email <> '') AS addresses,
    count(*) FILTER (WHERE u.phone_number <> '') AS phones,
    count(*) FILTER (WHERE u.username <> '') AS usernames
   FROM users u WHERE u.project_id = in_project GROUP BY 1)
 SELECT names.thing, h.why, names.n, 0::bigint
  FROM had h CROSS JOIN LATERAL (VALUES ('addresses', h.addresses), ('phones', h.phones), ('usernames', h.usernames)) AS names (thing, n)
 UNION ALL
 SELECT CASE WHEN i.kind = 'email' AND i.use = 'recovery' THEN 'recovery addresses' WHEN i.kind = 'email' THEN 'addresses'
    WHEN i.kind = 'phone' THEN 'phones' WHEN i.kind = 'username' THEN 'usernames' ELSE 'provider links' END,
   '', 0::bigint, count(*)
  FROM identifiers i WHERE i.project_id = in_project GROUP BY 1;

 RETURN QUERY
 SELECT 'recovery addresses'::text, told.why, count(*), 0::bigint
  FROM (
   SELECT CASE
     WHEN typed.why <> '' THEN typed.why
     WHEN typed.value = typed.signs_in_value THEN 'signs in to the same account'
     WHEN row_number() OVER (PARTITION BY typed.why, typed.user_id, typed.value) > 1 THEN 'twice on the same account'
     ELSE '' END AS why
    FROM (
     SELECT r.user_id, identity_older_address(r.email) AS value, identity_older_address(u.email) AS signs_in_value,
       CASE WHEN u.id IS NULL THEN 'of no account here'
        ELSE identity_older_left_out(u.identity_kind, u.is_anonymous, u.merged_into_user_id, u.status) END AS why
      FROM user_recovery_emails r LEFT JOIN users u ON u.project_id = in_project AND u.id = r.user_id
      WHERE r.project_id = in_project
     UNION ALL
     SELECT u.id, identity_older_address(u.recovery_email), identity_older_address(u.email),
       identity_older_left_out(u.identity_kind, u.is_anonymous, u.merged_into_user_id, u.status)
      FROM users u WHERE u.project_id = in_project AND u.recovery_email <> '') typed) told
  GROUP BY told.why;

 RETURN QUERY
 SELECT 'provider links'::text, CASE WHEN u.id IS NULL THEN 'of no account here'
    ELSE identity_older_left_out(u.identity_kind, u.is_anonymous, u.merged_into_user_id, u.status) END, count(*), 0::bigint
  FROM oauth_identities o LEFT JOIN users u ON u.project_id = in_project AND u.id = o.user_id
  WHERE o.project_id = in_project GROUP BY 2;

 -- Every account with a name to sign in with has one that its mail goes to.
 RETURN QUERY
 WITH named AS (
  SELECT i.user_id, bool_or(i.use = 'sign_in' AND i.state <> 'taken_back') AS signs_in, bool_or(i.is_main) AS has_main,
    count(*) FILTER (WHERE i.state = 'taken_back') AS lost
   FROM identifiers i WHERE i.project_id = in_project GROUP BY i.user_id)
 SELECT 'accounts with a main name'::text, '', count(*) FILTER (WHERE n.signs_in), count(*) FILTER (WHERE n.has_main) FROM named n
 UNION ALL
 SELECT 'names another account keeps', '', COALESCE(sum(n.lost), 0)::bigint, NULL::bigint FROM named n
 UNION ALL
 SELECT 'accounts that lost every name they signed in with', '', count(*) FILTER (WHERE n.lost > 0 AND NOT n.signs_in), NULL::bigint FROM named n;

 RETURN QUERY
 SELECT 'phone claims of an account without that number'::text, '', count(*), NULL::bigint
  FROM phone_number_claims c
  LEFT JOIN users u ON u.project_id = in_project AND u.id = c.user_id AND u.phone_number = c.phone_number
  WHERE c.project_id = in_project AND u.id IS NULL;

 -- Places.
 RETURN QUERY
 SELECT 'places'::text, p.why, count(*), 0::bigint
  FROM (
   SELECT CASE
     WHEN u.id IS NULL THEN 'of no account here'
     WHEN identity_older_left_out(u.identity_kind, u.is_anonymous, u.merged_into_user_id, u.status) <> ''
      THEN identity_older_left_out(u.identity_kind, u.is_anonymous, u.merged_into_user_id, u.status)
     WHEN named.user_id IS NULL THEN 'without an address or a username'
     ELSE '' END AS why
    FROM tenant_memberships m
    LEFT JOIN users u ON u.project_id = in_project AND u.id = m.user_id
    LEFT JOIN (
     SELECT DISTINCT i.user_id FROM identifiers i
      WHERE i.project_id = in_project AND i.kind IN ('email', 'username') AND i.source = '' AND i.state <> 'taken_back' AND i.use = 'sign_in') named
     ON named.user_id = m.user_id
    WHERE m.project_id = in_project) p
  GROUP BY p.why
 UNION ALL
 SELECT 'places', '', 0::bigint, count(*) FROM tenant_memberships m WHERE m.project_id = in_project AND m.identifier_id <> ''
 UNION ALL
 SELECT 'credentials that are a company''s', '', count(*), NULL::bigint FROM credentials_under_tenant c WHERE c.project_id = in_project;

 RETURN QUERY
 SELECT 'directory people'::text, CASE
    WHEN identity_older_left_out(u.identity_kind, u.is_anonymous, u.merged_into_user_id, u.status) NOT IN ('', 'deactivated')
     THEN identity_older_left_out(u.identity_kind, u.is_anonymous, u.merged_into_user_id, u.status)
    WHEN told.target IS NULL THEN 'no record that a directory made them'
    ELSE '' END, count(*), 0::bigint
  FROM users u
  LEFT JOIN (
   SELECT DISTINCT e.target FROM audit_events e
    WHERE e.project_id = in_project AND e.event_type = 'user_invited' AND e.details->>'source' = 'scim') told ON told.target = u.id
  WHERE u.project_id = in_project AND u.external_id <> '' GROUP BY 2
 UNION ALL
 SELECT 'directory people', '', 0::bigint, count(*) FROM directory_people d WHERE d.project_id = in_project;

 RETURN QUERY
 SELECT 'accounts a directory switched off'::text, '', count(*), count(*) FILTER (WHERE o.status = 'suspended')
  FROM identity_older_switched_off(in_project) o WHERE o.why = ''
 UNION ALL
 SELECT 'accounts a directory switched off', o.why, count(*), 0::bigint
  FROM identity_older_switched_off(in_project) o WHERE o.why <> '' AND o.status = 'deactivated' GROUP BY o.why;

 -- Apps and rules.
 RETURN QUERY
 SELECT 'apps'::text, '', (SELECT count(*) FROM oidc_clients c WHERE c.project_id = in_project),
   (SELECT count(*) FROM apps a WHERE a.project_id = in_project)
 UNION ALL
 SELECT 'apps with their line', '', (SELECT count(*) FROM oidc_clients c WHERE c.project_id = in_project),
   (SELECT count(*) FROM app_access a WHERE a.project_id = in_project AND a.who_kind = 'everyone');

 RETURN QUERY
 SELECT 'rules'::text, CASE WHEN t.id IS NULL THEN 'of no company here' ELSE '' END, count(*), 0::bigint
  FROM login_policies p LEFT JOIN tenants t ON t.project_id = in_project AND t.id = p.tenant_id
  WHERE p.project_id = in_project GROUP BY 2
 UNION ALL
 SELECT 'rules', '', 0::bigint, count(*) FROM tenant_rules r WHERE r.project_id = in_project
 UNION ALL
 SELECT 'rules no owner may come in past', '', count(*), NULL::bigint FROM tenant_rules r
  WHERE r.project_id = in_project AND r.break_glass_user_ids = '{}'
 UNION ALL
 SELECT 'company sign-ins', CASE WHEN t.id IS NULL THEN 'of no company here'
    WHEN (identity_older_sign_in(p.sso_connection_json)).protocol IS NULL THEN 'of neither shape' ELSE '' END, count(*), 0::bigint
  FROM login_policies p LEFT JOIN tenants t ON t.project_id = in_project AND t.id = p.tenant_id
  WHERE p.project_id = in_project AND p.sso_connection_json <> '{}'::jsonb GROUP BY 2
 UNION ALL
 SELECT 'company sign-ins', '', 0::bigint, count(*) FROM sign_in_connections c WHERE c.project_id = in_project;

 -- Sessions and keys.
 RETURN QUERY
 SELECT 'live refresh tokens with a session'::text, '', count(*), count(s.sid)
  FROM refresh_tokens t LEFT JOIN sessions s ON s.project_id = in_project AND s.sid = t.sid
  WHERE t.project_id = in_project AND t.consumed_at_ms = 0 AND t.expires_at_ms > now_ms
 UNION ALL
 SELECT 'live sessions with a proof', '', count(*), count(p.sid)
  FROM sessions s LEFT JOIN (SELECT DISTINCT q.sid FROM session_proofs q WHERE q.project_id = in_project) p ON p.sid = s.sid
  WHERE s.project_id = in_project AND s.revoked_at_ms = 0
 UNION ALL
 SELECT 'keys with who added them', '', count(*), count(*) FILTER (WHERE k.first_added_by <> '' AND k.first_added_at_ms > 0)
  FROM non_human_identity_keys k WHERE k.project_id = in_project;
END; $$;

-- The indexes that keep nothing apart are made after the rows are in, which
-- takes a fraction of the time. The unique ones stay, and hold the rows to
-- one holder of a name and one main one of an account.
DROP INDEX identifiers_by_user, identifiers_by_domain, identifiers_by_address, identifiers_taken_back,
    session_proofs_by_identifier, session_proofs_by_credential,
    directory_people_asked, directory_people_listed, directory_people_by_name, directory_people_by_user,
    directory_people_wait_for_holder, directory_people_removed,
    credentials_under_tenant_by_tenant, apps_by_tenant, app_access_by_who;

-- When each project was copied, and how long its groups took.
CREATE TABLE identity_older_runs (
  project_id  TEXT PRIMARY KEY,
  now_ms      BIGINT NOT NULL,
  took        TEXT NOT NULL
);

DO $$
DECLARE
 now_ms BIGINT := (EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT;
 project TEXT;
 part TEXT;
 began TIMESTAMPTZ;
 took TEXT;
BEGIN
 FOR project IN SELECT p.id FROM projects p ORDER BY p.id LOOP
  PERFORM set_config('app.current_project_id', project, true);
  took := '';
  FOREACH part IN ARRAY ARRAY['addresses', 'recovery_addresses', 'phones', 'usernames', 'provider_links', 'places', 'marks',
    'directory_people', 'apps', 'rules', 'sign_ins', 'sessions', 'key_adders'] LOOP
   began := clock_timestamp();
   EXECUTE format('SELECT %I($1, $2)', 'identity_older_copy_' || part) USING project, now_ms;
   took := took || format(E'\n  %s ms: %s', round(EXTRACT(EPOCH FROM clock_timestamp() - began)*1000), part);
  END LOOP;
  INSERT INTO identity_older_runs (project_id, now_ms, took) VALUES (project, now_ms, took);
 END LOOP;
 PERFORM set_config('app.current_project_id', '', true);
END $$;

CREATE INDEX identifiers_by_user ON identifiers (project_id, user_id);
CREATE INDEX identifiers_by_domain ON identifiers (project_id, domain, id) WHERE domain <> '';
CREATE INDEX identifiers_by_address ON identifiers (project_id, address) WHERE address <> '';
CREATE INDEX identifiers_taken_back ON identifiers (project_id, kind, source, value, taken_back_at_ms) WHERE state = 'taken_back';
CREATE INDEX session_proofs_by_identifier ON session_proofs (project_id, identifier_id) WHERE identifier_id <> '';
CREATE INDEX session_proofs_by_credential ON session_proofs (project_id, credential_id) WHERE credential_id <> '';
CREATE INDEX directory_people_asked ON directory_people (project_id, tenant_id, asked_at_ms) WHERE asked_at_ms > 0;
CREATE INDEX directory_people_listed ON directory_people (project_id, tenant_id, id) WHERE removed_at_ms = 0;
CREATE INDEX directory_people_by_name ON directory_people (project_id, tenant_id, lower(user_name)) WHERE user_name <> '' AND removed_at_ms = 0;
CREATE INDEX directory_people_by_user ON directory_people (project_id, user_id) WHERE user_id <> '';
CREATE INDEX directory_people_wait_for_holder ON directory_people (project_id, address) WHERE waiting = 'holder';
CREATE INDEX directory_people_removed ON directory_people (project_id, removed_at_ms) WHERE removed_at_ms > 0;
CREATE INDEX credentials_under_tenant_by_tenant ON credentials_under_tenant (project_id, tenant_id);
CREATE INDEX apps_by_tenant ON apps (project_id, tenant_id) WHERE tenant_id <> '';
CREATE INDEX app_access_by_who ON app_access (project_id, who_kind, who);

-- The counts. One difference stops the file, and nothing it wrote stays. The
-- notices are for whoever upgrades, and hold numbers only.
DO $$
DECLARE
 run RECORD;
 counted RECORD;
 told TEXT;
BEGIN
 FOR run IN SELECT r.project_id, r.now_ms, r.took FROM identity_older_runs r ORDER BY r.project_id LOOP
  PERFORM set_config('app.current_project_id', run.project_id, true);
  told := '';
  FOR counted IN
   SELECT c.thing, COALESCE(sum(c.older) FILTER (WHERE c.reason = ''), 0) AS wanted, sum(c.newer) AS written,
     string_agg(c.older || ' ' || c.reason, ', ' ORDER BY c.reason) FILTER (WHERE c.reason <> '' AND c.older > 0) AS left_out
    FROM identity_older_counts(run.project_id, run.now_ms) c
    GROUP BY c.thing ORDER BY c.thing
  LOOP
   IF counted.written <> counted.wanted THEN
    RAISE EXCEPTION 'project %: % %, and % were expected. Nothing was copied.',
      run.project_id, counted.written, counted.thing, counted.wanted USING ERRCODE = 'data_exception';
   END IF;
   told := told || format(E'\n  %s %s', counted.wanted, counted.thing) || COALESCE(', left out: ' || counted.left_out, '');
  END LOOP;
  RAISE NOTICE E'project %, copied:%\ntook:%', run.project_id, told, run.took;
 END LOOP;
 PERFORM set_config('app.current_project_id', '', true);
END $$;

DROP TABLE identity_older_runs;
DROP FUNCTION identity_older_counts(TEXT, BIGINT);
DROP FUNCTION identity_older_copy_addresses(TEXT, BIGINT);
DROP FUNCTION identity_older_copy_recovery_addresses(TEXT, BIGINT);
DROP FUNCTION identity_older_copy_phones(TEXT, BIGINT);
DROP FUNCTION identity_older_copy_usernames(TEXT, BIGINT);
DROP FUNCTION identity_older_copy_provider_links(TEXT, BIGINT);
DROP FUNCTION identity_older_copy_places(TEXT, BIGINT);
DROP FUNCTION identity_older_copy_marks(TEXT, BIGINT);
DROP FUNCTION identity_older_copy_directory_people(TEXT, BIGINT);
DROP FUNCTION identity_older_copy_apps(TEXT, BIGINT);
DROP FUNCTION identity_older_copy_rules(TEXT, BIGINT);
DROP FUNCTION identity_older_copy_sign_ins(TEXT, BIGINT);
DROP FUNCTION identity_older_copy_sessions(TEXT, BIGINT);
DROP FUNCTION identity_older_copy_key_adders(TEXT, BIGINT);
DROP FUNCTION identity_older_sign_in(JSONB);
DROP FUNCTION identity_older_ways(TEXT);
DROP FUNCTION identity_older_switched_off(TEXT);
DROP FUNCTION identity_older_left_out(TEXT, BOOLEAN, TEXT, TEXT);
DROP FUNCTION identity_older_spelling(TEXT);
DROP FUNCTION identity_older_address(TEXT);

-- What the database guards by itself, now that names and rules are in the
-- new tables.
--
-- A place no longer ends because an address changed, and whoever pauses or
-- ends a place, or stops a company, ends the sessions there with the event
-- that says so. The three functions did it without one. They are emptied
-- and their triggers stay, as taking a trigger off a table shuts its
-- readers out.
CREATE OR REPLACE FUNCTION end_domain_memberships_off_domain() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 RETURN NULL;
END; $$;
CREATE OR REPLACE FUNCTION end_non_human_identity_membership_sessions() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 RETURN NULL;
END; $$;
CREATE OR REPLACE FUNCTION end_non_human_identity_tenant_sessions_of_tenant() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 RETURN NULL;
END; $$;

-- A grant ends with its session. A refresh token that is swept away ends
-- no session, so it ends no grant.
ALTER TABLE refresh_tokens DISABLE TRIGGER non_human_identity_delegation_refresh_delete;

-- The people a change of a domain is about, by every address they have.
CREATE OR REPLACE FUNCTION non_human_identity_delegation_domain_users(affected_project text, affected_domains text[]) RETURNS TABLE(user_id text)
    LANGUAGE sql STABLE AS $$
 SELECT DISTINCT i.user_id FROM identifiers i
  WHERE i.project_id = affected_project AND i.domain = ANY(affected_domains) AND i.state NOT IN ('offered', 'taken_back')
$$;

-- The settings of a project without those that say nothing of what a
-- delegated grant may do. The ways a project allows, its look, the keys of
-- its addresses and its recovery addresses are such, and so are the two
-- older settings of its sign-in that its ways took the place of.
CREATE OR REPLACE FUNCTION non_human_identity_delegation_authority_settings(config jsonb) RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN jsonb_typeof(config) <> 'object' THEN config ELSE
  (SELECT CASE WHEN jsonb_typeof(p->'login') = 'object' THEN
    CASE WHEN (p->'login') - ARRAY['source','allowed_methods','require_2fa'] = '{}'::jsonb THEN p - 'login'
     ELSE jsonb_set(p, '{login}', (p->'login') - ARRAY['source','allowed_methods','require_2fa']) END
   ELSE p END
   - ARRAY['accounts','address_keys','anonymous','branding','console','cooldowns','cors','email_delivery','guardian','idv','invitations','lifetimes','links','look','managed_help','non_human_identities','oidc_provider','phone','rate_limits','recovery_emails','retention','return_urls','saml_idp','sessions','tenants','ways']
   FROM (SELECT CASE WHEN jsonb_typeof(config->'products') = 'object' THEN jsonb_set(config, '{products}', COALESCE(
    (SELECT jsonb_object_agg(key, CASE WHEN jsonb_typeof(value) = 'object' THEN value - 'branding' ELSE value END) FROM jsonb_each(config->'products')),
    '{}'::jsonb)) ELSE config END AS p) products)
 END
$$;

-- The two that end delegated grants on the new tables. They are made after
-- the rows are in, so the copy ends none.
--
-- A company's rule ends what was given under the old one: the grants somebody
-- gave while they were in that company, and no other's. Who may come in past
-- the rule is no part of it, nor is who saved it when, so a save that changes
-- nothing ends nothing. A grant that is older than this file does not say
-- where it was given. It ends in every company its owner has a place in.
CREATE FUNCTION revoke_non_human_identity_delegation_tenant_rule() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
 no_part CONSTANT TEXT[] := ARRAY['break_glass_user_ids', 'version', 'updated_by', 'updated_at_ms'];
 prior_project TEXT := current_setting('app.current_project_id', true);
 in_project TEXT;
 in_tenant TEXT;
BEGIN
 IF TG_OP = 'INSERT' THEN
  in_project := NEW.project_id;
  in_tenant := NEW.tenant_id;
 ELSE
  in_project := OLD.project_id;
  in_tenant := OLD.tenant_id;
 END IF;
 IF TG_OP = 'UPDATE' THEN
  IF to_jsonb(NEW) - no_part = to_jsonb(OLD) - no_part THEN
   RETURN NULL;
  END IF;
 END IF;
 PERFORM set_config('app.current_project_id', in_project, true);
 WITH revoked AS (
  UPDATE non_human_identity_authorizations a
   SET revoked_at_ms = GREATEST(1, (EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT), revision = a.revision + 1
   WHERE a.project_id = in_project AND a.revoked_at_ms = 0
     AND (a.data_json->>'TenantID' = in_tenant
      OR NOT a.data_json ? 'TenantID' AND EXISTS (
       SELECT 1 FROM tenant_memberships m
        WHERE m.project_id = in_project AND m.tenant_id = in_tenant AND m.user_id IN (a.owner_id, a.non_human_identity_id)))
   RETURNING a.id, a.owner_id, a.revoked_at_ms)
 INSERT INTO audit_events (id, project_id, tenant_id, event_type, actor, target, success, details, occurred_at_ms)
  SELECT replace(gen_random_uuid()::text, '-', ''), in_project, in_tenant, 'non_human_identity_delegation_revoked',
    'system:non_human_identity_delegation_authority', r.id, true,
    jsonb_build_object('cause', 'tenant_rule', 'owner_id', r.owner_id), r.revoked_at_ms
   FROM revoked r WHERE r.owner_id <> '';
 PERFORM set_config('app.current_project_id', COALESCE(prior_project, ''), true);
 RETURN NULL;
END; $$;
CREATE TRIGGER non_human_identity_delegation_tenant_rule AFTER INSERT OR UPDATE OR DELETE ON tenant_rules FOR EACH ROW
 EXECUTE FUNCTION revoke_non_human_identity_delegation_tenant_rule();

CREATE FUNCTION revoke_non_human_identity_delegation_identifier_authority() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 UPDATE non_human_identity_authorizations SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1
  WHERE project_id=OLD.project_id AND (owner_id=OLD.user_id OR non_human_identity_id=OLD.user_id) AND revoked_at_ms=0;
 RETURN NULL;
END; $$;
CREATE TRIGGER non_human_identity_delegation_identifier_delete AFTER DELETE ON identifiers FOR EACH ROW
 WHEN (OLD.state NOT IN ('offered', 'taken_back'))
 EXECUTE FUNCTION revoke_non_human_identity_delegation_identifier_authority();
CREATE TRIGGER non_human_identity_delegation_identifier_update AFTER UPDATE OF state, user_id ON identifiers FOR EACH ROW
 WHEN (OLD.state NOT IN ('offered', 'taken_back')
   AND (NEW.user_id <> OLD.user_id OR NEW.state <> OLD.state AND NEW.state IN ('suspended', 'offered', 'taken_back')))
 EXECUTE FUNCTION revoke_non_human_identity_delegation_identifier_authority();

-- The fence. A server of the release before that is still at work would make
-- a second holder of a name, or change a rule nobody reads. It gets a fault
-- instead, for the minutes until it is replaced. It still reads all it did,
-- and deletes: an account goes with its older rows.
--
-- An account the newer server makes has none of the older names, and passes.
CREATE FUNCTION refuse_older_server() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 RAISE EXCEPTION 'a newer version of the server owns this table' USING ERRCODE = 'object_not_in_prerequisite_state', TABLE = TG_TABLE_NAME;
END; $$;
CREATE TRIGGER older_names_of_new_account BEFORE INSERT ON users FOR EACH ROW
 WHEN (NEW.email <> '' OR NEW.phone_number <> '' OR NEW.username <> '' OR NEW.recovery_email <> '')
 EXECUTE FUNCTION refuse_older_server();
CREATE TRIGGER older_names_of_account
 BEFORE UPDATE OF email, email_verified, phone_number, phone_verified, username, recovery_email ON users FOR EACH ROW
 EXECUTE FUNCTION refuse_older_server();
CREATE TRIGGER older_recovery_addresses BEFORE INSERT OR UPDATE ON user_recovery_emails FOR EACH ROW EXECUTE FUNCTION refuse_older_server();
CREATE TRIGGER older_provider_links BEFORE INSERT OR UPDATE ON oauth_identities FOR EACH ROW EXECUTE FUNCTION refuse_older_server();
CREATE TRIGGER older_phone_claims BEFORE INSERT OR UPDATE ON phone_number_claims FOR EACH ROW EXECUTE FUNCTION refuse_older_server();
CREATE TRIGGER older_rules BEFORE INSERT OR UPDATE ON login_policies FOR EACH ROW EXECUTE FUNCTION refuse_older_server();

-- A person's place hangs on a name of theirs. One written without it is by
-- the older server. A non-human identity has no names.
CREATE FUNCTION refuse_older_place() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
 prior_project TEXT := current_setting('app.current_project_id', true);
 member TEXT;
BEGIN
 PERFORM set_config('app.current_project_id', NEW.project_id, true);
 SELECT u.identity_kind INTO member FROM users u WHERE u.project_id = NEW.project_id AND u.id = NEW.user_id;
 PERFORM set_config('app.current_project_id', COALESCE(prior_project, ''), true);
 IF member = 'human' THEN
  RAISE EXCEPTION 'a newer version of the server owns this table' USING ERRCODE = 'object_not_in_prerequisite_state', TABLE = TG_TABLE_NAME;
 END IF;
 RETURN NEW;
END; $$;
CREATE TRIGGER older_places BEFORE INSERT ON tenant_memberships FOR EACH ROW
 WHEN (NEW.identifier_id = '')
 EXECUTE FUNCTION refuse_older_place();

-- So the first sign-in is planned by what is there.
ANALYZE identifiers, session_proofs, credentials_under_tenant, directory_people, apps, app_access, tenant_rules, sign_in_connections,
    sessions, refresh_tokens, tenant_memberships, non_human_identity_keys;
