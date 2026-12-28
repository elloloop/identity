package store_test

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// visitorNumbers gives each number of a fixture once, so a column that is read into another's field is seen.
type visitorNumbers struct{ last int64 }

func (n *visitorNumbers) next() int64 {
	n.last++
	return n.last
}

func (n *visitorNumbers) text() string { return "text-" + strconv.FormatInt(n.next(), 10) }

// visitorFilled returns a row with every field set that it does not have yet, each to a value of its own.
func visitorFilled[T any](n *visitorNumbers, row T) T {
	v := reflect.ValueOf(&row).Elem()
	for i := range v.NumField() {
		field := v.Field(i)
		if !field.IsZero() {
			continue
		}
		switch field.Interface().(type) {
		case string:
			field.SetString(n.text())
		case bool:
			field.SetBool(true)
		case int32, int64:
			field.SetInt(n.next())
		case []string:
			field.Set(reflect.ValueOf([]string{n.text(), n.text()}))
		case json.RawMessage:
			field.Set(reflect.ValueOf(json.RawMessage(`{"idle_seconds": ` + strconv.FormatInt(n.next(), 10) + `}`)))
		default:
			panic("a visitor has a field of a type this fixture does not fill: " + field.Type().String())
		}
	}
	return row
}

// visitorCompany is a company with one row in every table that says something of a company.
type visitorCompany struct {
	shown        store.VisitedTenant
	groupID      string
	rule         identity.TenantRule
	domain       identity.Domain
	connectionID string
}

func (s visitorSeed) wholeCompany(n *visitorNumbers, domain string) visitorCompany {
	s.t.Helper()
	id, groupID := s.company("Acme", "claimed"), identity.NewID()
	c := visitorCompany{
		shown:   store.VisitedTenant{ID: id, Name: "Acme", Status: "claimed"},
		groupID: groupID,
		rule: visitorFilled(n, identity.TenantRule{
			ProjectID: s.project, TenantID: id, GuestsElsewhere: identity.GuestsElsewhereNamed, AddressWays: []string{identity.WayEmailCode},
			Groups: json.RawMessage(`[{"rule": {"two_steps": true}, "group_id": "` + groupID + `"}]`),
		}),
		domain: identity.Domain{
			ID: identity.NewID(), ProjectID: s.project, TenantID: id, Domain: domain, VerificationMethod: "dns_txt", Status: "verified",
			VerifiedAtMs: n.next(), CreatedAtMs: 1, UpdatedAtMs: 1,
			MailboxesHere: true, MailboxesSaidBy: identity.MailboxesByTenant,
		},
		connectionID: identity.NewID(),
	}
	s.exec(`INSERT INTO groups (id, project_id, tenant_id, name, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, 'Finance', 1, 1)`,
		groupID, s.project, id)
	visitorAdd(s, "tenant_rules", c.rule)
	visitorAdd(s, "domains", c.domain)
	visitorAdd(s, "sign_in_connections", identity.SignInConnection{
		ID: c.connectionID, ProjectID: s.project, TenantID: id, Name: "Acme", Protocol: "oidc", Settings: json.RawMessage(`{}`),
		State: "on", DomainID: c.domain.ID, Version: 1, CreatedBy: "x", CreatedAtMs: 1,
	})
	return c
}

// wholeAccount adds an account to a company with one row in every table that says something of an account, and returns
// what is to be read of it at that company's door.
func (s visitorSeed) wholeAccount(n *visitorNumbers, c visitorCompany, name string) store.Visiting {
	s.t.Helper()
	born := n.next()
	account := store.VisitedAccount{
		ID: identity.NewID(), Kind: "human", Status: "active", Role: "admin", Name: name, AvatarURL: n.text(),
		DeletionScheduledAtMs: n.next(), MergedIntoUserID: n.text(), ManagedByTenantID: c.shown.ID, ManagedByStanding: "active",
		SetUpAtMs: n.next(), PasswordChangeRequired: true, IsAnonymous: true, HasGuardian: true, DateOfBirthMs: &born, Market: "DE",
	}
	s.exec(`
		INSERT INTO users (id, project_id, status, role, name, avatar_url, deletion_scheduled_at_ms, merged_into_user_id,
			managed_by_tenant_id, set_up_at_ms, password_change_required, is_anonymous, date_of_birth_ms, date_of_birth_present, market,
			password_hash, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, true, $14, 'hash', 1, 1)`,
		account.ID, s.project, account.Status, account.Role, account.Name, account.AvatarURL,
		account.DeletionScheduledAtMs, account.MergedIntoUserID, account.ManagedByTenantID, account.SetUpAtMs,
		account.PasswordChangeRequired, account.IsAnonymous, born, account.Market)

	parent := s.account()
	s.place(c.shown.ID, parent, "active")
	s.exec(`INSERT INTO guardian_edges (project_id, guardian_user_id, child_user_id, created_at_ms) VALUES ($1, $2, $3, 1)`,
		s.project, parent, account.ID)

	sid := identity.NewID()
	session := visitorFilled(n, store.SessionRow{ID: identity.NewID(), ProjectID: s.project, SID: sid, UserID: account.ID, EndedWhy: "idle"})
	visitorAdd(s, "sessions", session)
	address := name + "@" + c.domain.Domain
	identifier := visitorFilled(n, identity.Identifier{
		ID: identity.NewID(), ProjectID: s.project, UserID: account.ID, Kind: identity.KindEmail, Value: address, Address: address,
		Domain: c.domain.Domain, Use: identity.ForSignIn, State: identity.IdentifierSuspended, TakenBackReason: "directory",
	})
	visitorAdd(s, "identifiers", identifier)
	place := visitorFilled(n, identity.TenantMembership{
		ID: identity.NewID(), ProjectID: s.project, TenantID: c.shown.ID, UserID: account.ID, IdentifierID: identifier.ID,
		Source: identity.ByDirectory, Role: identity.RoleAdmin, Status: identity.PlaceActive,
		Duties: []string{identity.DutyPeople, identity.DutyDomains}, PausedReason: identity.PausedSwitchedOff,
		SuspendedBy: identity.SuspendedByPerson,
	})
	visitorAdd(s, "tenant_memberships", place)
	s.exec(`INSERT INTO group_memberships (project_id, group_id, user_id, created_at_ms) VALUES ($1, $2, $3, 1)`,
		s.project, c.groupID, account.ID)
	key := store.Passkey{ID: identity.NewID(), ProjectID: s.project, UserID: account.ID, CredentialID: identity.NewID(), CreatedAtMs: 1, LastUsedAtMs: n.next()}
	visitorAdd(s, "passkeys", key)
	visitorAdd(s, "totp_secrets", store.TotpSecret{
		ID: identity.NewID(), ProjectID: s.project, UserID: account.ID, SecretEncrypted: "x", Verified: true, CreatedAtMs: 1,
	})
	s.exec(`INSERT INTO recovery_codes (id, project_id, user_id, code_hash, used, created_at_ms) VALUES ($1, $2, $3, 'one', false, 1)`,
		identity.NewID(), s.project, account.ID)
	mark := visitorFilled(n, identity.CredentialUnderTenant{
		ProjectID: s.project, UserID: account.ID, Kind: "passkey", CredentialID: key.CredentialID, TenantID: c.shown.ID,
	})
	visitorAdd(s, "credentials_under_tenant", mark)
	login := visitorFilled(n, identity.AttachedLogin{
		ID: identity.NewID(), ProjectID: s.project, TenantID: c.shown.ID, UserID: account.ID, Kind: identity.KindPhone,
		Value: "+1555010" + strconv.FormatInt(1000+n.next(), 10),
	})
	visitorAdd(s, "attached_logins", login)
	proof := visitorFilled(n, identity.SessionProof{ProjectID: s.project, SID: sid, Way: identity.WayCompany, IdentifierID: identifier.ID})
	visitorAdd(s, "session_proofs", proof)
	visit := visitorFilled(n, identity.TenantVisit{ProjectID: s.project, SID: sid, TenantID: c.shown.ID, MembershipID: place.ID})
	visitorAdd(s, "tenant_visits", visit)

	shown := c.shown
	shown.LastInAtMs = visit.LastUsedAtMs
	return store.Visiting{
		Visitor: identity.Visitor{
			UserID:          account.ID,
			Membership:      place,
			Rule:            c.rule,
			Identifiers:     []identity.Identifier{identifier},
			ControlledBy:    map[string]string{identifier.ID: c.shown.ID},
			ControlledSince: map[string]int64{identifier.ID: c.domain.VerifiedAtMs},
			ControllerRules: map[string]identity.TenantRule{c.shown.ID: c.rule},
			GroupIDs:        []string{c.groupID},
			MailboxesHere:   map[string]bool{identifier.ID: true},
			Connections:     map[string]string{identifier.ID: c.connectionID},
			Credentials: []identity.Credential{
				{Kind: "authenticator"}, {Kind: "passkey", ID: key.CredentialID}, {Kind: "password"}, {Kind: "recovery_codes"},
			},
			UnderTenant:  []identity.CredentialUnderTenant{mark},
			Attached:     []identity.AttachedLogin{login},
			Proofs:       []identity.SessionProof{proof},
			Visit:        visit,
			ManagedChild: true,
		},
		Account:   account,
		Tenant:    shown,
		Session:   session,
		DomainIDs: map[string]string{identifier.ID: c.domain.ID},
	}
}

// visitorUnset names the fields of a value that are empty, with those of the rows in it.
func visitorUnset(path string, v reflect.Value) []string {
	switch {
	case v.IsZero(), v.Kind() == reflect.Map && v.Len() == 0:
		return []string{path}
	case v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Struct:
		var unset []string
		for i := range v.Len() {
			unset = append(unset, visitorUnset(path+"["+strconv.Itoa(i)+"]", v.Index(i))...)
		}
		return unset
	case v.Kind() == reflect.Struct:
		var unset []string
		for _, field := range reflect.VisibleFields(v.Type()) {
			if !field.Anonymous {
				unset = append(unset, visitorUnset(path+"."+field.Name, v.FieldByIndex(field.Index))...)
			}
		}
		return unset
	default:
		return nil
	}
}

// A door is decided on this one read. So it holds every row of the account and none of anybody else's, and a field that
// is added to a visitor is read here, or is named below as one that no table holds.
func TestAVisitorHoldsAllOfAnAccount(t *testing.T) {
	t.Parallel()
	s := visitorSeeds(t)
	n := &visitorNumbers{}
	acme := s.wholeCompany(n, "acme.example")
	alice, bob := s.wholeAccount(n, acme, "alice"), s.wholeAccount(n, acme, "bob")
	// The same names in another project of the same database.
	other := s.elsewhere()
	otherAcme := other.wholeCompany(n, "acme.example")
	otherAlice := other.wholeAccount(n, otherAcme, "alice")

	assert.Equal(t, []string{
		// No table holds these. The part that asks puts them in.
		".Kind", ".Project", ".PublicMail", ".Network", ".NowMs",
		// Only a passkey keeps when it was used, and of the others an account has one.
		".Credentials[0].ID", ".Credentials[2].ID", ".Credentials[3].ID",
	}, visitorSorted(visitorUnset("", reflect.ValueOf(alice))), "every other field has something to be read")

	assert.Equal(t, alice, s.at(alice.Session.SID, acme.shown.ID))
	assert.Equal(t, bob, s.at(bob.Session.SID, acme.shown.ID))
	assert.Equal(t, otherAlice, other.at(otherAlice.Session.SID, otherAcme.shown.ID))

	everywhere, err := s.visitors().Everywhere(s.ctx, alice.Session.SID)
	require.NoError(t, err)
	require.Len(t, everywhere, 2)
	assert.Equal(t, alice, everywhere[1], "the list of places reads the same")

	atHome := alice
	atHome.Membership, atHome.Rule, atHome.Visit, atHome.Tenant = identity.TenantMembership{}, identity.TenantRule{}, identity.TenantVisit{}, store.VisitedTenant{}
	atHome.ManagedChild, atHome.GroupIDs = false, nil
	assert.Equal(t, atHome, everywhere[0], "the own space has all of the account and nothing of the company")

	signedOut := alice
	signedOut.Session, signedOut.Proofs, signedOut.Visit = store.SessionRow{}, nil, identity.TenantVisit{}
	of, err := s.visitors().Of(s.ctx, alice.Account.ID, acme.shown.ID)
	require.NoError(t, err)
	assert.Equal(t, &signedOut, of)
	byPlace, err := s.visitors().AtPlaces(s.ctx, []string{alice.Membership.ID})
	require.NoError(t, err)
	assert.Equal(t, []store.Visiting{signedOut}, byPlace)
}

// visitorSorted puts the fields of the rows of a list after those of the visitor itself, each in the order they came.
func visitorSorted(fields []string) []string {
	slices.SortStableFunc(fields, func(a, b string) int {
		inList := func(field string) int {
			if len(field) > 0 && field[len(field)-1] != ']' && slices.Contains([]byte(field), '[') {
				return 1
			}
			return 0
		}
		return inList(a) - inList(b)
	})
	return fields
}

// Whoever changes a rule reads everybody of the company, page after page.
func TestAVisitorOfEverybodyInACompany(t *testing.T) {
	t.Parallel()
	const people, page = 1000, 300
	s := visitorSeeds(t)
	storetest.Accounts(s.ctx, t, s.db, people)
	acme := s.company("Acme", "claimed")
	s.exec(`
		INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, status, created_at_ms, updated_at_ms)
		SELECT id || '-place', project_id, $2, id, id || '/mail', 'added', 'member', 'active', 1, 1
		FROM users
		WHERE project_id = $1`, s.project, acme)
	other := s.elsewhere()
	storetest.Accounts(other.ctx, t, s.db, 1)
	other.place(other.company("Acme", "claimed"), storetest.AccountID(other.ctx, 1), "active")

	times := map[string]int{}
	after := ""
	for {
		visitors, err := s.visitors().InTenant(s.ctx, acme, after, page)
		require.NoError(t, err)
		for _, v := range visitors {
			times[v.Account.ID]++
			after = v.Account.ID
		}
		if len(visitors) < page {
			break
		}
	}

	want := map[string]int{}
	for n := range people {
		want[storetest.AccountID(s.ctx, n+1)] = 1
	}
	assert.True(t, maps.Equal(want, times), "%d people were read, %d of them once", len(times), visitorOnce(times))
}

func visitorOnce(times map[string]int) int {
	once := 0
	for _, n := range times {
		if n == 1 {
			once++
		}
	}
	return once
}
