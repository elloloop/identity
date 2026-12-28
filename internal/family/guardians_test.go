package family

import (
	"context"
	"encoding/base64"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/audit"
)

// guardiansIDs returns the ids of the accounts of a list, in its order.
func guardiansIDs(list []identity.User) []string {
	ids := make([]string, len(list))
	for i := range list {
		ids[i] = list[i].ID
	}
	return ids
}

// guardiansPaged reads a list to its end in pages of size, and returns the ids of each page.
func guardiansPaged(t *testing.T, size int32, read func(limit int32, cursor string) ([]identity.User, string, error)) [][]string {
	t.Helper()
	var pages [][]string
	for cursor := ""; ; {
		page, next, err := read(size, cursor)
		require.NoError(t, err)
		pages = append(pages, guardiansIDs(page))
		if next == "" {
			return pages
		}
		require.Less(t, len(pages), 100, "the list has no end")
		cursor = next
	}
}

func TestListChildren(t *testing.T) {
	t.Parallel()

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		children, next, err := b.ListChildren(b.as(b.adult("pat")), 0, "")
		require.NoError(t, err)
		assert.Empty(t, children)
		assert.Empty(t, next)
	})

	t.Run("in pages", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		pat, sam := b.adult("pat"), b.adult("sam")
		var ids []string
		for n, years := range []int{9, 15, 40, 30, guardUnknown, 3, 17} {
			id := b.account("child-"+strconv.Itoa(n), years, identity.StatusActive)
			b.tie(pat, id)
			ids = append(ids, id)
		}
		b.tie(sam, b.account("child-of-sam", 9, identity.StatusActive))
		b.gone(ids[6])

		pages := guardiansPaged(t, 2, func(limit int32, cursor string) ([]identity.User, string, error) {
			return b.ListChildren(b.as(pat), limit, cursor)
		})
		assert.Equal(t, [][]string{{ids[0], ids[1]}, {}, {ids[4], ids[5]}}, pages,
			"a page of grown ones is empty and has a next one, and nobody knows how old the fifth is")

		children, next, err := b.ListChildren(b.as(sam), 0, "")
		require.NoError(t, err)
		assert.Equal(t, []string{b.id("child-of-sam")}, guardiansIDs(children))
		assert.Empty(t, next)
	})

	t.Run("each is a summary", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		pat := b.adult("pat")
		robin := b.account("robin", 9, identity.StatusActive, func(u *identity.User) { u.Market = "GB" })
		b.name(robin, identity.KindUsername, "robin")
		b.name(robin, identity.KindEmail, "robin@acme.example")
		b.tie(pat, robin)
		children, _, err := b.ListChildren(b.as(pat), 0, "")
		require.NoError(t, err)
		made := time.UnixMilli(guardNow - guardDay).UTC()
		assert.Equal(t, []identity.User{{
			ID: robin, Username: "robin", Name: "robin", Role: identity.RoleMember, Status: identity.StatusActive, Market: "GB",
			CreatedAt: made, UpdatedAt: made, AgeBand: "CHILD", IsMinor: true,
		}}, children)
	})

	t.Run("refused and out of order", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		pat := b.adult("pat")
		b.tie(pat, b.account("robin", 9, identity.StatusActive))
		_, _, err := b.ListChildren(b.as(pat), 0, "no cursor")
		guardRefused(t, err, connect.CodeInvalidArgument, refusal.FamilyCursorInvalid)
		b.settings.fails = errGuard
		_, _, err = b.ListChildren(b.as(pat), 0, "")
		guardFault(t, err)
		assert.ErrorIs(t, err, errGuard)
	})
}

func TestListGuardians(t *testing.T) {
	t.Parallel()
	b := newGuardBench(t)
	pat, sam, jo := b.adult("pat"), b.adult("sam"), b.adult("jo")
	robin, alex := b.account("robin", 9, identity.StatusActive), b.account("alex", 9, identity.StatusActive)
	for _, guardian := range []string{pat, sam, jo} {
		b.tie(guardian, robin)
		b.name(guardian, identity.KindEmail, strings.TrimPrefix(guardian, b.project+"/")+"@acme.example")
	}
	b.gone(jo)

	guardians, next, err := b.ListGuardians(b.as(pat), " "+robin+" ", 0, "")
	require.NoError(t, err)
	assert.Empty(t, next)
	require.Equal(t, []string{pat, sam}, guardiansIDs(guardians), "and not one whose account is gone")
	for _, u := range guardians {
		assert.Empty(t, u.Email, "one guardian has not agreed to show another their address")
		assert.Empty(t, u.PhoneNumber)
		assert.Nil(t, u.DateOfBirthMs)
		assert.Equal(t, "ADULT", u.AgeBand)
	}

	pages := guardiansPaged(t, 1, func(limit int32, cursor string) ([]identity.User, string, error) {
		return b.ListGuardians(b.as(pat), robin, limit, cursor)
	})
	assert.Equal(t, [][]string{{pat}, {sam}}, pages)

	for _, childID := range []string{alex, "nobody"} {
		guardians, next, err := b.ListGuardians(b.as(pat), childID, 0, "")
		require.NoError(t, err)
		assert.Empty(t, guardians)
		assert.Empty(t, next)
	}

	_, _, err = b.ListGuardians(b.as(pat), " ", 0, "")
	guardRefused(t, err, connect.CodeInvalidArgument, refusal.ChildRequestInvalid)
	_, _, err = b.ListGuardians(b.as(pat), robin, 0, "no cursor")
	guardRefused(t, err, connect.CodeInvalidArgument, refusal.FamilyCursorInvalid)
	assert.Empty(t, b.took(), "a list is not an action")
}

func TestShown(t *testing.T) {
	t.Parallel()
	b := newGuardBench(t)
	robin := b.account("robin", 9, identity.StatusActive)
	alex := b.account("alex", 15, identity.StatusActive)
	pat := b.account("pat", 40, identity.StatusActive)
	jo := b.account("jo", guardUnknown, identity.StatusActive)

	list, err := b.shown(b.ctx, []string{robin, "nobody", pat, alex, jo})
	require.NoError(t, err)
	assert.Equal(t, []string{robin, pat, alex, jo}, guardiansIDs(list), "in the order they were asked for")
	bands := make([]string, len(list))
	for i := range list {
		bands[i] = list[i].AgeBand
	}
	assert.Equal(t, []string{"CHILD", "ADULT", "TEEN", ""}, bands)
	assert.Equal(t, []bool{true, false, true, false}, []bool{list[0].IsMinor, list[1].IsMinor, list[2].IsMinor, list[3].IsMinor})

	list, err = New(Deps{}).shown(t.Context(), nil)
	require.NoError(t, err, "nobody is read, and nobody is there to ask")
	assert.Empty(t, list)

	b.settings.fails = errGuard
	_, err = b.shown(b.ctx, []string{robin})
	guardFault(t, err)
}

// guardiansFull is an account in which every field is set, also one that is added to it later.
func guardiansFull(t *testing.T) identity.User {
	t.Helper()
	var u identity.User
	v := reflect.ValueOf(&u).Elem()
	for i := range v.NumField() {
		field, name := v.Field(i), v.Type().Field(i).Name
		switch field.Kind() {
		case reflect.String:
			field.SetString("the " + name)
		case reflect.Bool:
			field.SetBool(true)
		case reflect.Int, reflect.Int32, reflect.Int64:
			field.SetInt(int64(i + 1))
		case reflect.Pointer:
			field.Set(reflect.New(field.Type().Elem()))
		default:
			require.Equal(t, reflect.TypeFor[time.Time](), field.Type(), "this test cannot set %s", name)
			field.Set(reflect.ValueOf(time.UnixMilli(int64(i + 1)).UTC()))
		}
		require.False(t, field.IsZero(), name)
	}
	return u
}

func TestSummaryOf(t *testing.T) {
	t.Parallel()
	full := guardiansFull(t)
	was, is := reflect.ValueOf(full), reflect.ValueOf(summaryOf(full))
	var shown []string
	for i := range is.NumField() {
		if is.Field(i).IsZero() {
			continue
		}
		name := is.Type().Field(i).Name
		shown = append(shown, name)
		assert.Equal(t, was.Field(i).Interface(), is.Field(i).Interface(), name)
	}
	assert.ElementsMatch(t, []string{
		"ID", "Username", "Name", "AvatarURL", "Role", "Status", "Market", "CreatedAt", "UpdatedAt", "AgeBand", "IsMinor",
	}, shown)
}

func TestPageOf(t *testing.T) {
	t.Parallel()
	encode := func(id string) string { return base64.RawURLEncoding.EncodeToString([]byte(id)) }

	for limit, want := range map[int32]int{0: 50, -1: 50, -1 << 31: 50, 1: 1, 200: 200, 201: 200, 1<<31 - 1: 200} {
		size, afterID, err := pageOf(limit, "")
		require.NoError(t, err)
		assert.Equal(t, want, size, "for %d", limit)
		assert.Empty(t, afterID)
	}

	_, cursor := cut([]string{"robin", "alex"}, 1)
	size, afterID, err := pageOf(3, cursor)
	require.NoError(t, err)
	assert.Equal(t, 3, size)
	assert.Equal(t, "robin", afterID)

	_, afterID, err = pageOf(3, encode(strings.Repeat("a", 128)))
	require.NoError(t, err)
	assert.Len(t, afterID, 128)

	for name, cursor := range map[string]string{
		"nonsense":   "no cursor!",
		"an id":      "robin@",
		"filled up":  base64.URLEncoding.EncodeToString([]byte("robi")),
		"of nothing": "\n",
		"too long":   encode(strings.Repeat("a", 129)),
		"no text":    encode("ro\xffbin"),
		"with a NUL": encode("ro\x00bin"),
	} {
		size, afterID, err := pageOf(3, cursor)
		guardRefused(t, err, connect.CodeInvalidArgument, refusal.FamilyCursorInvalid)
		assert.Zero(t, size, name)
		assert.Empty(t, afterID, name)
	}
}

func FuzzPageOf(f *testing.F) {
	_, cursor := cut([]string{"robin", "alex"}, 1)
	for _, seed := range []string{"", cursor, "no cursor", "\n", "AA", strings.Repeat("YWFh", 50)} {
		f.Add(int32(20), seed)
	}
	f.Fuzz(func(t *testing.T, limit int32, cursor string) {
		size, afterID, err := pageOf(limit, cursor)
		if err != nil {
			guardRefused(t, err, connect.CodeInvalidArgument, refusal.FamilyCursorInvalid)
			return
		}
		assert.Positive(t, size)
		assert.LessOrEqual(t, size, pageMost)
		assert.Equal(t, cursor == "", afterID == "")
		assert.True(t, afterID == "" || canBeID(afterID), "it can be given to the database")
	})
}

func TestCut(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		ids  []string
		page []string
		last string
	}{
		"none":            {nil, nil, ""},
		"fewer":           {[]string{"a"}, []string{"a"}, ""},
		"exactly as many": {[]string{"a", "b"}, []string{"a", "b"}, ""},
		"one more":        {[]string{"a", "b", "c"}, []string{"a", "b"}, "b"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			page, next := cut(tc.ids, 2)
			assert.Equal(t, tc.page, page)
			assert.Equal(t, tc.last != "", next != "")
			_, afterID, err := pageOf(2, next)
			require.NoError(t, err)
			assert.Equal(t, tc.last, afterID)
		})
	}
}

func TestChildNamed(t *testing.T) {
	t.Parallel()
	for typed, want := range map[string]string{
		"robin": "robin", " robin\t\n": "robin", strings.Repeat("a", 128): strings.Repeat("a", 128), "a b": "a b",
	} {
		id, err := childNamed(typed)
		require.NoError(t, err)
		assert.Equal(t, want, id)
	}
	for _, typed := range []string{"", "  ", strings.Repeat("a", 129), "ro\x00bin", "ro\xffbin"} {
		id, err := childNamed(typed)
		guardRefused(t, err, connect.CodeInvalidArgument, refusal.ChildRequestInvalid)
		assert.Empty(t, id)
	}
}

func TestAuthorized(t *testing.T) {
	t.Parallel()
	b := newGuardBench(t)
	pat, sam, robin := b.adult("pat"), b.adult("sam"), b.account("robin", 9, identity.StatusActive)
	b.consent(pat, robin)
	portal := identity.WithCaller(b.ctx, identity.Caller{Credential: "portal", ProjectID: b.project})
	line := func(childID string, yes bool) guardLine {
		return guardLine{Event: audit.EventManagedChildAuthorization, By: "credential:portal", Of: childID, Success: yes, Details: map[string]any{}}
	}

	yes, err := b.Authorized(portal, " "+robin, pat+" ")
	require.NoError(t, err)
	assert.True(t, yes)
	assert.Equal(t, []guardLine{line(robin, true)}, b.took())

	for _, ids := range [][2]string{{robin, sam}, {pat, robin}, {robin, robin}, {robin, "nobody"}, {"nobody", pat}} {
		yes, err := b.Authorized(portal, ids[0], ids[1])
		require.NoError(t, err)
		assert.False(t, yes, "%s of %s", ids[1], ids[0])
		assert.Equal(t, []guardLine{line(ids[0], false)}, b.took(), "a no shows as well")
	}

	elsewhere := storetest.Project(t, b.DB)
	yes, err = b.Authorized(identity.WithCaller(elsewhere, identity.Caller{Credential: "portal"}), robin, pat)
	require.NoError(t, err)
	assert.False(t, yes, "another project's credential learns nothing of this one's")

	for _, ids := range [][2]string{{"", pat}, {robin, " "}, {strings.Repeat("a", 129), pat}, {robin, strings.Repeat("a", 129)}, {"ro\x00bin", pat}} {
		yes, err := b.Authorized(portal, ids[0], ids[1])
		guardRefused(t, err, connect.CodeInvalidArgument, refusal.ChildRequestInvalid)
		assert.False(t, yes)
	}
	assert.Empty(t, b.took())

	b.audits.fails = errGuard
	yes, err = b.Authorized(portal, robin, pat)
	guardFault(t, err)
	assert.False(t, yes, "there is no yes that is not on the list")
	b.audits.fails = nil

	b.settings.fails = errGuard
	yes, err = b.Authorized(portal, robin, pat)
	guardFault(t, err)
	assert.False(t, yes)
	b.settings.fails = nil

	_, err = b.Revoke(b.as(pat), robin, "")
	require.NoError(t, err)
	b.took()
	yes, err = b.Authorized(portal, robin, pat)
	require.NoError(t, err)
	assert.False(t, yes, "the consent was taken back a moment ago")
	assert.Equal(t, []guardLine{line(robin, false)}, b.took())
}

func TestAuthorizedRule(t *testing.T) {
	t.Parallel()
	person := func(id string, years int, change func(*identity.User)) *identity.User {
		u := &identity.User{ID: id, Status: identity.StatusActive, Kind: identity.UserKindHuman, DateOfBirthMs: guardBorn(years)}
		if change != nil {
			change(u)
		}
		return u
	}
	aged := func(guardian, child int) [2]*identity.User {
		return [2]*identity.User{person("pat", guardian, nil), person("robin", child, nil)}
	}
	for name, tc := range map[string]struct {
		rules AgeRules
		of    [2]*identity.User
		want  bool
	}{
		"an adult and a child":              {guardAges, aged(40, 9), true},
		"an adult and a teenager":           {guardAges, aged(18, 17), true},
		"a grown child":                     {guardAges, aged(40, 18), false},
		"a teenager and a child":            {guardAges, aged(17, 9), false},
		"nobody knows how old the child is": {guardAges, aged(40, guardUnknown), false},
		"nor the guardian":                  {guardAges, aged(guardUnknown, 9), false},
		"ages not told apart":               {AgeRules{}, aged(40, 9), false},
		"no guardian":                       {guardAges, [2]*identity.User{nil, person("robin", 9, nil)}, false},
		"no child":                          {guardAges, [2]*identity.User{person("pat", 40, nil), nil}, false},
		"the same account":                  {guardAges, [2]*identity.User{person("pat", 40, nil), person("pat", 9, nil)}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			yes, err := authorized(tc.rules, tc.of[0], tc.of[1], guardNow)
			require.NoError(t, err)
			assert.Equal(t, tc.want, yes)
		})
	}

	for name, tc := range map[string]struct {
		change func(*identity.User)
		want   bool
	}{
		"no status":           {func(u *identity.User) { u.Status = "" }, true},
		"active, in capitals": {func(u *identity.User) { u.Status = "ACTIVE" }, true},
		"invited":             {func(u *identity.User) { u.Status = identity.StatusInvited }, false},
		"switched off":        {func(u *identity.User) { u.Status = identity.StatusDeactivated }, false},
		"suspended":           {func(u *identity.User) { u.Status = "suspended" }, false},
		"waits for a consent": {func(u *identity.User) { u.Status = identity.StatusPendingParentalConsent }, false},
		"is to be deleted":    {func(u *identity.User) { u.Status = identity.StatusPendingDeletion }, false},
		"anonymous":           {func(u *identity.User) { u.IsAnonymous = true }, false},
		"non-human":           {func(u *identity.User) { u.Kind = identity.UserKindNonHuman }, false},
		"merged":              {func(u *identity.User) { u.MergedIntoUserID = "sam" }, false},
	} {
		t.Run("either is "+name, func(t *testing.T) {
			t.Parallel()
			yes, err := authorized(guardAges, person("pat", 40, tc.change), person("robin", 9, nil), guardNow)
			require.NoError(t, err)
			assert.Equal(t, tc.want, yes, "the guardian")
			yes, err = authorized(guardAges, person("pat", 40, nil), person("robin", 9, tc.change), guardNow)
			require.NoError(t, err)
			assert.Equal(t, tc.want, yes, "the child")
		})
	}

	yes, err := authorized(AgeRules{Bands: true}, person("pat", 40, nil), person("robin", 9, nil), guardNow)
	guardFault(t, err)
	assert.False(t, yes)
}

func TestManages(t *testing.T) {
	t.Parallel()
	b := newGuardBench(t)
	pat, sam := b.adult("pat"), b.adult("sam")
	robin, grown := b.account("robin", 9, identity.StatusActive), b.account("alex", 18, identity.StatusActive)
	deleted := b.account("jo", 9, identity.StatusActive)
	for _, child := range []string{robin, grown, deleted} {
		b.tie(pat, child)
	}
	b.gone(deleted)
	for name, tc := range map[string]struct {
		guardian, child string
		want            bool
	}{
		"a guardian":              {pat, robin, true},
		"another person":          {sam, robin, false},
		"the child of a guardian": {robin, pat, false},
		"a grown child":           {pat, grown, false},
		"a child that is gone":    {pat, deleted, false},
		"no child named":          {pat, "", false},
		"nobody named":            {"", robin, false},
	} {
		manages, err := b.Manages(b.ctx, tc.guardian, tc.child)
		require.NoError(t, err, name)
		assert.Equal(t, tc.want, manages, name)
	}
	b.settings.fails = errGuard
	manages, err := b.Manages(b.ctx, pat, robin)
	guardFault(t, err)
	assert.False(t, manages)
}

func TestManaged(t *testing.T) {
	t.Parallel()
	b := newGuardBench(t)
	pat := b.adult("pat")
	robin, unknown := b.account("robin", 9, identity.StatusActive), b.account("jo", guardUnknown, identity.StatusActive)
	teenager := b.account("alex", 18, identity.StatusActive, func(u *identity.User) { *u.DateOfBirthMs += guardDay })
	b.name(teenager, identity.KindEmail, "alex@acme.example")
	b.consent(pat, teenager)
	b.tie(pat, robin)
	b.tie(pat, unknown)
	managed := func(userID string) bool {
		t.Helper()
		is, err := b.Managed(b.ctx, userID)
		require.NoError(t, err)
		return is
	}

	assert.True(t, managed(robin))
	assert.True(t, managed(teenager), "their own address changes nothing, on the day before their birthday")
	assert.True(t, managed(unknown), "nobody knows how old they are")
	assert.False(t, managed(pat), "who has no guardian")
	assert.False(t, managed("nobody"))
	b.clock.Store(guardNow + guardDay)
	assert.False(t, managed(teenager), "it ends by itself on the day")

	b.settings.rules = AgeRules{}
	assert.True(t, managed(teenager), "nobody is known to be an adult where ages are not told apart")
	b.settings.fails = errGuard
	is, err := b.Managed(b.ctx, robin)
	guardFault(t, err)
	assert.False(t, is)
}

func TestManagedAmong(t *testing.T) {
	t.Parallel()
	b := newGuardBench(t)
	pat := b.adult("pat")
	robin, grown := b.account("robin", 9, identity.StatusActive), b.account("alex", 18, identity.StatusActive)
	unknown := b.account("jo", guardUnknown, identity.StatusActive)
	for _, child := range []string{robin, grown, unknown} {
		b.tie(pat, child)
	}
	all := []string{robin, grown, unknown, pat, robin, "nobody"}
	for name, tc := range map[string]struct {
		ids  []string
		want map[string]bool
	}{
		"some of each":         {all, map[string]bool{robin: true, unknown: true}},
		"none with a guardian": {[]string{pat, "nobody"}, map[string]bool{}},
		"nobody asked for":     {nil, map[string]bool{}},
	} {
		managed, err := b.ManagedAmong(b.ctx, tc.ids...)
		require.NoError(t, err, name)
		assert.Equal(t, tc.want, managed, name)
	}
	b.settings.fails = errGuard
	managed, err := b.ManagedAmong(b.ctx, all...)
	guardFault(t, err)
	assert.ErrorIs(t, err, errGuard)
	assert.Empty(t, managed)
}

func TestHasGuardian(t *testing.T) {
	t.Parallel()
	b := newGuardBench(t)
	pat, sam := b.adult("pat"), b.adult("sam")
	one, two := b.account("robin", 9, identity.StatusActive), b.account("alex", 9, identity.StatusActive)
	grown := b.account("jo", 30, identity.StatusActive)
	b.tie(pat, one)
	b.tie(pat, two)
	b.tie(sam, two)
	b.tie(pat, grown)
	for userID, want := range map[string]bool{one: true, two: true, grown: true, pat: false, "nobody": false} {
		has, err := b.HasGuardian(b.ctx, userID)
		require.NoError(t, err)
		assert.Equal(t, want, has, userID)
	}
	over, cancel := context.WithCancel(b.ctx)
	cancel()
	has, err := b.HasGuardian(over, one)
	guardFault(t, err)
	assert.False(t, has)
}

func TestInCare(t *testing.T) {
	t.Parallel()
	b := newGuardBench(t)
	for years, want := range map[int]bool{9: true, 15: true, 18: false, 40: false, guardUnknown: true} {
		child := b.account("child-"+strconv.Itoa(years), years, identity.StatusActive)
		cares, err := b.inCare(b.ctx, child)
		require.NoError(t, err)
		assert.Equal(t, want, cares, "at %d", years)
	}
	cares, err := b.inCare(b.ctx, "nobody")
	require.NoError(t, err)
	assert.False(t, cares)

	b.settings.fails = errGuard
	cares, err = b.inCare(b.ctx, b.id("child-9"))
	guardFault(t, err)
	assert.ErrorIs(t, err, errGuard)
	assert.False(t, cares)
}
