//go:build e2e || load

package ways

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
)

// directoryDialects are both ways a directory writes. Whatever it does is tested in each.
var directoryDialects = []Dialect{Entra, Okta}

// directoryPlace is the place of whoever is in a company by an address, or nil. A directory's people have accounts that
// nobody in a World made, so there is no Person to look for.
func directoryPlace(admin *Visit, address string) *pb.TenantMembership {
	admin.w.T.Helper()
	members := Do(admin.w, admin.ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: admin.Company.ID}).GetMembers()
	i := slices.IndexFunc(members, func(m *pb.TenantMembership) bool { return m.GetThrough() == address })
	if i < 0 {
		return nil
	}
	return members[i]
}

// directoryInes is somebody new to every company.
func directoryInes() Listed {
	return Listed{ExternalID: "hr-1", Address: "ines@acme.example", Name: "Ines Maria Ferreira", Active: true}
}

// directoryCall is one call a directory made.
type directoryCall struct {
	method, path, filter, body string
	header                     http.Header
}

// directoryService stands for the service where a test says what a directory is answered. It answers one after another,
// and the last from then on.
type directoryService struct {
	answers []Answered
	calls   []directoryCall
}

func (s *directoryService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "the body cannot be read", http.StatusBadRequest)
		return
	}
	s.calls = append(s.calls, directoryCall{r.Method, r.URL.Path, r.URL.Query().Get("filter"), string(body), r.Header.Clone()})
	answer := companyNext(&s.answers)
	w.WriteHeader(answer.Status)
	_, _ = w.Write(answer.Body) // Whoever called has gone where it cannot be written, and says so.
}

// directoryPath is where the stand-in's directory sends to.
const directoryPath = "/scim/v2/tenants/t-1"

// directoryStandIn is the directory of a company whose service is a stand-in.
func directoryStandIn(t *testing.T, writes Dialect, answers ...Answered) (*directoryService, *Directory) {
	t.Helper()
	w := worldOf(t, 0, nil)
	s := &directoryService{answers: answers}
	w.nodes = append(w.nodes, worldNode(t, w, s))
	return s, &Directory{
		w: w, Company: &Company{w: w, ID: "t-1", Name: "Acme"}, Writes: writes,
		URL: "https://auth.harbour.example" + directoryPath, Token: "directory-token-1",
		ids: map[string]string{}, sentAs: map[string]string{},
	}
}

// directorySays is an answer with a body.
func directorySays(status int, body string) Answered {
	return Answered{Status: status, Body: []byte(body)}
}

// The answers to somebody looked up, and Ines as the service has them.
const (
	directoryNobody = `{"totalResults": 0, "Resources": []}`
	directoryTheirs = `{"id": "s-1", "externalId": "hr-1", "userName": "ines@acme.example", "active": true,
		"name": {"givenName": "Ines Maria", "familyName": "Ferreira"}, "emails": [{"value": "ines@acme.example"}]}`
	directoryFindsThem = `{"totalResults": 1, "Resources": [` + directoryTheirs + `]}`
)

func TestADirectoryGetsATokenOfTheCompany(t *testing.T) {
	t.Parallel()
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	for _, writes := range directoryDialects {
		t.Run("a first and a second one, for "+string(writes), func(t *testing.T) {
			companyIn(t, w)
			first := acme.Admin().ConnectDirectory(writes)
			assert.Same(t, acme, first.Company)
			assert.Equal(t, writes, first.Writes)
			assert.Contains(t, first.URL, acme.ID)
			assert.True(t, strings.HasPrefix(first.URL, "https://"), first.URL)

			second := acme.Admin().ConnectDirectory(writes)
			assert.Equal(t, first.URL, second.URL)
			assert.NotEqual(t, first.Token, second.Token)
			assert.Equal(t, http.StatusOK, first.Calls(http.MethodGet, scimUsers, "").Status, "until the new one is put in")
			w.Pass(Day)
			assert.Equal(t, http.StatusUnauthorized, first.Calls(http.MethodGet, scimUsers, "").Status)
			assert.Equal(t, http.StatusOK, second.Calls(http.MethodGet, scimUsers, "").Status)
		})
	}
	t.Run("a company without a domain", func(t *testing.T) {
		companyIn(t, w)
		beta := w.Company("Beta", w.Person("carol@example.com"))
		d := beta.Admin().ConnectDirectory(Okta)
		assert.Contains(t, d.URL, beta.ID)
	})
	t.Run("a directory that writes as none does", func(t *testing.T) {
		companyIn(t, w)
		admin := acme.Admin()
		companyFails(t, w, `no directory writes as "paper"`, func() { admin.ConnectDirectory("paper") })
	})
	for name, c := range map[string]struct {
		token string
		shown *pb.Directory
		want  string
	}{
		"no token":            {"", nil, "the directory of Acme was given no token"},
		"no directory":        {"directory-token-1", nil, "the directory of Acme has a token, and its admin is not told where it sends to"},
		"that there is none":  {"directory-token-1", &pb.Directory{ScimUrl: "https://auth.harbour.example/scim"}, "its admin is not told where it sends to"},
		"no address to paste": {"directory-token-1", &pb.Directory{Set: true}, "its admin is not told where it sends to"},
	} {
		t.Run("a service that answers "+name, func(t *testing.T) {
			t.Parallel()
			s, visit := companyStandIn(t)
			s.token, s.shown = c.token, c.shown
			companyFails(t, visit.w, c.want, func() { visit.ConnectDirectory(Okta) })
		})
	}
}

func TestADirectoryTestsItsConnection(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		writes  Dialect
		answers []Answered
		want    string
	}{
		"Entra finds somebody nobody is": {
			Entra, []Answered{directorySays(200, directoryFindsThem)}, "the directory of Acme looked for somebody nobody is, and found one",
		},
		"Entra is refused": {
			Entra, []Answered{directorySays(401, `{"detail": "The token is missing."}`)}, "and was answered 401, The token is missing.",
		},
		"Okta is not told what the service can do": {
			Okta, []Answered{directorySays(404, "")}, "the directory of Acme read /ServiceProviderConfig and was answered 404",
		},
		"Okta cannot list anybody": {
			Okta, []Answered{directorySays(200, "{}"), directorySays(500, "")}, "read /Users?count=100&startIndex=1 and was answered 500",
		},
		"Okta cannot read the list": {
			Okta, []Answered{directorySays(200, "{}"), directorySays(200, "<html>")}, "the directory of Acme cannot read the answer to /Users?",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, d := directoryStandIn(t, c.writes, c.answers...)
			companyFails(t, d.w, c.want, d.connects)
		})
	}
	t.Run("both ask what they really ask", func(t *testing.T) {
		t.Parallel()
		s, d := directoryStandIn(t, Entra, directorySays(200, directoryNobody))
		d.connects()
		require.Len(t, s.calls, 1)
		assert.Equal(t, directoryPath+"/Users", s.calls[0].path)
		assert.Regexp(t, `^userName eq "[0-9a-f]{32}"$`, s.calls[0].filter)

		s, d = directoryStandIn(t, Okta, directorySays(200, directoryNobody))
		d.connects()
		require.Len(t, s.calls, 2)
		assert.Equal(t, directoryPath+"/ServiceProviderConfig", s.calls[0].path)
		assert.Equal(t, directoryPath+"/Users", s.calls[1].path)
	})
}

func TestSendsCreatesThenReplaces(t *testing.T) {
	t.Parallel()
	for _, writes := range directoryDialects {
		t.Run(string(writes), func(t *testing.T) {
			t.Parallel()
			w := New(t)
			acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
			d := acme.Admin().ConnectDirectory(writes)
			ines := directoryInes()

			d.Sends(ines)
			place := directoryPlace(acme.Admin(), "ines@acme.example")
			require.NotNil(t, place)
			assert.Equal(t, identity.RoleMember, place.GetRole())
			assert.Equal(t, pb.AccountKind_ACCOUNT_KIND_MANAGED, place.GetAccountKind())
			id := d.idOf("INES@acme.example")

			d.Sends(ines)
			assert.Equal(t, id, d.idOf(ines.Address), "the same again is nobody new")

			ines.Name, ines.Groups = "Ines Duarte", []string{"Sales"}
			d.Sends(ines)
			assert.Equal(t, "Duarte", d.looksUp("userName", ines.Address).Name.Family)

			ines.Address = "ines.duarte@acme.example"
			d.Sends(ines)
			assert.Equal(t, id, d.idOf(ines.Address))
			assert.Nil(t, d.looksUp("userName", "ines@acme.example"))
			moved := directoryPlace(acme.Admin(), ines.Address)
			require.NotNil(t, moved)
			assert.Equal(t, place.GetUserId(), moved.GetUserId())

			require.Equal(t, http.StatusNoContent, d.Drops(true, ines.Address).Status)
			assert.Nil(t, directoryPlace(acme.Admin(), ines.Address))
			d.Sends(ines)
			assert.NotEqual(t, id, d.idOf(ines.Address))
			assert.NotNil(t, directoryPlace(acme.Admin(), ines.Address))

			d.Sends(
				Listed{ExternalID: "hr-2", Address: "omar@acme.example", Name: "Omar Haddad", Active: true},
				Listed{ExternalID: "hr-3", Address: "evan@acme.example", Name: "Evan Lee"},
			)
			assert.NotNil(t, directoryPlace(acme.Admin(), "omar@acme.example"))
			assert.Nil(t, directoryPlace(acme.Admin(), "evan@acme.example"), "the directory has them, and they are not in yet")
		})
	}
	for name, who := range map[string]Listed{
		"no id of the directory's": {Address: "ines@acme.example"},
		"no address":               {ExternalID: "hr-1"},
	} {
		t.Run("somebody with "+name, func(t *testing.T) {
			t.Parallel()
			s, d := directoryStandIn(t, Okta, directorySays(200, directoryNobody))
			companyFails(t, d.w, "a directory has an id of its own and an address for everybody", func() { d.Sends(who) })
			assert.Empty(t, s.calls)
		})
	}
}

func TestSendsWantsTheSameOneBack(t *testing.T) {
	t.Parallel()
	const refused = `{"detail": "Somebody in your directory already has this address."}`
	inesNow := directoryInes()
	inesNow.Name = "Ines Duarte"
	for name, c := range map[string]struct {
		writes  Dialect
		who     Listed
		answers []Answered
		want    string
	}{
		"a page that does not count": {
			Okta, directoryInes(), []Answered{directorySays(200, `{"Resources": []}`)},
			`looked for userName eq "ines@acme.example", and the answer does not say how many there are`,
		},
		"a page that counts wrong": {
			Entra, directoryInes(), []Answered{directorySays(200, `{"totalResults": 1, "Resources": []}`)},
			`looked for externalId eq "hr-1", and the answer does not say how many there are`,
		},
		"two people with one id": {
			Entra, directoryInes(),
			[]Answered{directorySays(200, `{"totalResults": 2, "Resources": [`+directoryTheirs+`, `+directoryTheirs+`]}`)},
			"and found 2 people",
		},
		"a new one is refused": {
			Okta, directoryInes(), []Answered{directorySays(200, directoryNobody), directorySays(409, refused)},
			"sent ines@acme.example and was answered 409, Somebody in your directory already has this address., where it must be 201",
		},
		"a new one is no new one": {
			Entra, directoryInes(), []Answered{directorySays(200, directoryNobody), directorySays(200, directoryTheirs)},
			"sent ines@acme.example and was answered 200, where it must be 201",
		},
		"a change without a body": {
			Entra, inesNow, []Answered{directorySays(200, directoryFindsThem), directorySays(204, "")},
			"sent ines@acme.example and was answered 204, where it must be 200",
		},
		"a page of a proxy": {
			Okta, directoryInes(), []Answered{directorySays(200, directoryNobody), directorySays(201, "<html>")},
			"sent ines@acme.example and cannot read the answer",
		},
		"another person": {
			Okta, directoryInes(),
			[]Answered{directorySays(200, directoryNobody), directorySays(201, strings.ReplaceAll(directoryTheirs, "hr-1", "hr-2"))},
			`sent ines@acme.example, and another person came back: the directory's id is "hr-2"`,
		},
		"another id than before": {
			Okta, directoryInes(),
			[]Answered{directorySays(200, directoryFindsThem), directorySays(200, strings.ReplaceAll(directoryTheirs, "s-1", "s-2"))},
			"changed ines@acme.example, and their id changed too",
		},
		"a change that was not made": {
			Entra, inesNow, []Answered{directorySays(200, directoryFindsThem), directorySays(200, directoryTheirs)},
			`another person came back: the name is "Ines Maria Ferreira"`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, d := directoryStandIn(t, c.writes, c.answers...)
			companyFails(t, d.w, c.want, func() { d.Sends(c.who) })
			assert.Empty(t, d.ids, "nobody was taken note of")
		})
	}
}

func TestEachDirectoryWritesItsOwnWay(t *testing.T) {
	t.Parallel()
	written := func(t *testing.T, body string) inSCIM {
		t.Helper()
		var is inSCIM
		require.NoError(t, json.Unmarshal([]byte(body), &is), body)
		return is
	}
	t.Run("Entra", func(t *testing.T) {
		t.Parallel()
		s, d := directoryStandIn(t, Entra,
			directorySays(200, directoryNobody), directorySays(201, directoryTheirs), directorySays(200, directoryFindsThem),
			directorySays(200, directoryFindsThem), directorySays(200, strings.ReplaceAll(directoryTheirs, `"active": true`, `"active": false`)))
		ines := directoryInes()
		d.Sends(ines)
		d.Sends(ines)
		ines.Active = false
		d.Sends(ines)

		require.Len(t, s.calls, 5, "somebody who is as they were is looked up, and not sent")
		for _, i := range []int{0, 2, 3} {
			assert.Equal(t, http.MethodGet, s.calls[i].method)
			assert.Equal(t, `externalId eq "hr-1"`, s.calls[i].filter)
		}
		assert.Equal(t, http.MethodPost, s.calls[1].method)
		assert.Equal(t, directoryPath+"/Users", s.calls[1].path)
		assert.Equal(t, []any{scimUser, scimEnterprise}, written(t, s.calls[1].body)["schemas"])
		assert.Equal(t, http.MethodPatch, s.calls[4].method)
		assert.Equal(t, directoryPath+"/Users/s-1", s.calls[4].path)
		assert.JSONEq(t, `{"schemas": ["`+scimPatch+`"], "Operations": [{"op": "Replace", "path": "active", "value": "False"}]}`, s.calls[4].body)
	})
	t.Run("Okta", func(t *testing.T) {
		t.Parallel()
		renamed := strings.ReplaceAll(directoryTheirs, "ines@acme.example", "ines.f@acme.example")
		s, d := directoryStandIn(t, Okta,
			directorySays(200, directoryNobody), directorySays(201, directoryTheirs), directorySays(200, directoryFindsThem), directorySays(200, renamed))
		ines := directoryInes()
		d.Sends(ines)
		ines.Address = "ines.f@acme.example"
		d.Sends(ines)

		require.Len(t, s.calls, 4)
		assert.Equal(t, `userName eq "ines@acme.example"`, s.calls[2].filter, "as they were last sent")
		assert.Equal(t, http.MethodPut, s.calls[3].method)
		assert.Equal(t, directoryPath+"/Users/s-1", s.calls[3].path)
		sent := written(t, s.calls[3].body)
		assert.Equal(t, "s-1", sent["id"])
		assert.Equal(t, "ines.f@acme.example", sent["userName"])
		assert.Equal(t, true, sent["active"])
		assert.Equal(t, "s-1", d.idOf("Ines.F@acme.example"))
	})
}

func TestDropsSwitchesPeopleOff(t *testing.T) {
	t.Parallel()
	for _, writes := range directoryDialects {
		t.Run(string(writes), func(t *testing.T) {
			t.Parallel()
			w := New(t)
			acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
			d := acme.Admin().ConnectDirectory(writes)
			ines := directoryInes()
			omar := Listed{ExternalID: "hr-2", Address: "omar@acme.example", Name: "Omar Haddad", Active: true}
			d.Sends(ines, omar)

			assert.Equal(t, http.StatusOK, d.Drops(false, ines.Address, omar.Address).Status)
			for _, who := range []Listed{ines, omar} {
				assert.False(t, d.looksUp("userName", who.Address).Active)
				assert.Equal(t, identity.PlaceSuspended, directoryPlace(acme.Admin(), who.Address).GetStatus())
			}
			d.Sends(ines)
			assert.Equal(t, identity.PlaceActive, directoryPlace(acme.Admin(), ines.Address).GetStatus())

			// Another directory of the same company finds the ids it was never told.
			again := acme.Admin().ConnectDirectory(writes)
			assert.Equal(t, http.StatusNoContent, again.Drops(true, ines.Address).Status)
			assert.Nil(t, d.looksUp("userName", ines.Address))
			assert.Nil(t, directoryPlace(acme.Admin(), ines.Address))
			assert.Equal(t, http.StatusNotFound, d.Drops(true, ines.Address).Status, "they are out already")

			for _, deleted := range []bool{false, true} {
				answered := d.Drops(deleted, "nobody@acme.example")
				assert.Equal(t, http.StatusNotFound, answered.Status)
				assert.NotEmpty(t, answered.Says)
			}
			companyFails(t, w, "the directory of Acme took nobody@acme.example out and was answered 404", func() {
				d.Drops(true, "nobody@acme.example", omar.Address)
			})
			assert.Nil(t, directoryPlace(acme.Admin(), omar.Address), "one that is refused does not stop the others")
		})
	}
	t.Run("nobody at all", func(t *testing.T) {
		t.Parallel()
		s, d := directoryStandIn(t, Okta, directorySays(204, ""))
		assert.Equal(t, Answered{}, d.Drops(true))
		assert.Empty(t, s.calls)
	})
	t.Run("in the words of each", func(t *testing.T) {
		t.Parallel()
		for writes, operation := range map[Dialect]string{
			Entra: `{"op": "Replace", "path": "active", "value": "False"}`,
			Okta:  `{"op": "replace", "value": {"active": false}}`,
		} {
			s, d := directoryStandIn(t, writes, directorySays(200, directoryTheirs))
			d.keeps(directoryInes(), "s-1")
			d.Drops(false, "ines@acme.example")
			require.Len(t, s.calls, 1)
			assert.Equal(t, http.MethodPatch, s.calls[0].method)
			assert.Equal(t, directoryPath+"/Users/s-1", s.calls[0].path)
			assert.JSONEq(t, `{"schemas": ["`+scimPatch+`"], "Operations": [`+operation+`]}`, s.calls[0].body)
		}
	})
}

func TestCallsReturnsWhateverCameBack(t *testing.T) {
	t.Parallel()
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	d := acme.Admin().ConnectDirectory(Okta)
	d.Sends(directoryInes())

	found := d.Calls(http.MethodGet, scimUsers+"/"+d.idOf("ines@acme.example"), "")
	assert.Equal(t, http.StatusOK, found.Status)
	assert.Empty(t, found.Says)
	assert.Contains(t, string(found.Body), "ines@acme.example")

	missing := d.Calls(http.MethodGet, scimUsers+"/nobody", "")
	assert.Equal(t, http.StatusNotFound, missing.Status)
	assert.NotEmpty(t, missing.Says)

	unread := d.Calls(http.MethodPost, scimUsers, "{")
	assert.Equal(t, http.StatusBadRequest, unread.Status)
	assert.Equal(t, "malformed JSON body", unread.Says)

	d.Token = ""
	closed := d.Calls(http.MethodGet, scimUsers, "")
	assert.Equal(t, http.StatusUnauthorized, closed.Status)
	assert.NotContains(t, string(closed.Body), "ines@acme.example")
}

func TestACallIsSentAsItIs(t *testing.T) {
	t.Parallel()
	s, d := directoryStandIn(t, Okta, directorySays(http.StatusTeapot, "<html>"), directorySays(500, `{"detail": "Not now."}`))
	answered := d.Calls(http.MethodPost, "/Users?a=b", "{not JSON")
	assert.Equal(t, http.StatusTeapot, answered.Status)
	assert.Empty(t, answered.Says)
	assert.Equal(t, "<html>", string(answered.Body))
	require.Len(t, s.calls, 1)
	assert.Equal(t, directoryPath+"/Users", s.calls[0].path)
	assert.Equal(t, "{not JSON", s.calls[0].body)
	assert.Equal(t, "Bearer directory-token-1", s.calls[0].header.Get("Authorization"))
	assert.Equal(t, scimContent, s.calls[0].header.Get("Content-Type"))
	assert.Equal(t, scimContent, s.calls[0].header.Get("Accept"))

	d.Token = ""
	assert.Equal(t, "500, Not now.", d.Calls(http.MethodDelete, "/Users/s-1", "").inShort())
	assert.Empty(t, s.calls[1].header.Get("Authorization"))
	assert.Empty(t, s.calls[1].header.Get("Content-Type"))

	d.URL = "https://auth.harbour.example:port"
	answered = d.Calls(http.MethodGet, scimUsers, "")
	assert.Zero(t, answered.Status)
	assert.NotEmpty(t, answered.Says)

	d.URL = "https://auth.harbour.example"
	d.w.nodes[0].http.Close()
	answered = d.Calls(http.MethodGet, scimUsers, "")
	assert.Zero(t, answered.Status, "nobody answered")
	assert.NotEmpty(t, answered.Says)
}

func TestANameHasTwoHalves(t *testing.T) {
	t.Parallel()
	for name, want := range map[string][2]string{
		"Ines Ferreira": {"Ines", "Ferreira"}, "Ines Maria Ferreira": {"Ines Maria", "Ferreira"},
		"  Ines   Ferreira ": {"Ines", "Ferreira"}, "Ines": {"Ines", ""}, "": {"", ""}, " ": {"", ""},
	} {
		given, family := halves(name)
		assert.Equal(t, want, [2]string{given, family}, strconv.Quote(name))
	}
}

func TestEntraSendsOnlyWhatDiffers(t *testing.T) {
	t.Parallel()
	const work = `emails[type eq "work"].value`
	var ines scimEntry
	require.NoError(t, json.Unmarshal([]byte(directoryTheirs), &ines))
	for name, c := range map[string]struct {
		change func(who *Listed)
		want   []inSCIM
	}{
		"nothing":            {func(*Listed) {}, nil},
		"a group":            {func(who *Listed) { who.Groups = []string{"Sales"} }, nil},
		"no name any more":   {func(who *Listed) { who.Name = "" }, nil},
		"spaces in the name": {func(who *Listed) { who.Name = "Ines  Maria Ferreira" }, nil},
		"an address": {
			func(who *Listed) { who.Address = "ines.f@acme.example" },
			[]inSCIM{replaces(work, "ines.f@acme.example"), replaces("userName", "ines.f@acme.example")},
		},
		"a name": {
			func(who *Listed) { who.Name = "Ines Duarte" },
			[]inSCIM{
				replaces("name.familyName", "Duarte"), replaces("name.givenName", "Ines"),
				replaces("name.formatted", "Ines Duarte"), replaces("displayName", "Ines Duarte"),
			},
		},
		"one name alone": {
			func(who *Listed) { who.Name = "Ines" },
			[]inSCIM{
				{"op": "Remove", "path": "name.familyName"}, replaces("name.givenName", "Ines"),
				replaces("name.formatted", "Ines"), replaces("displayName", "Ines"),
			},
		},
		"off": {func(who *Listed) { who.Active = false }, []inSCIM{replaces("active", "False")}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			who := directoryInes()
			c.change(&who)
			assert.Equal(t, c.want, changesTo(ines, who))
		})
	}
	off := ines
	off.Active = false
	assert.Equal(t, []inSCIM{replaces("active", "True")}, changesTo(off, directoryInes()))
	assert.Equal(t, inSCIM{"op": "Replace", "path": "active", "value": "True"}, replaces("active", inWord(true)))
}

func TestTheWholeOfSomebody(t *testing.T) {
	t.Parallel()
	ines := directoryInes()
	ines.Groups = []string{"Sales", "Lisbon"}
	d := &Directory{Writes: Entra}
	first := d.whole(ines, "")
	assert.Equal(t, "ines@acme.example", first["userName"])
	assert.Equal(t, "hr-1", first["externalId"])
	assert.Equal(t, true, first["active"])
	assert.Equal(t, inSCIM{"givenName": "Ines Maria", "familyName": "Ferreira", "formatted": "Ines Maria Ferreira"}, first["name"])
	assert.Equal(t, []inSCIM{{"primary": true, "type": "work", "value": "ines@acme.example"}}, first["emails"])
	assert.Equal(t, []inSCIM{{"display": "Sales"}, {"display": "Lisbon"}}, first["groups"])
	assert.NotContains(t, first, "id")

	d.Writes = Okta
	assert.NotContains(t, d.whole(ines, ""), "id", "somebody new has none")
	assert.NotContains(t, d.whole(ines, ""), "meta")
	again := d.whole(ines, "s-1")
	assert.Equal(t, "s-1", again["id"])
	assert.Equal(t, []string{scimUser}, again["schemas"])
	assert.Equal(t, inSCIM{"givenName": "Ines Maria", "familyName": "Ferreira"}, again["name"])
}

func TestWhoCameBackIsWhoWasSent(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		change func(back *scimEntry, who *Listed)
		want   string
	}{
		"the same":            {func(*scimEntry, *Listed) {}, ""},
		"in capitals":         {func(back *scimEntry, _ *Listed) { back.UserName = "Ines@Acme.example" }, ""},
		"no id":               {func(back *scimEntry, _ *Listed) { back.ID = "" }, "they have no id"},
		"another external id": {func(back *scimEntry, _ *Listed) { back.ExternalID = "" }, `the directory's id is ""`},
		"another address": {
			func(back *scimEntry, _ *Listed) { back.UserName = "omar@acme.example" }, `the user name is "omar@acme.example"`,
		},
		"an address kept out of sight": {func(back *scimEntry, _ *Listed) { back.UserName, back.Emails = "hr-1", nil }, ""},
		"an address half out of sight": {func(back *scimEntry, _ *Listed) { back.UserName = "hr-1" }, `the user name is "hr-1"`},
		"another given name":           {func(back *scimEntry, _ *Listed) { back.Name.Given = "Ana" }, `the name is "Ana Ferreira"`},
		"another family name":          {func(back *scimEntry, _ *Listed) { back.Name.Family = "Duarte" }, `the name is "Ines Maria Duarte"`},
		"a name that was not sent":     {func(_ *scimEntry, who *Listed) { who.Name = "" }, ""},
		"a family name not sent":       {func(back *scimEntry, who *Listed) { who.Name, back.Name.Given = "Ines", "Ines" }, ""},
		"switched off":                 {func(back *scimEntry, _ *Listed) { back.Active = false }, "active is false"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var back scimEntry
			require.NoError(t, json.Unmarshal([]byte(directoryTheirs), &back))
			who := directoryInes()
			c.change(&back, &who)
			assert.Equal(t, c.want, unlikeSent(back, who))
		})
	}
}

func TestAnAnswerInShort(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "404, There is nobody with that id.", Answered{Status: 404, Says: "There is nobody with that id."}.inShort())
	assert.Equal(t, "204", Answered{Status: 204}.inShort())
	assert.Equal(t, "0, no answer came", Answered{Says: "no answer came"}.inShort())
}

func TestAnIDIsFoundOrMadeUp(t *testing.T) {
	t.Parallel()
	s, d := directoryStandIn(t, Okta, directorySays(200, directoryFindsThem), directorySays(200, directoryNobody))
	assert.Equal(t, "s-1", d.idOf("ines@acme.example"))
	first, second := d.idOf("nobody@acme.example"), d.idOf("nobody@acme.example")
	assert.NotEqual(t, first, second)
	assert.Len(t, s.calls, 3)
	d.keeps(Listed{ExternalID: "hr-2", Address: "Omar@acme.example"}, "s-2")
	assert.Equal(t, "s-2", d.idOf("omar@ACME.example"))
	assert.Len(t, s.calls, 3, "whoever was sent is not looked up")
}

func TestADirectorySendsManyAtOnce(t *testing.T) {
	t.Parallel()
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	d := acme.Admin().ConnectDirectory(Entra)
	const people = 8
	AtOnce(w, people, func(i int) struct{} {
		number := strconv.Itoa(i)
		d.Sends(Listed{ExternalID: "hr-" + number, Address: "new" + number + "@acme.example", Name: "New Joiner", Active: true})
		return struct{}{}
	})
	w.Pass(time.Second)
	assert.Len(t, d.ids, people)
	members := Do(w, acme.Admin().ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: acme.ID}).GetMembers()
	assert.Len(t, members, people+1)
}
