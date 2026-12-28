//go:build e2e || load

package ways

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
)

// Directory is a company's directory that speaks SCIM, such as the one its IT keeps people in. It calls the service
// with the company's token, as a real one does, and repeats and reorders calls when a journey says so.
type Directory struct {
	w       *World
	Company *Company
	Writes  Dialect
	URL     string
	Token   string

	// mu guards what follows.
	mu sync.Mutex
	// ids are what the service answered for each address it was sent. An address is in lower case here.
	ids map[string]string
	// sentAs is the address each person was last sent with, by the directory's own id.
	sentAs map[string]string
}

// Dialect is how a directory writes SCIM. The standard leaves room, and the two that most companies have fill it
// differently: in how they look somebody up, and in how they change them and switch them off.
type Dialect string

// The two dialects.
const (
	Entra Dialect = "entra"
	Okta  Dialect = "okta"
)

// Listed is somebody as the directory has them.
type Listed struct {
	// ExternalID is the directory's own id, which stays when the address changes.
	ExternalID string
	Address    string
	Name       string
	Active     bool
	// Groups are sent with the person, and change nothing: who is in a group is said of the group.
	Groups []string
}

// Answered is what the service said to one call of the directory.
type Answered struct {
	// Status is 0 where no answer came.
	Status int
	// Says is the sentence of an error, which the directory shows its admin, or why no answer came.
	Says string
	Body []byte
}

// What SCIM calls the kinds of what is sent, and how it is marked.
const (
	scimUser       = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimEnterprise = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
	scimPatch      = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	scimContent    = "application/scim+json"
	scimUsers      = "/Users"
)

// inSCIM is an object of a SCIM body.
type inSCIM = map[string]any

// ConnectDirectory gives the company's directory a token, and connects one that writes as writes says. A journey about
// directories runs once for each. Only an owner can, with a recent proof.
func (v *Visit) ConnectDirectory(writes Dialect) *Directory {
	v.w.T.Helper()
	token := Do(v.w, v.RotateDirectoryToken, &pb.RotateDirectoryTokenRequest{TenantId: v.Company.ID}).GetToken()
	if token == "" {
		v.w.T.Fatalf("the directory of %s was given no token", v.Company.Name)
	}
	v.w.secret("the token of a directory", token)
	shown := Do(v.w, v.GetDirectory, &pb.GetDirectoryRequest{TenantId: v.Company.ID}).GetDirectory()
	if !shown.GetSet() || shown.GetScimUrl() == "" {
		v.w.T.Fatalf("the directory of %s has a token, and its admin is not told where it sends to: %s", v.Company.Name, inWords(shown))
	}
	d := &Directory{
		w: v.w, Company: v.Company, Writes: writes, URL: shown.GetScimUrl(), Token: token,
		ids: map[string]string{}, sentAs: map[string]string{},
	}
	d.connects()
	return d
}

// connects tests the connection as the directory does when an admin sets it up, before it sends anybody.
func (d *Directory) connects() {
	d.w.T.Helper()
	switch d.Writes {
	case Entra:
		if found := d.looksUp("userName", randomHex(16)); found != nil {
			d.w.T.Fatalf("the directory of %s looked for somebody nobody is, and found one", d.Company.Name)
		}
	case Okta:
		d.reads("/ServiceProviderConfig", nil)
		d.reads(scimUsers+"?"+url.Values{"startIndex": {"1"}, "count": {"100"}}.Encode(), &scimPage{})
	default:
		d.w.T.Fatalf("no directory writes as %q", d.Writes)
	}
}

// scimEntry is somebody as the service answers them.
type scimEntry struct {
	ID         string `json:"id"`
	ExternalID string `json:"externalId"`
	UserName   string `json:"userName"`
	Name       struct {
		Given  string `json:"givenName"`
		Family string `json:"familyName"`
	} `json:"name"`
	Emails []struct {
		Value string `json:"value"`
	} `json:"emails"`
	Active bool `json:"active"`
}

// scimPage is a page of people as the service answers it.
type scimPage struct {
	Total     *int        `json:"totalResults"`
	Resources []scimEntry `json:"Resources"`
}

// reads calls for something that is there, and reads it into its shape, or into none where shape is nil.
func (d *Directory) reads(path string, shape any) {
	d.w.T.Helper()
	answered := d.Calls(http.MethodGet, path, "")
	if answered.Status != http.StatusOK {
		d.w.T.Fatalf("the directory of %s read %s and was answered %s", d.Company.Name, path, answered.inShort())
	}
	if shape == nil {
		return
	}
	if err := json.Unmarshal(answered.Body, shape); err != nil {
		d.w.T.Fatalf("the directory of %s cannot read the answer to %s: %v", d.Company.Name, path, err)
	}
}

// inShort is an answer in the words of a failure.
func (a Answered) inShort() string {
	if a.Says == "" {
		return strconv.Itoa(a.Status)
	}
	return strconv.Itoa(a.Status) + ", " + a.Says
}

// looksUp asks for the one person with a value, as a directory does before it sends somebody. It is nil where the
// service has nobody with it.
func (d *Directory) looksUp(attribute, value string) *scimEntry {
	d.w.T.Helper()
	filter := attribute + " eq " + d.w.asJSON(value)
	var found scimPage
	d.reads(scimUsers+"?"+url.Values{"filter": {filter}}.Encode(), &found)
	switch {
	case found.Total == nil || *found.Total != len(found.Resources):
		d.w.T.Fatalf("the directory of %s looked for %s, and the answer does not say how many there are", d.Company.Name, filter)
	case len(found.Resources) > 1:
		d.w.T.Fatalf("the directory of %s looked for %s, and found %d people", d.Company.Name, filter, len(found.Resources))
	case len(found.Resources) == 0:
		return nil
	}
	return &found.Resources[0]
}

// Sends creates or replaces people, as a sync does, one call each. A refusal fails the test.
func (d *Directory) Sends(people ...Listed) {
	d.w.T.Helper()
	for _, who := range people {
		if who.ExternalID == "" || who.Address == "" {
			d.w.T.Fatalf("a directory has an id of its own and an address for everybody, and not for %+v", who)
		}
		found := d.has(who)
		var answered Answered
		want := http.StatusOK
		switch {
		case found == nil:
			want = http.StatusCreated
			answered = d.Calls(http.MethodPost, scimUsers, d.w.asJSON(d.whole(who, "")))
		case d.Writes == Okta:
			answered = d.Calls(http.MethodPut, scimUsers+"/"+found.ID, d.w.asJSON(d.whole(who, found.ID)))
		default:
			changes := changesTo(*found, who)
			if len(changes) == 0 {
				d.keeps(who, found.ID)
				continue // Entra sends nothing of somebody who is as it has them.
			}
			answered = d.Calls(http.MethodPatch, scimUsers+"/"+found.ID, d.w.asJSON(patchInSCIM(changes...)))
		}
		if answered.Status != want {
			d.w.T.Fatalf("the directory of %s sent %s and was answered %s, where it must be %d",
				d.Company.Name, who.Address, answered.inShort(), want)
		}
		var back scimEntry
		if err := json.Unmarshal(answered.Body, &back); err != nil {
			d.w.T.Fatalf("the directory of %s sent %s and cannot read the answer: %v", d.Company.Name, who.Address, err)
		}
		if wrong := unlikeSent(back, who); wrong != "" {
			d.w.T.Fatalf("the directory of %s sent %s, and another person came back: %s", d.Company.Name, who.Address, wrong)
		}
		if found != nil && back.ID != found.ID {
			d.w.T.Fatalf("the directory of %s changed %s, and their id changed too", d.Company.Name, who.Address)
		}
		d.keeps(who, back.ID)
	}
}

// has looks somebody up as the dialect does: by the directory's own id, or by the user name they were last sent with.
func (d *Directory) has(who Listed) *scimEntry {
	d.w.T.Helper()
	if d.Writes == Entra {
		return d.looksUp("externalId", who.ExternalID)
	}
	d.mu.Lock()
	before, sent := d.sentAs[who.ExternalID]
	d.mu.Unlock()
	if !sent {
		before = who.Address
	}
	return d.looksUp("userName", before)
}

// keeps takes note of the id the service gave somebody.
func (d *Directory) keeps(who Listed, id string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ids[strings.ToLower(who.Address)], d.sentAs[who.ExternalID] = id, who.Address
}

// whole is everything the directory has of somebody, as the dialect writes it. id is the service's, and empty for
// somebody new.
func (d *Directory) whole(who Listed, id string) inSCIM {
	given, family := halves(who.Name)
	name := inSCIM{"givenName": given, "familyName": family}
	groups := make([]inSCIM, len(who.Groups))
	for i, group := range who.Groups {
		groups[i] = inSCIM{"display": group}
	}
	body := inSCIM{
		"externalId": who.ExternalID, "userName": who.Address, "active": who.Active, "displayName": who.Name,
		"name":   name,
		"emails": []inSCIM{{"primary": true, "type": "work", "value": who.Address}},
		"groups": groups,
	}
	if d.Writes == Entra {
		name["formatted"] = who.Name
		body["schemas"] = []string{scimUser, scimEnterprise}
		body["meta"] = inSCIM{"resourceType": "User"}
		body["roles"] = []string{}
		return body
	}
	body["schemas"] = []string{scimUser}
	body["locale"] = "en-US"
	if id != "" {
		body["id"], body["meta"] = id, inSCIM{"resourceType": "User"}
	}
	return body
}

// halves are the given and the family name in a name that is written in one. The last word is the family name.
func halves(name string) (given, family string) {
	words := strings.Fields(name)
	if len(words) < 2 {
		return strings.Join(words, " "), ""
	}
	last := len(words) - 1
	return strings.Join(words[:last], " "), words[last]
}

// patchInSCIM is the body of a call that changes some of a person.
func patchInSCIM(operations ...inSCIM) inSCIM {
	return inSCIM{"schemas": []string{scimPatch}, "Operations": operations}
}

// replaces is one change as Entra writes it.
func replaces(path string, value any) inSCIM {
	return inSCIM{"op": "Replace", "path": path, "value": value}
}

// changesTo are the changes Entra sends of somebody: only what differs from what the service has. A name it does not
// have is never sent.
func changesTo(has scimEntry, who Listed) []inSCIM {
	var changes []inSCIM
	if has.UserName != who.Address {
		changes = append(changes, replaces(`emails[type eq "work"].value`, who.Address), replaces("userName", who.Address))
	}
	given, family := halves(who.Name)
	if who.Name != "" && (has.Name.Given != given || has.Name.Family != family) {
		if family == "" {
			changes = append(changes, inSCIM{"op": "Remove", "path": "name.familyName"})
		} else {
			changes = append(changes, replaces("name.familyName", family))
		}
		changes = append(changes,
			replaces("name.givenName", given), replaces("name.formatted", who.Name), replaces("displayName", who.Name))
	}
	if has.Active != who.Active {
		changes = append(changes, replaces("active", inWord(who.Active)))
	}
	return changes
}

// inWord is a yes or no as Entra writes it, which is a word and no JSON value.
func inWord(is bool) string {
	if is {
		return "True"
	}
	return "False"
}

// unlikeSent says what the service answered of somebody that is not what it was sent, and is empty where it is the
// same person. A product that keeps no work address in clear answers none, and then the directory's own id is the user
// name. A name that is not sent stays as it was.
func unlikeSent(back scimEntry, who Listed) string {
	hidden := len(back.Emails) == 0 && back.UserName == who.ExternalID
	given, family := halves(who.Name)
	switch {
	case back.ID == "":
		return "they have no id"
	case back.ExternalID != who.ExternalID:
		return "the directory's id is " + strconv.Quote(back.ExternalID)
	case !hidden && !strings.EqualFold(back.UserName, who.Address):
		return "the user name is " + strconv.Quote(back.UserName)
	case given != "" && back.Name.Given != given, family != "" && back.Name.Family != family:
		return "the name is " + strconv.Quote(back.Name.Given+" "+back.Name.Family)
	case back.Active != who.Active:
		return "active is " + strconv.FormatBool(back.Active)
	default:
		return ""
	}
}

// Drops switches people off, the way real directories do, or deletes them. It returns the answer to the last call:
// one that takes too many out is held, and is no refusal. Somebody the service does not have is asked for all the
// same. A refusal of any call but the last fails the test, as nobody would see it.
func (d *Directory) Drops(deleted bool, addresses ...string) Answered {
	d.w.T.Helper()
	var last Answered
	for i, address := range addresses {
		if i > 0 && last.Status >= http.StatusBadRequest {
			d.w.T.Errorf("the directory of %s took %s out and was answered %s", d.Company.Name, addresses[i-1], last.inShort())
		}
		path := scimUsers + "/" + d.idOf(address)
		if deleted {
			last = d.Calls(http.MethodDelete, path, "")
			continue
		}
		off := inSCIM{"op": "replace", "value": inSCIM{"active": false}}
		if d.Writes == Entra {
			off = replaces("active", inWord(false))
		}
		last = d.Calls(http.MethodPatch, path, d.w.asJSON(patchInSCIM(off)))
	}
	return last
}

// idOf is the id the service gave whoever has an address. A directory that never sent them looks them up, and one that
// finds nobody has an id left that was somebody's once.
func (d *Directory) idOf(address string) string {
	d.w.T.Helper()
	d.mu.Lock()
	id, sent := d.ids[strings.ToLower(address)]
	d.mu.Unlock()
	if sent {
		return id
	}
	if found := d.looksUp("userName", address); found != nil {
		return found.ID
	}
	return randomHex(16)
}

// Calls sends one request as it is, for a journey that says exactly what is sent: with the directory's token, or with
// none where Token is empty. path is what follows the address of the directory. Nothing fails the test.
func (d *Directory) Calls(method, path, body string) Answered {
	d.w.T.Helper()
	req, err := http.NewRequestWithContext(d.w.T.Context(), method, d.URL+path, strings.NewReader(body))
	if err != nil {
		return Answered{Says: err.Error()}
	}
	req.Header.Set("Accept", scimContent)
	if body != "" {
		req.Header.Set("Content-Type", scimContent)
	}
	if d.Token != "" {
		req.Header.Set("Authorization", "Bearer "+d.Token)
	}
	res, err := (&http.Client{Transport: d.w.transport(nil)}).Do(req)
	if err != nil {
		return Answered{Says: err.Error()}
	}
	defer func() { _ = res.Body.Close() }()
	said, err := io.ReadAll(res.Body)
	if err != nil {
		return Answered{Status: res.StatusCode, Says: err.Error()}
	}
	var refused struct {
		Detail string `json:"detail"`
	}
	if json.Unmarshal(said, &refused) != nil {
		return Answered{Status: res.StatusCode, Body: said} // A page or nothing at all has no sentence to read.
	}
	return Answered{Status: res.StatusCode, Says: refused.Detail, Body: said}
}
