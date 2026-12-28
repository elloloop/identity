//go:build e2e

package ways

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// TestACompanyWithOnlySamlConnectsIt connects a provider that speaks only SAML. From there on everything is as with
// the other kind.
func TestACompanyWithOnlySamlConnectsIt(t *testing.T) {
	t.Parallel()
	w := New(t)
	const work, atBeta = "alice@acme.example", "alice@beta.example"
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	beta := w.Company("Beta", w.Person("carol@beta.example"), "beta.example")
	alice := w.Person("alice@example.com", work, atBeta)
	laptop := alice.SignUp()
	doorsJoins(acme.Admin(), laptop, work)
	doorsJoins(beta.Admin(), laptop, atBeta)
	omar := w.Person("omar@example.com", "omar@acme.example")
	doorsJoins(acme.Admin(), omar.SignUp(), "omar@acme.example", connectionAsAdmin)

	// What is no provider's metadata is not kept, wherever it was given.
	admin := acme.Admin()
	idp := acme.signIn(true)
	domain := connectionDomain(admin, "acme.example")
	samlRefusesMetadata(admin, domain)

	// Bob pastes it. What he gets shows what to type at the provider: Acme's own name and return address.
	pasted := Do(w, admin.SetSignInConnection, samlSaving(acme, domain, &pb.SamlConnection{MetadataXml: idp.Metadata()})).GetConnection()
	Equal(t, "the state of a sign-in that was just set up", pasted.GetState(), pb.ConnectionState_CONNECTION_STATE_DRAFT)
	if !strings.HasPrefix(pasted.GetEntityId(), "https://") || !strings.HasSuffix(pasted.GetEntityId(), "/company/"+acme.ID) {
		t.Errorf("Acme's name at its provider must be one of its own, and is %q", pasted.GetEntityId())
	}
	Equal(t, "where its answers come to", pasted.GetRedirectUri(), pasted.GetEntityId()+"/return")
	idp.Connection = pasted
	alice.Device("Phone").CannotBegin(idp.Account(work), pb.ProofUse_PROOF_USE_SIGN_IN, connect.CodeFailedPrecondition, refusal.ConnectionOnlyTried)
	idp.tries(admin)

	// Read from its address instead, it is another draft, and what was typed at the provider stays right.
	changing := samlSaving(acme, domain, &pb.SamlConnection{MetadataUrl: idp.Server.URL + metadataPath})
	changing.Connection.Id, changing.ExpectedVersion = idp.Connection.GetId(), idp.Connection.GetVersion()
	byAddress := Do(w, admin.SetSignInConnection, changing).GetConnection()
	Equal(t, "the sign-in the draft takes the place of", byAddress.GetReplacesConnectionId(), pasted.GetId())
	Equal(t, "Acme's name at its provider after the change", byAddress.GetEntityId(), pasted.GetEntityId())
	Equal(t, "where its answers come to after the change", byAddress.GetRedirectUri(), pasted.GetRedirectUri())
	idp.Connection = byAddress
	idp.tries(admin)

	// Alice comes back from the provider inside Acme, and nobody can tell which kind of sign-in it was.
	other := beta.Admin().OwnSignIn(false)
	phone := alice.Device("Phone")
	Equal(t, "her token at Acme beside the one at Beta", samlLands(phone, idp, work), samlLands(phone, other, atBeta))
	Same(t, "her place", samlPlace(acme.Admin(), alice), samlPlace(beta.Admin(), alice))
	Same(t, "the line of her visit", samlLine(acme.Admin(), alice), samlLine(beta.Admin(), alice))

	samlRefusesFalse(idp, work, other)
	samlRefusesUnasked(idp, work)
	connectionAnswersOnce(alice, idp)
	samlCertificateEnds(idp, work, omar, alice)
}

// samlRefusesMetadata gives a company's own sign-in what no provider can be read from. Nothing of it is kept.
func samlRefusesMetadata(admin *Visit, domainID string) {
	w := admin.w
	w.T.Helper()
	const page, long = "/page", "/long"
	text := "<!DOCTYPE html><html><body><p>Our provider is described in the handbook.</p></body></html>"
	tooLong := "<a>" + strings.Repeat("a", 1<<20) + "</a>"
	pages := w.Outside.Serve("pages.acme.example", http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		says := text
		if r.URL.Path == long {
			says = tooLong
		}
		_, _ = io.WriteString(rw, says) // What can fail is the connection, and then the service says so.
	}))
	for what, c := range map[string]struct {
		saml   *pb.SamlConnection
		code   connect.Code
		reason refusal.Reason
	}{
		"a page, pasted":               {&pb.SamlConnection{MetadataXml: text}, connect.CodeInvalidArgument, refusal.ConnectionMetadataInvalid},
		"a page, by its address":       {&pb.SamlConnection{MetadataUrl: pages.URL + page}, connect.CodeInvalidArgument, refusal.ConnectionMetadataInvalid},
		"too much, pasted":             {&pb.SamlConnection{MetadataXml: tooLong}, connect.CodeInvalidArgument, refusal.ConnectionInvalid},
		"too much, by its address":     {&pb.SamlConnection{MetadataUrl: pages.URL + long}, connect.CodeFailedPrecondition, refusal.ConnectionUnreachable},
		"an address inside a network":  {&pb.SamlConnection{MetadataUrl: "https://10.0.0.5/metadata"}, connect.CodeFailedPrecondition, refusal.ConnectionUnreachable},
		"an address that is not https": {&pb.SamlConnection{MetadataUrl: "http://pages.acme.example/metadata"}, connect.CodeInvalidArgument, refusal.ConnectionInvalid},
		"nothing":                      {&pb.SamlConnection{}, connect.CodeInvalidArgument, refusal.ConnectionInvalid},
	} {
		refused := doorsRefusal(w, admin.SetSignInConnection, samlSaving(admin.Company, domainID, c.saml))
		if refused.Code != c.code || refused.Reason != c.reason {
			w.T.Errorf("metadata that is %s must be refused with %v (%s), and is with %v (%s): %q",
				what, c.code, c.reason, refused.Code, refused.Reason, refused.Says)
		}
	}
	Equal(w.T, "how many sign-ins there are after the refusals", len(connectionListed(admin)), 0)
}

// samlSaving is what the app sends to set up a sign-in over SAML. It has no secret: the provider proves itself with its
// certificate, and the service proves nothing.
func samlSaving(c *Company, domainID string, from *pb.SamlConnection) *pb.SetSignInConnectionRequest {
	return &pb.SetSignInConnectionRequest{TenantId: c.ID, Connection: &pb.SignInConnection{
		TenantId: c.ID, Name: c.Name + " sign-in", DomainId: domainID,
		State:    pb.ConnectionState_CONNECTION_STATE_DRAFT,
		Provider: &pb.SignInConnection_Saml{Saml: from},
	}}
}

// samlLands signs somebody in at their company's own page, and returns what the token says that they come back with, but
// for the company and the address.
func samlLands(d *Device, idp *CompanySignIn, address string) identity.Claims {
	w := idp.w
	w.T.Helper()
	session := d.SignIn(idp.Account(address))
	Equal(w.T, "the company she is in", session.GetTenantId(), idp.Company.ID)
	claims := w.Product.Reads(session.GetAccessToken())
	Equal(w.T, "the company her token is for", claims.Tenant, idp.Company.ID)
	Equal(w.T, "the address she is there by", claims.Email, address)
	d.Enter(idp.Company)
	claims.Tenant, claims.Email = "", ""
	return claims
}

// samlPlace is somebody's place in a company, but for the address they have it by.
func samlPlace(admin *Visit, who *Person) *pb.TenantMembership {
	admin.w.T.Helper()
	place := proto.CloneOf(admin.Place(who))
	place.Through = ""
	return place
}

// samlLine is the newest line about somebody who came in, but for the address they did it by.
func samlLine(admin *Visit, who *Person) *pb.TenantAuditEvent {
	admin.w.T.Helper()
	line := proto.CloneOf(admin.Audited("entered", who, nil))
	line.ActorAddress = ""
	return line
}

// samlRefusesFalse brings answers that the provider did not make, or made for something else. None opens anything, and
// whoever tries is not told what was found out.
func samlRefusesFalse(idp *CompanySignIn, work string, other *CompanySignIn) {
	w := idp.w
	w.T.Helper()
	stranger := w.Person("mallory@example.com").Device("Laptop")
	before := w.Database.Kept("sessions", "")
	refused := func(code connect.Code, reason refusal.Reason, account *Account) *Refusal {
		w.T.Helper()
		w.Pass(time.Minute) // One network has only so many tries in a minute.
		return stranger.CannotSignIn(code, reason, account)
	}

	// Somebody who has no key of the provider's changes an answer of its on the way.
	var invalid []*Refusal
	for _, change := range []func(answer string) string{
		func(answer string) string { return strings.ReplaceAll(answer, work, "bob@acme.example") },
		samlSignatureElsewhere,
		samlTwoAssertions,
		func(answer string) string {
			before, _, after := samlCut(answer, "ds:Signature")
			return before + after
		},
		func(answer string) string {
			return strings.ReplaceAll(answer, "saml:Assertion", "saml:EncryptedAssertion")
		},
	} {
		account := idp.Account(work)
		account.Fake = samlChanged(w, change)
		invalid = append(invalid, refused(connect.CodeUnauthenticated, refusal.ConnectionAnswerInvalid, account))
	}

	// The key is one the provider does not publish.
	key, forged := w.CertifiedKey(idp.host, time.Time{}), idp.Account(work)
	forged.Key = &key
	invalid = append(invalid, refused(connect.CodeUnauthenticated, refusal.ConnectionAnswerInvalid, forged))

	// The provider made it, and for somebody else.
	for _, claims := range []map[string]any{
		{"iss": other.Server.URL + metadataPath},
		{"aud": "https://service.example.com"},
		{"aud": other.Connection.GetEntityId()},
		{"recipient": other.Connection.GetRedirectUri()},
	} {
		account := idp.Account(work)
		account.Claims = claims
		invalid = append(invalid, refused(connect.CodeUnauthenticated, refusal.ConnectionAnswerInvalid, account))
	}
	for i, one := range invalid {
		if !one.Alike(invalid[0]) {
			w.T.Errorf("the false answer %d is refused with %q, and the first with %q", i+1, one.Says, invalid[0].Says)
		}
	}

	// It is too old, or not to be used yet.
	now := w.Clock.Now()
	var untimely []*Refusal
	for _, made := range []time.Time{now.Add(-time.Hour), now.Add(time.Hour)} {
		account := idp.Account(work)
		account.Claims = map[string]any{"iat": made, "exp": made.Add(samlGoodFor)}
		untimely = append(untimely, refused(connect.CodeUnauthenticated, refusal.ConnectionAnswerExpired, account))
	}
	if !untimely[0].Alike(untimely[1]) {
		w.T.Errorf("an answer from an hour ago is refused with %q, and one an hour ahead with %q", untimely[0].Says, untimely[1].Says)
	}

	// The provider speaks for Acme's domain alone. A comment in the middle of an address hides none of it: whoever has an
	// address at another domain that begins as Alice's does is not Alice.
	elsewhere := refused(connect.CodePermissionDenied, refusal.ConnectionOtherDomain, idp.Account("carol@beta.example"))
	hidden := idp.Account(work + ".example.com")
	hidden.Fake = samlChanged(w, func(answer string) string {
		return strings.Replace(answer, ">"+work+".example.com<", ">"+work+"<!-- -->.example.com<", 1)
	})
	one := refused(connect.CodePermissionDenied, refusal.ConnectionOtherDomain, hidden)
	Equal(w.T, "what is said of an address with a comment in it", one.Says,
		strings.Replace(elsewhere.Says, "beta.example", "acme.example.example.com", 1))

	Equal(w.T, "how many sessions there are after the refusals", w.Database.Kept("sessions", ""), before)
}

// samlChanged is a hand on an answer that can read and write its text.
func samlChanged(w *World, change func(answer string) string) func(url.Values) {
	return func(sent url.Values) {
		w.T.Helper()
		answer, err := base64.StdEncoding.DecodeString(sent.Get("SAMLResponse"))
		if err != nil {
			w.T.Fatalf("the provider's answer is not in base64: %v", err)
		}
		changed := change(string(answer))
		if changed == string(answer) {
			w.T.Fatal("an answer was to be changed, and is as the provider made it")
		}
		sent.Set("SAMLResponse", base64.StdEncoding.EncodeToString([]byte(changed)))
	}
}

// samlCut takes the first element of a name out of an answer: what stands before it, the element, and what stands
// after it. An answer without one is all before.
func samlCut(answer, name string) (before, element, after string) {
	from := strings.Index(answer, "<"+name+" ")
	end := "</" + name + ">"
	to := strings.Index(answer, end)
	if from < 0 || to < from {
		return answer, "", ""
	}
	to += len(end)
	return answer[:from], answer[from:to], answer[to:]
}

// samlSignatureElsewhere takes the signature out of the assertion it covers and puts it beside it, as if the whole
// answer were signed.
func samlSignatureElsewhere(answer string) string {
	before, signature, after := samlCut(answer, "ds:Signature")
	return strings.Replace(before+after, "<samlp:Status>", signature+"<samlp:Status>", 1)
}

// samlTwoAssertions puts one that nobody signed, about somebody else, before the one the provider signed.
func samlTwoAssertions(answer string) string {
	before, signed, after := samlCut(answer, "saml:Assertion")
	start, _, end := samlCut(signed, "ds:Signature")
	forged := strings.Replace(start+end, ` ID="_`, ` ID="_another`, 1)
	return before + strings.ReplaceAll(forged, "alice@", "bob@") + signed + after
}

// samlRefusesUnasked brings answers that belong to no sign-in, or to another. A company whose people begin at a list of
// apps at their provider sends such ones all day, so the page they come to says where to begin.
func samlRefusesUnasked(idp *CompanySignIn, work string) {
	w := idp.w
	w.T.Helper()
	stranger := w.Person("erin@example.com").Device("Laptop")
	before := w.Database.Kept("sessions", "")

	forAnother := idp.Account(work)
	forAnother.Claims = map[string]any{"in_response_to": "_of-another-request"}
	first := stranger.CannotSignIn(connect.CodeUnauthenticated, refusal.ConnectionAnswerUnasked, forAnother)

	unasked := idp.Unsolicited(idp.Account(work))
	earlier := stranger.Begin(idp.Account(work), pb.ProofUse_PROOF_USE_SIGN_IN).answering(nil).GetRedirect()
	for what, change := range map[string]func(*pb.RedirectAnswer){
		"one nobody asked for, as it came":            func(brought *pb.RedirectAnswer) { proto.Merge(brought, unasked) },
		"one nobody asked for, under this one's name": func(brought *pb.RedirectAnswer) { brought.SamlResponse = unasked.GetSamlResponse() },
		"one of an earlier sign-in":                   func(brought *pb.RedirectAnswer) { brought.SamlResponse = earlier.GetSamlResponse() },
	} {
		answering := stranger.Begin(idp.Account(work), pb.ProofUse_PROOF_USE_SIGN_IN).answering(nil)
		change(answering.GetRedirect())
		refused := Refused(w, stranger.FinishProof, answering, connect.CodeUnauthenticated, refusal.ConnectionAnswerUnasked)
		if !refused.Alike(first) {
			w.T.Errorf("%s is refused with %q, and one for another request with %q", what, refused.Says, first.Says)
		}
	}

	status, page := samlPosted(idp, unasked)
	Equal(w.T, "the status of the page for an answer nobody asked for", status, http.StatusBadRequest)
	if !strings.Contains(page, "Open the app and sign in again.") {
		w.T.Errorf("whoever began at the provider must read where to begin, and reads %q", page)
	}
	Equal(w.T, "how many sessions there are after the refusals", w.Database.Kept("sessions", ""), before)
}

// samlPosted takes a browser to a company's return address with an answer, as the provider's page does, and returns
// the page that it shows.
func samlPosted(idp *CompanySignIn, answer *pb.RedirectAnswer) (status int, page string) {
	w := idp.w
	w.T.Helper()
	sent := url.Values{"SAMLResponse": {answer.GetSamlResponse()}, "RelayState": {answer.GetState()}}
	r, err := http.NewRequestWithContext(w.T.Context(), http.MethodPost, idp.Connection.GetRedirectUri(), strings.NewReader(sent.Encode()))
	if err != nil {
		w.T.Fatalf("the return address of %s is none: %v", idp.Company.Name, err)
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	browser := &http.Client{Transport: w.transport(nil), Timeout: answersWithin, CheckRedirect: staysThere}
	res, err := browser.Do(r)
	if err != nil {
		w.T.Fatalf("the return address of %s does not answer: %v", idp.Company.Name, withoutAddress(err))
	}
	defer func() { _ = res.Body.Close() }()
	shown, err := io.ReadAll(res.Body)
	if err != nil {
		w.T.Fatalf("reading the page at the return address of %s: %v", idp.Company.Name, err)
	}
	return res.StatusCode, string(shown)
}

// samlCertificateEnds lets the certificate of a company's provider run out, and then has it publish two others.
func samlCertificateEnds(idp *CompanySignIn, work string, admin, member *Person) {
	w := idp.w
	w.T.Helper()
	ends := w.Clock.Now().Add(40 * Day)
	idp.SignsWith(w.CertifiedKey(idp.host, ends))
	w.Pass(time.Hour) // The service reads the metadata again once an hour.
	member.Device("Tablet").SignIn(idp.Account(work))

	told := func(when, kind string, times int) {
		w.T.Helper()
		for _, who := range []*Person{idp.Company.Founder.Person, admin} {
			Equal(w.T, "how many letters "+kind+" "+who.Names[0]+" has "+when, connectionTold(who, kind), times)
		}
		Equal(w.T, "how many letters "+kind+" a member has "+when, connectionTold(member, kind), 0)
	}
	for _, at := range []struct {
		when    string
		left    Span
		letters int
	}{
		{"31 days before the end", 31 * Day, 0},
		{"29 days before the end", 29 * Day, 1},
		{"8 days before the end", 8 * Day, 1},
		{"6 days before the end", 6 * Day, 2},
		{"2 days before the end", 2 * Day, 2},
		{"on the last day", 12 * time.Hour, 3},
		{"an hour later", 11 * time.Hour, 3},
	} {
		w.Pass(ends.Add(-at.left).Sub(w.Clock.Now()))
		told(at.when, "sign_in_ending", at.letters)
	}
	told("before the end", "sign_in_failing", 0)
	member.Device("Watch").SignIn(idp.Account(work))

	w.Pass(ends.Add(Day).Sub(w.Clock.Now()))
	connectionRefused(member.Device("Desk").Begin(idp.Account(work), pb.ProofUse_PROOF_USE_SIGN_IN),
		connect.CodeUnavailable, refusal.ConnectionBroken)
	told("after the end", "sign_in_ending", 3)
	told("after the end", "sign_in_failing", 1)

	// Two certificates side by side serve with either, so a provider can change from one to the other on any day.
	one, next := w.CertifiedKey(idp.host, time.Time{}), w.CertifiedKey(idp.host, time.Time{})
	idp.SignsWith(one, next)
	w.Pass(time.Hour)
	member.Device("Kitchen").SignIn(idp.Account(work))
	idp.SignsWith(next, one)
	member.Device("Car").SignIn(idp.Account(work))
	told("after the change", "sign_in_ending", 3)
	told("after the change", "sign_in_failing", 1)
}
