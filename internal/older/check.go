package older

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// Finding is one thing in a database that filling the new tables decides or cannot decide, with whom it is about.
// IDs are of accounts or companies, or name a setting, and are never addresses, so a finding may be printed.
type Finding = store.MoveFinding

// The kinds of findings, in the order they are printed. What stops the move comes first.
const (
	// FoundUnreadable is an address no rule for addresses accepts, such as one whose domain is not in punycode.
	FoundUnreadable = "address_unreadable"
	// FoundNumber is a phone number that is not "+" and 8 to 15 digits.
	FoundNumber = "phone_unreadable"
	// FoundRule is a company's rule with a word that is no way in, or that names none where it says something.
	FoundRule = "company_rule_unreadable"
	// FoundLoose is a company's sign-in at an issuer many organisations share, without the claim that ties it to one.
	FoundLoose = "company_sign_in_not_tied"
	// FoundUnknown is a company's sign-in whose settings cannot be read as OpenID Connect or as SAML.
	FoundUnknown = "company_sign_in_unknown"
	// FoundLockedOut is a company whose rule nobody could meet, as it asks for a sign-in of its own that is not there.
	FoundLockedOut = "company_nobody_could_enter"
	// FoundSetting is a setting of a project that no project may have any more, by its path. It has no path where the
	// settings of the project cannot be read at all.
	FoundSetting = "project_setting_to_change"
	// FoundNobody is a name or a link of an account that is not there.
	FoundNobody = "name_without_account"
	// FoundAddressTwice, FoundPhoneTwice and FoundUsernameTwice are names two accounts have. One keeps it.
	FoundAddressTwice  = "address_of_two"
	FoundPhoneTwice    = "phone_of_two"
	FoundUsernameTwice = "username_of_two"
	// FoundInvitedTwice is an account with more than one open invitation to set it up. The newest stays.
	FoundInvitedTwice = "account_invited_twice"
	// FoundNoWay is an account that nothing signs in to once each name has one holder.
	FoundNoWay = "account_without_a_way"
	// FoundEarlier is a member whose address was proved before the company verified its domain. They prove it again.
	FoundEarlier = "member_from_before"
	// FoundPlaceless is a member with neither an address nor a username for the place to hang on.
	FoundPlaceless = "place_without_a_name"
	// FoundUnnamed is an account a project's directory may have made, that no record says it did.
	FoundUnnamed = "directory_account_unknown"
	// FoundOpenApp is an app that everybody of the project opens or lets act for them, as the move leaves it. Its owner
	// may say who.
	FoundOpenApp = "app_open_to_everybody"
	// FoundSettingLost is a setting of a project that says nothing from then on, by its path.
	FoundSettingLost = "project_setting_not_kept"
	// FoundNameless is a project that shows no name. The older server wrote its mail in neutral words, and this one sends
	// nothing that does not say whose it is.
	FoundNameless = "project_without_a_name"
	// FoundSender is a project's own sender that is not ready. It is carried as it is, and stops nothing.
	FoundSender = "project_sender_not_ready"
)

// copyMigration is the migration that fills the new tables.
const copyMigration = "0100_copy_names_and_rules"

// The versions of the database that Look is about. It reads the tables of VersionLookedAt, the newest of the release
// before, which are there until the move. VersionMoved is copyMigration's: from there on nothing is left to look at.
const (
	VersionLookedAt = 98
	VersionMoved    = 100
)

// idsPrinted is how many ids of one kind Print names for a project. The rest it counts.
const idsPrinted = 200

// kinds are the kinds of findings in the order they are printed, each with what the move does with it, or with what to
// do before it.
var kinds = []struct{ kind, says string }{
	{FoundUnreadable, "An account with an address that cannot be read. Correct the address, or take it off the account, first."},
	{FoundNumber, "An account with a phone number that is not \"+\" and 8 to 15 digits. Correct the number, or take it off the account, first."},
	{FoundRule, "A company whose rule has a word that is no way in, or names none. Correct its allowed_methods first."},
	{FoundLoose, "A company's sign-in at an issuer that many organisations share, without the claim that ties it to one of them. " +
		"Give that claim its value in must_match, or take the sign-in out, first."},
	{FoundUnknown, "A company's sign-in that can be read neither as OpenID Connect nor as SAML. Correct it, or take it out, first."},
	{FoundLockedOut, "A company with people whose rule nobody could meet. Let its rule take another way first."},
	{FoundSetting, "A setting of the project that no project may have, or of another kind than it must be. It is set aside: " +
		"what restricts and cannot be read is taken at its strictest, and the rest goes on with what a project starts with. " +
		"One without a name says that the settings are not one JSON object, and one that names a product, or a section other than " +
		"recovery_emails, branding and links, says so of that: " +
		"the project's requests fail until they are corrected."},
	{FoundNobody, "A name or a link of an account that is not there. It is left out."},
	{FoundAddressTwice, "An account whose address another account has too. The other one keeps it, and this one loses it."},
	{FoundPhoneTwice, "An account whose number another account has too. The other one keeps it, and this one loses it."},
	{FoundUsernameTwice, "An account whose username another account has too. The other one keeps it, and this one loses it."},
	{FoundInvitedTwice, "An account with more than one open invitation to set it up. The newest stays, and the others are taken back."},
	{FoundNoWay, "An account that nothing signs in to once each name has one holder. Only the project's staff can help its holder."},
	{FoundEarlier, "A member whose address was proved before the company verified its domain. They prove it again when they next sign in."},
	{FoundPlaceless, "A member with neither an address nor a username. The place hangs on the account alone."},
	{FoundUnnamed, "An account that a directory may have made, and no record says so. The directory does not find it any more."},
	{FoundOpenApp, "An app that everybody of the project can open, or let act for them. It stays so until its owner says who may."},
	{FoundSettingLost, "A setting of the project that says nothing from then on."},
	{FoundNameless, "A project that shows no name. From then on it sends no code, no link and no news until it has one. " +
		"Give it branding.product_name first, or a name in its look right after."},
	{FoundSender, "A sender that is not one address, or is on a domain the project has not shown to be its own. It is kept, " +
		"and the project's mail leaves under the server's own address until it is ready. " +
		"A server without a relay of its own sends none of it until then."},
}

// stops says whether a kind of finding has to be put right before the move.
func stops(kind string) bool {
	switch kind {
	case FoundUnreadable, FoundNumber, FoundRule, FoundLoose, FoundUnknown, FoundLockedOut:
		return true
	}
	return false
}

// inOrder sorts findings by project, by kind as they are printed, and by id.
func inOrder(found []Finding) {
	rank := func(f Finding) int {
		return slices.IndexFunc(kinds, func(k struct{ kind, says string }) bool { return k.kind == f.Kind })
	}
	slices.SortStableFunc(found, func(a, b Finding) int {
		return cmp.Or(strings.Compare(a.ProjectID, b.ProjectID), cmp.Compare(rank(a), rank(b)), strings.Compare(a.ID, b.ID))
	})
}

// projectSuspended is the state of a project that nobody signs in to for now.
const projectSuspended = "suspended"

// Look finds, in the tables that are there before the move, everything the move would meet. It writes nothing, so it
// can run on a copy and on the database that serves, as often as wanted.
//
// The move is about every project, in any state. So one that is suspended is looked at too, for what stops the move
// alone: the rest is of no matter while nobody can sign in there. An error of one project ends it, as a half list
// would look like a good one.
func (s *Service) Look(ctx context.Context) ([]Finding, error) {
	projects, err := s.Move.Projects(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading the settings of every project: %w", err)
	}
	var found []Finding
	for _, project := range projects {
		rows, err := s.lookAt(identity.WithProject(ctx, identity.Project{ID: project.ID}), project.ID)
		if err != nil {
			return nil, fmt.Errorf("looking at what the move meets in project %s: %w", project.ID, err)
		}
		if project.Status == projectSuspended {
			rows = slices.DeleteFunc(rows, func(f Finding) bool { return !stops(f.Kind) })
		}
		of, err := s.settingFindings(ctx, project)
		if err != nil {
			return nil, err
		}
		found = append(append(found, rows...), of...)
	}
	inOrder(found)
	return found, nil
}

// lookAt finds what is in the tables of one project, at one moment, so that the counts agree with each other.
func (s *Service) lookAt(ctx context.Context, projectID string) ([]Finding, error) {
	var found []Finding
	err := s.Move.Still(ctx, func(ctx context.Context) error {
		for _, find := range []func(ctx context.Context, projectID string) ([]Finding, error){
			s.Move.Forms, s.Move.Numbers, s.Move.Rules, s.Move.LockedOut, s.Move.Nobody, s.Move.Addresses, s.Move.Phones, s.Move.Usernames,
			s.Move.Invited, s.Move.Stranded, s.Move.Earlier, s.Move.Places, s.Move.Directory, s.Move.OpenApps,
		} {
			of, err := find(ctx, projectID)
			if err != nil {
				return err
			}
			found = append(found, of...)
		}
		signIns, err := s.Move.SignIns(ctx, projectID)
		if err != nil {
			return err
		}
		for _, signIn := range signIns {
			if kind := s.signInFinding(signIn.Settings); kind != "" {
				found = append(found, Finding{ProjectID: projectID, Kind: kind, ID: signIn.TenantID})
			}
		}
		return nil
	})
	return found, err
}

// signInOpenID and signInSAML are what says of a company's own sign-in where it is and whose.
type (
	signInOpenID struct {
		Issuer    string            `json:"issuer"`
		ClientID  string            `json:"client_id"`
		MustMatch map[string]string `json:"must_match"`
	}
	signInSAML struct {
		MetadataXML string `json:"metadata_xml"`
		MetadataURL string `json:"metadata_url"`
	}
)

// signInFinding says what is wrong with the settings of a company's own sign-in, or "". It reads them in the shape
// they have, and in the older one, in which all of it is at the top.
//
// OpenID Connect is judged first. With an issuer many organisations share, anybody there could enter the company, and
// SAML metadata beside it does not make that better.
func (s *Service) signInFinding(settings json.RawMessage) string {
	var is struct {
		signInOpenID
		signInSAML
		OIDC signInOpenID `json:"oidc"`
		SAML signInSAML   `json:"saml"`
	}
	if json.Unmarshal(settings, &is) != nil {
		return FoundUnknown
	}
	for _, openID := range []signInOpenID{is.OIDC, is.signInOpenID} {
		if openID.Issuer == "" || openID.ClientID == "" {
			continue
		}
		claim, shared := s.SharedIssuer(openID.Issuer)
		if shared && (claim == "" || openID.MustMatch[claim] == "") {
			return FoundLoose
		}
		return ""
	}
	for _, saml := range []signInSAML{is.SAML, is.signInSAML} {
		if strings.TrimSpace(saml.MetadataXML) != "" || isPage(saml.MetadataURL) {
			return ""
		}
	}
	return FoundUnknown
}

// isPage says whether a text is an https address.
func isPage(address string) bool {
	page, err := url.Parse(address)
	return err == nil && page.Scheme == "https" && page.Hostname() != ""
}

// Print writes findings for whoever runs the move: how many of each kind in each project with what becomes of them,
// and then the ids. It says whether any of them has to be put right first.
func Print(w io.Writer, found []Finding) (stop bool, err error) {
	if len(found) == 0 {
		_, err := io.WriteString(w, "Nothing found. The move has nothing to decide.\n")
		return false, err
	}
	found = slices.Clone(found)
	inOrder(found)
	var text strings.Builder
	for len(found) > 0 {
		first := found[0]
		n := slices.IndexFunc(found, func(f Finding) bool { return f.ProjectID != first.ProjectID || f.Kind != first.Kind })
		if n < 0 {
			n = len(found)
		}
		stop = stop || stops(first.Kind)
		printKind(&text, found[:n])
		found = found[n:]
	}
	_, err = io.WriteString(w, text.String())
	return stop, err
}

// printKind writes the findings of one kind in one project.
func printKind(text *strings.Builder, found []Finding) {
	first := found[0]
	says := ""
	for _, k := range kinds {
		if k.kind == first.Kind {
			says = k.says
		}
	}
	fmt.Fprintf(text, "project %s: %d %s. %s\n", first.ProjectID, len(found), first.Kind, says)
	for i, f := range found {
		if i == idsPrinted {
			fmt.Fprintf(text, "  and %d more\n", len(found)-idsPrinted)
			return
		}
		switch {
		case f.KeeperID != "":
			fmt.Fprintf(text, "  %s, kept by %s\n", f.ID, f.KeeperID)
		case f.ID != "":
			fmt.Fprintf(text, "  %s\n", f.ID)
		}
	}
}

// Ready refuses to serve a database whose new tables are not filled, or that holds a company's sign-in nobody tied to
// one organisation: with such a one, anybody at the shared issuer would enter that company.
//
// It runs once at the start of the server, before it listens. The server stops, as answering without these tables
// would sign nobody in and make second accounts for people who have one. It reads no project's settings, so one whose
// settings cannot be read is looked at like the others: they may be corrected while the server runs.
func (s *Service) Ready(ctx context.Context) error {
	projects, err := s.Move.Projects(ctx)
	if err != nil {
		return fmt.Errorf("reading the projects: %w", err)
	}
	var failed []error
	for _, project := range projects {
		if project.Status != projectSuspended {
			failed = append(failed, s.readyFor(identity.WithProject(ctx, identity.Project{ID: project.ID}), project.ID))
		}
	}
	return errors.Join(failed...)
}

// readyFor is Ready for one project.
func (s *Service) readyFor(ctx context.Context, projectID string) error {
	filled, err := s.Move.Filled(ctx, projectID)
	if err != nil {
		return fmt.Errorf("reading whether the names of project %s were filled in: %w", projectID, err)
	}
	if !filled {
		return errors.New("the accounts of project " + projectID + " have no names yet: identity migrate runs the migration " +
			copyMigration + ", which fills them in")
	}
	on, err := s.Move.SignInsOn(ctx, projectID)
	if err != nil {
		return fmt.Errorf("reading the companies' own sign-ins of project %s: %w", projectID, err)
	}
	var loose []string
	for _, signIn := range on {
		if s.signInFinding(signIn.Settings) == FoundLoose {
			loose = append(loose, signIn.TenantID)
		}
	}
	if len(loose) > 0 {
		return fmt.Errorf("the own sign-in of these companies of project %s is at an issuer that many organisations share, "+
			"and nothing ties it to one of them: %s. Give the claim that names the organisation its value in must_match, "+
			"or turn the sign-in off", projectID, strings.Join(slices.Compact(loose), ", "))
	}
	return nil
}
