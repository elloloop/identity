package words

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

var _ identity.Looks = (*Service)(nil)

// Look returns what a page shows. Whoever asks gets the same answer, and one that names a company which is not live
// reads as if none were named: the page of a project tells nobody which companies there are but by their id.
func (s *Service) Look(ctx context.Context, tenantID string) (identity.Look, error) {
	project := identity.ProjectOf(ctx)
	own, err := s.words.Languages(ctx, project.ID)
	if err != nil {
		return identity.Look{}, fmt.Errorf("reading the languages a project has words in: %w", err)
	}
	set := project.Look
	look := identity.Look{
		Name: set.Name, Color: set.Color, LogoURL: MarkOf(set), Support: set.Support, TermsURL: set.TermsURL, PrivacyURL: set.PrivacyURL,
		Languages: spokenOf(set.DefaultLanguage, own, s.library.Languages()),
	}
	tenant, err := s.shown(ctx, tenantID)
	if err != nil {
		return identity.Look{}, err
	}
	if tenant != nil && tenant.Live {
		look.Tenant = tenant
	}
	return look, nil
}

// Shown returns what each of some companies shows beside its name, by its id. An id with no company is not in it.
// Whoever lists companies takes their marks and domains from here, so a mark is shown under one rule everywhere.
//
// What is kept but may not be shown now is left out: a mark from a host the project names no longer, which is back
// when the project names it again, and a help that would be refused today.
func (s *Service) Shown(ctx context.Context, tenantIDs ...string) (map[string]identity.ShownTenant, error) {
	if len(tenantIDs) == 0 {
		return map[string]identity.ShownTenant{}, nil
	}
	project := identity.ProjectOf(ctx)
	rows, err := s.looks.Shown(ctx, project.ID, tenantIDs)
	if err != nil {
		return nil, fmt.Errorf("reading what companies show: %w", err)
	}
	shown := make(map[string]identity.ShownTenant, len(rows))
	for _, row := range rows {
		row.Name = plain(row.Name, identity.MostTenantName, false)
		if !markAllowed(project.Look.LogoHosts, row.LogoURL) {
			row.LogoURL = ""
		}
		if CheckTyped("help", row.Help, helpMost, false) != nil {
			row.Help = ""
		}
		shown[row.TenantID] = row
	}
	return shown, nil
}

// shown is Shown for one company. It returns nil where no company was named, and for one that is not there.
func (s *Service) shown(ctx context.Context, tenantID string) (*identity.ShownTenant, error) {
	var found *identity.ShownTenant
	if tenantID != "" {
		all, err := s.Shown(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		if t, ok := all[tenantID]; ok {
			found = &t
		}
	}
	return found, nil
}

// SetTenantLook saves what a company adds: its mark, who its people ask, and the language of its invitations. The
// product's staff may only take them away, for a company that shows what it should not: they never write in its name.
//
// l.Version is the version the caller read. A look that is there already is answered as it is, and nothing is written.
// The answer is what a page will show, with the name and the domain the company has.
func (s *Service) SetTenantLook(ctx context.Context, tenantID string, l identity.TenantLook) (identity.ShownTenant, error) {
	caller, project := identity.CallerOf(ctx), identity.ProjectOf(ctx)
	if caller.Staff && (l.LogoURL != "" || l.Help != "" || l.Language != "") {
		return identity.ShownTenant{}, identity.Refuse(connect.CodePermissionDenied, refusal.LookStaffClearsOnly,
			"Staff may only clear a company's look.")
	}
	if err := checkMark(project.Look.LogoHosts, l.LogoURL); err != nil {
		return identity.ShownTenant{}, err
	}
	if err := CheckTyped("help", l.Help, helpMost, false); err != nil {
		return identity.ShownTenant{}, err
	}
	if l.Language != "" {
		tag, err := tagOf(l.Language)
		if err != nil {
			return identity.ShownTenant{}, err
		}
		l.Language = tag
	}
	l.ProjectID, l.TenantID, l.UpdatedBy, l.UpdatedAtMs = project.ID, tenantID, caller.By(), s.now()
	if err := s.db.InTx(ctx, func(ctx context.Context) error { return s.saveLook(ctx, l) }); err != nil {
		return identity.ShownTenant{}, err
	}
	after, err := s.shown(ctx, tenantID)
	if err != nil {
		return identity.ShownTenant{}, err
	}
	if after == nil {
		return identity.ShownTenant{}, lookOfNobody()
	}
	return *after, nil
}

// saveLook writes a company's look over the version it was read at, with the audit line of the change. It is called in
// a transaction. Of two at once over one version the statement lets the first through. The version is compared before
// that as well, as the audit line says what changed since the row that was read here.
func (s *Service) saveLook(ctx context.Context, l identity.TenantLook) error {
	rows, err := s.looks.Shown(ctx, l.ProjectID, []string{l.TenantID})
	if err != nil {
		return fmt.Errorf("reading a company's look: %w", err)
	}
	if len(rows) == 0 {
		return lookOfNobody()
	}
	before := rows[0]
	changed := lookChanges(before, l)
	if len(changed) == 0 {
		return nil
	}
	var saved *identity.TenantLook
	if before.Version == l.Version {
		if saved, err = s.looks.Save(ctx, l); err != nil {
			return fmt.Errorf("saving a company's look: %w", err)
		}
	}
	if saved == nil {
		return identity.Refuse(connect.CodeAborted, refusal.LookChangedSince,
			"Somebody saved the company's look after it was read.")
	}
	lines, err := lookLines(identity.CallerOf(ctx), *saved, changed)
	if err != nil {
		return err
	}
	if err := s.events.Audit(ctx, lines...); err != nil {
		return fmt.Errorf("writing that a company's look changed: %w", err)
	}
	return nil
}

func lookOfNobody() error {
	return identity.Refuse(connect.CodeNotFound, refusal.TenantUnknown, "The project has no company with this id.")
}

// lookChanges returns the names of what a save changes.
func lookChanges(before identity.ShownTenant, l identity.TenantLook) []string {
	var changed []string
	if before.LogoURL != l.LogoURL {
		changed = append(changed, "logo_url")
	}
	if before.Help != l.Help {
		changed = append(changed, "help")
	}
	if before.Language != l.Language {
		changed = append(changed, "language")
	}
	return changed
}

// lookLines returns the audit lines of a look that was saved. They name what changed and never hold a text of it.
// Where the product's staff did it there is one more, which is what has the company's owners and admins told.
func lookLines(caller identity.Caller, saved identity.TenantLook, changed []string) ([]identity.AuditEvent, error) {
	details, err := json.Marshal(struct {
		Changed []string `json:"changed"`
		Version int64    `json:"version"`
	}{changed, saved.Version})
	if err != nil {
		return nil, fmt.Errorf("writing what changed in a company's look: %w", err)
	}
	line := identity.AuditEvent{
		EventType: "look_changed", TenantID: saved.TenantID, Target: saved.TenantID, Success: true, Details: details,
	}
	if !caller.Staff {
		return []identity.AuditEvent{line}, nil
	}
	told := line
	told.EventType, told.Details = "staff_change", json.RawMessage(`{"what":"look_cleared"}`)
	return []identity.AuditEvent{line, told}, nil
}

// spokenOf lists the languages a project has words in: its default first, then those it wrote words in, then those
// this service ships, each once. The default is first also where nobody has words in it, as messages then fall back.
func spokenOf(def string, own, shipped []string) []string {
	if def == "" {
		def = English
	}
	var spoken []string
	for _, tag := range slices.Concat([]string{def}, slices.Sorted(slices.Values(own)), shipped) {
		if !slices.Contains(spoken, tag) {
			spoken = append(spoken, tag)
		}
	}
	return spoken
}

// MarkOf returns the mark that a project's look has, or nothing where its host is none that the project names.
func MarkOf(look identity.ProjectLook) string {
	if !markAllowed(look.LogoHosts, look.LogoURL) {
		return ""
	}
	return look.LogoURL
}

// markAllowed says whether a mark is served from a host the project names. It is asked when a mark is shown as well
// as when it is saved, since the list may have changed between the two. No mark is allowed, as it shows nothing. A
// host is not allowed for being under a named one, nor with a port.
func markAllowed(hosts []string, address string) bool {
	if address == "" {
		return true
	}
	u := lookAddress(address)
	return u != nil && u.Scheme == "https" && slices.Contains(hosts, strings.ToLower(u.Host)) &&
		!strings.Contains(address, "#")
}

// checkMark refuses a mark that would not be shown.
func checkMark(hosts []string, address string) error {
	if markAllowed(hosts, address) {
		return nil
	}
	say := "The project names no host that a mark may come from."
	if len(hosts) > 0 {
		say = "A mark must be an https address on a host the project names for marks: " + strings.Join(hosts, ", ") + "."
	}
	return identity.Refuse(connect.CodeInvalidArgument, refusal.LookMarkHost, say)
}
