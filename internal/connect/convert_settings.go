package connect

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/apps/apppages"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/grant"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/internal/ways"
	"github.com/elloloop/identity/internal/words"
)

// What the owners of projects hear where the console does not let them. The console page looks for them.
const (
	SayOwnersMayNotDo          = "This server does not let the owners of a product do this."
	SayOwnersMayNotDirectories = "This server does not let the owners of a product change its directories."
	SayOwnersMayNotChange      = "This server does not let the owners of a product change this."
)

// projectScopes gives the context what the sections of a project say that the settings package does not keep, for the
// code that reads them from there. It serves settings.Scopes.
type projectScopes struct {
	cfg      *config.Config
	resolver service.ProjectResolver
}

// Forget has the project read again, where the resolver remembers projects at all.
func (p projectScopes) Forget(projectID string) {
	if remembers, is := p.resolver.(interface{ Forget(projectID string) }); is {
		remembers.Forget(projectID)
	}
}

// Into returns the context with one project's sections in it, as a request to that project has them.
//
// Nothing of another project's scope stays, so no request ever reads one project's sections under another's id. Of the
// scope of a request that named no project stays what the environment says of the server's own: who may enter it, and
// where it is. All its other rules are the stored ones, or whoever leaves the project's name out would be held to none.
func (p projectScopes) Into(ctx context.Context, projectID string) (context.Context, error) {
	before := service.ProjectScopeFromContext(ctx)
	same := before != nil && before.ProjectID == projectID
	if same && !before.Pinned {
		return ctx, nil
	}
	found, err := p.resolver.ResolveByID(ctx, projectID)
	if err != nil {
		return nil, fmt.Errorf("reading the sections of a project: %w", err)
	}
	if found == nil || found.Suspended && !identity.CallerOf(ctx).Operator {
		return nil, identity.Refuse(connect.CodeNotFound, refusal.ProjectUnknown, "There is no such product.")
	}
	scope := found.Scope()
	if same {
		scope.Access, scope.Anonymous, scope.Accounts = before.Access, before.Anonymous, before.Accounts
		scope.Tenants, scope.StorageScopeID = before.Tenants, before.StorageScopeID
		scope.PrimaryAuthDomain = before.PrimaryAuthDomain
	}
	scope.TakeHostDefaults(p.cfg)
	return service.WithProjectScope(ctx, scope), nil
}

// projectSettings answers what other parts ask about sections of a project's settings that are not in ProjectWays or
// ProjectLook: whom it lets in, its provider clients, its relying party, where a sign-in may come back to and where it
// is reached, and what the console lets the owners of projects do. Each asks the code that uses the section, so there
// is one reading of it. The project is the context's.
type projectSettings struct {
	*settings.Service
	cfg     *config.Config
	auth    *service.AuthService
	console *service.ProjectConsoleService
}

// settingsScope returns the sections of the context's project. settings.Service.With puts them there with the project
// itself, so work without them was begun in a wrong way, and that is no fault of the caller's.
func settingsScope(ctx context.Context) (*service.ProjectScope, error) {
	scope := service.ProjectScopeFromContext(ctx)
	if scope == nil {
		return nil, errors.New("the context has no sections of a project")
	}
	return scope, nil
}

// allowsWay says whether the project of the context lets people sign in one way.
func allowsWay(ctx context.Context, way string) bool {
	return slices.Contains(identity.ProjectOf(ctx).Ways.Allowed, way)
}

// RelyingParty returns the name a passkey's prompt shows, and whose it is.
//
// It asks for the project's own address and not for the one the request came to: the list of what people see is read
// at a console, and is about the product's own pages. Why a project's party cannot be used is not asked, as the name is
// what the prompt would show.
func (p projectSettings) RelyingParty(ctx context.Context) (name, whose string, err error) {
	scope, err := settingsScope(ctx)
	if err != nil {
		return "", "", err
	}
	set, host, err := p.Party(service.WithRequestHost(ctx, scope.PrimaryAuthDomain))
	if err != nil {
		return "", "", err
	}
	switch set.Source {
	case ways.FromNone:
		return "", words.FromNone, nil
	case ways.FromHost:
		party := set.Host
		if set.Hosts != nil {
			entry, ok := set.Hosts[host]
			if !ok {
				return "", words.FromNone, nil
			}
			party = entry
		}
		return hostPartyName(set, party)
	default:
		// A name alone is nobody a passkey is made for.
		if set.Own.ID == "" {
			return "", words.FromNone, nil
		}
		return cmp.Or(set.Own.Name, set.Own.ID), words.FromProject, nil
	}
}

// hostPartyName is the name a prompt shows with one of the server's parties: the name an entry of its table has, else
// the project's own, else the server's.
func hostPartyName(set ways.PartySettings, party ways.Party) (name, whose string, err error) {
	switch {
	case set.Hosts != nil && party.Name != "":
		return party.Name, words.FromHost, nil
	case set.Own.Name != "":
		return set.Own.Name, words.FromProject, nil
	default:
		return set.Host.Name, words.FromHost, nil
	}
}

// Party returns what the project and the server say about passkeys, and the host the request came to. It is read from
// the project as the request found it, and asks nobody.
//
// The host only picks an entry of the server's table.
func (p projectSettings) Party(ctx context.Context) (set ways.PartySettings, requestHost string, err error) {
	scope, err := settingsScope(ctx)
	if err != nil {
		return ways.PartySettings{}, "", err
	}
	block := scope.Passkey
	set = ways.PartySettings{
		Source: ways.FromProject,
		Own:    ways.Party{ID: block.RPID, Name: block.RPName},
		Host:   ways.Party{ID: p.cfg.PasskeyRPID, Name: p.cfg.PasskeyRPName, Origins: []string{p.cfg.PasskeyOrigin}},
		Hosts:  hostParties(p.cfg),
	}
	if block.Origin != "" {
		set.Own.Origins = []string{block.Origin}
	}
	switch block.Source {
	case service.IntegrationSourceNone:
		set.Source = ways.FromNone
	case service.IntegrationSourceHostDefault:
		set.Source = ways.FromHost
	default:
		set.OwnFault = scope.PasskeyFault(p.cfg)
	}
	return set, service.RequestHostFromContext(ctx), nil
}

// hostParties is the server's table of relying parties by the host a request came to, nil where it has none.
func hostParties(cfg *config.Config) map[string]ways.Party {
	if !cfg.PasskeyRelyingPartiesConfigured() {
		return nil
	}
	parties := map[string]ways.Party{}
	for _, host := range cfg.PasskeyRelyingPartyHosts() {
		if entry, ok := cfg.PasskeyRelyingPartyForHost(host); ok {
			parties[host] = ways.Party{ID: entry.RPID, Name: entry.RPName, Origins: slices.Clone(entry.Origins)}
		}
	}
	return parties
}

// Clients returns each sign-in provider that is on for the project, with whose client it uses.
func (p projectSettings) Clients(ctx context.Context) (map[string]string, error) {
	clients := map[string]string{}
	if !allowsWay(ctx, identity.WayProvider) {
		return clients, nil
	}
	for provider, source := range p.auth.ProviderSources(ctx) {
		switch source {
		case service.IntegrationSourceProject:
			clients[provider] = words.FromProject
		case service.IntegrationSourceHostDefault:
			clients[provider] = words.FromHost
		default:
			return nil, fmt.Errorf("the client of %s is from %q, which nobody has", provider, source)
		}
	}
	return clients, nil
}

// Allows says whether the project lets a sign-in come back to an address. The pages of this server that ask in the
// browser are on no project's list: they stand at the project's own origin.
func (p projectSettings) Allows(ctx context.Context, address string) (bool, error) {
	if !takesAnswer(address) {
		return false, nil
	}
	scope, err := settingsScope(ctx)
	if err != nil {
		return false, err
	}
	if origin, _ := scope.Origin(p.cfg); isSignInPage(origin, address) {
		return true, nil
	}
	list, err := p.auth.ReturnAllowlist(ctx)
	if err != nil {
		return false, fmt.Errorf("reading where a sign-in may come back to: %w", err)
	}
	return list.Allows(address), nil
}

// isSignInPage says whether an address is one of the pages at the project's own origin that sign somebody in themselves.
// The text has to be the page's to the letter, so nothing that only reads like it passes. The page where a program asks
// may name the request it is about, and nothing else, as an answer must not meet a code or a state that somebody put
// there before. A project with no origin of its own has none of these pages.
func isSignInPage(origin, address string) bool {
	page, query, asks := strings.Cut(address, "?")
	path, ours := strings.CutPrefix(page, origin)
	if origin == "" || !ours || !slices.Contains([]string{apps.SignInPath, apppages.AppsPath, grant.AskPage, grant.CodePage}, path) {
		return false
	}
	if !asks {
		return true
	}
	values, err := url.ParseQuery(query)
	return err == nil && path == grant.AskPage && len(values) == 1 && len(values["request_id"]) == 1 && values.Get("request_id") != ""
}

// takesAnswer says whether an answer may be sent to an address at all, whatever a project lists. A name or a password in
// it makes one host look like another, and an app behind a fragment could read what was put before it.
func takesAnswer(address string) bool {
	to, err := url.Parse(address)
	return err == nil && to.IsAbs() && to.User == nil && !strings.Contains(address, "#")
}

// Origin returns the https address the project of the context is reached at, and whether it is the project's own. The
// server's own address serves every project, so whoever uses it names the project in the path.
//
// The host of the request is never asked, as whoever calls writes it.
func (p projectSettings) Origin(ctx context.Context) (origin string, own bool, err error) {
	scope, err := settingsScope(ctx)
	if err != nil {
		return "", false, err
	}
	if origin, own = scope.Origin(p.cfg); origin != "" {
		return origin, own, nil
	}
	if p.cfg.JWTIssuer == "" {
		return "", false, noOrigin()
	}
	return p.cfg.JWTIssuer, false, nil
}

// noOrigin refuses what needs an address of the product's own where it has none.
func noOrigin() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.SettingInvalid,
		"This product has no address of its own yet. Verify a domain and make it the main one with SetPrimaryAuthDomain.")
}

// Of returns the https address the project's own pages are at, for what a company types at its provider.
//
// The server's address serves the main project only: a company must never type an address that is somebody else's.
func (p projectSettings) Of(ctx context.Context) (string, error) {
	scope, err := settingsScope(ctx)
	if err != nil {
		return "", err
	}
	origin, _ := scope.Origin(p.cfg)
	if origin == "" {
		return "", noOrigin()
	}
	return origin, nil
}

// SignIn refuses a name the project keeps out: its mode, its lists and the domains it blocks.
//
// A name without an address is judged by the mode alone. A managed child's sign-in is let in by its guardian and not by
// a list, so whoever knows that it is one does not ask here.
func (p projectSettings) SignIn(ctx context.Context, n identity.Name) error {
	scope, err := settingsScope(ctx)
	if err != nil {
		return err
	}
	return accessRefusal(scope.RefusesSignIn(p.cfg, n))
}

// SignUp refuses a name the project makes no account for. invited says that the caller found what asks for the person:
// an invitation, a company's directory or an admin. It has read that thing's own switch already.
//
// Nobody signs up with an address on a domain that the product gives companies names under, whether a company has the
// name or not: the product's mail service may give the same mailbox to somebody else.
func (p projectSettings) SignUp(ctx context.Context, n identity.Name, invited bool) error {
	if door.OfProduct(identity.ProjectOf(ctx).Ways.MailDomains, n.Domain) {
		return identity.Refuse(connect.CodePermissionDenied, refusal.DomainOfTheProduct,
			"Nobody signs up with an address on this domain. A company makes the accounts for the names it has there.")
	}
	return p.makes(ctx, n, invited)
}

// Given refuses a name that the project lets no company give to an account it makes. A name under one of the product's
// own domains is given that way and no other.
func (p projectSettings) Given(ctx context.Context, n identity.Name) error {
	return p.makes(ctx, n, true)
}

// makes asks the project's mode, its lists and its kinds of accounts about a name somebody new would have.
func (p projectSettings) makes(ctx context.Context, n identity.Name, invited bool) error {
	scope, err := settingsScope(ctx)
	if err != nil {
		return err
	}
	refused := scope.RefusesSignUp(p.cfg, n, invited)
	// An invitation is spoken of only where it would let the same name in.
	if errors.Is(refused, service.ErrSignupByInvitationOnly) && scope.RefusesSignUp(p.cfg, n, true) == nil {
		return identity.Refuse(connect.CodePermissionDenied, refusal.SignUpByInvitationOnly,
			"New people come in here by an invitation. Ask somebody who is here already for one.")
	}
	return accessRefusal(refused)
}

// accessRefusal is what a person is told whom the project keeps out. It is the same sentence for every rule, so nobody
// learns from it who is on a list.
func accessRefusal(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, service.ErrAccessNotAllowed),
		errors.Is(err, service.ErrSignupByInvitationOnly),
		errors.Is(err, service.ErrAccountKindOff):
		return identity.Refuse(connect.CodePermissionDenied, refusal.ProjectAccessDenied, "You cannot use this product with this name.")
	default:
		return fmt.Errorf("asking whom the project lets in: %w", err)
	}
}

// Brings says by what a company may bring somebody new into a project that makes accounts only for whoever was asked for:
// by its invitations, and by a domain whose people may join by themselves. The project's owner switches each on.
func (p projectSettings) Brings(ctx context.Context) (byInvitation, byDomain bool, err error) {
	scope, err := settingsScope(ctx)
	if err != nil {
		return false, false, err
	}
	return scope.AdmitsTenantInvitations(), scope.AdmitsDomainJoin(), nil
}

// InvitedSignUp says whether an invited person may make an account by the invitation, a name and a password.
//
// Whether mail is delivered is the caller's to ask.
func (p projectSettings) InvitedSignUp(ctx context.Context) (bool, error) {
	scope, err := settingsScope(ctx)
	if err != nil {
		return false, err
	}
	return scope.AdmitsTenantInvitations() && allowsWay(ctx, identity.WayPassword) &&
		scope.AuthPolicy(p.cfg).PasswordSignupEnabled(), nil
}

// MadeAccounts says whether a company may make accounts for its people.
func (p projectSettings) MadeAccounts(ctx context.Context, t identity.Tenant) (bool, error) {
	scope, err := settingsScope(ctx)
	if err != nil {
		return false, err
	}
	return scope.AdmitsManagedAccounts(p.cfg, t.CreatedBy), nil
}

// DirectoryAccounts says whether the directory of a company may make accounts for its people.
func (p projectSettings) DirectoryAccounts(ctx context.Context, t identity.Tenant) (bool, error) {
	scope, err := settingsScope(ctx)
	if err != nil {
		return false, err
	}
	return scope.AdmitsDirectoryAccounts(p.cfg, t.CreatedBy), nil
}

// ProvedFirst says that nobody gets a session before an address of theirs is proved.
func (p projectSettings) ProvedFirst(ctx context.Context) (bool, error) {
	scope, err := settingsScope(ctx)
	if err != nil {
		return false, err
	}
	return scope.AuthPolicy(p.cfg).RequireVerifiedEmail(), nil
}

// EmailAccounts says whether the project has accounts that are known by an address.
func (p projectSettings) EmailAccounts(ctx context.Context) (bool, error) {
	scope, err := settingsScope(ctx)
	if err != nil {
		return false, err
	}
	return !scope.Accounts.EmailAccountsOff(), nil
}

// MinLength returns how long the project's passwords are at least, which a company may ask more than and not less.
func (p projectSettings) MinLength(ctx context.Context) (int32, error) {
	scope, err := settingsScope(ctx)
	if err != nil {
		return 0, err
	}
	return intToProtoInt32(scope.AuthPolicy(p.cfg).PasswordMinLength()), nil
}

// OwnersMay refuses what the console does not let the owners of projects do with a project's people.
//
// The console's own project decides, whatever project the context has. Without a console only staff call, and staff may.
func (p projectSettings) OwnersMay(ctx context.Context, action string) error {
	if p.console == nil {
		return nil
	}
	may, err := p.console.AllowsUserAction(ctx, action)
	if err != nil {
		return fmt.Errorf("asking whether owners may %s: %w", action, err)
	}
	if !may {
		return identity.Refuse(connect.CodePermissionDenied, refusal.ConsoleActionOff, SayOwnersMayNotDo)
	}
	return nil
}

// OwnersInvite refuses where the console does not let the owners of projects invite people to them.
func (p projectSettings) OwnersInvite(ctx context.Context) error {
	return p.OwnersMay(ctx, service.OwnerUserActionInvite)
}

// MayAddListeners says whether the owners of projects may add listeners for events. Without a console only staff call,
// and staff may.
func (p projectSettings) MayAddListeners(ctx context.Context) (bool, error) {
	if p.console == nil {
		return true, nil
	}
	may, err := p.console.AllowsIntegration(ctx, service.OwnerIntegrationWebhooks)
	if err != nil {
		return false, fmt.Errorf("asking whether owners may add listeners: %w", err)
	}
	return may, nil
}

// MayChange says whether the console lets the owners of projects change an integration, and refuses where it does not.
//
// The console's own project decides, whatever project the context has. Without a console only staff call, and staff may.
func (p projectSettings) MayChange(ctx context.Context, integration string) error {
	if p.console == nil {
		return nil
	}
	may, err := p.console.AllowsIntegration(ctx, integration)
	switch {
	case err != nil:
		return fmt.Errorf("asking whether owners may change %s: %w", integration, err)
	case may:
		return nil
	case integration == service.OwnerIntegrationSCIM:
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.DirectoryOwnersMayNot, SayOwnersMayNotDirectories)
	default:
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.ConsoleActionOff, SayOwnersMayNotChange)
	}
}
