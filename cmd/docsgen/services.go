package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	_ "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/identity"
	"google.golang.org/protobuf/reflect/protoregistry"
)

type rpcDoc struct {
	Name        string `json:"name"`
	Procedure   string `json:"procedure"`
	Request     string `json:"request"`
	Response    string `json:"response"`
	Group       string `json:"group"`
	Asks        string `json:"asks"`
	Auth        string `json:"auth"`
	RunsAs      string `json:"runsAs,omitempty"`
	Description string `json:"description,omitempty"`
}

type serviceDoc struct {
	Name        string   `json:"name"`
	FullName    string   `json:"fullName"`
	Description string   `json:"description,omitempty"`
	RPCs        []rpcDoc `json:"rpcs"`
}

type httpRouteDoc struct {
	Path        string `json:"path"`
	Auth        string `json:"auth"`
	Surface     string `json:"surface"`
	Description string `json:"description"`
}

type servicesPayload struct {
	Package    string         `json:"package"`
	Groups     []string       `json:"groups"`
	Services   []serviceDoc   `json:"services"`
	HTTPRoutes []httpRouteDoc `json:"httpRoutes"`
}

// generateServices lists every call of the contract with what its row in asks says of who may make it.
func generateServices(root string, asks map[string]identity.Rule) (servicesPayload, error) {
	fd, err := protoregistry.GlobalFiles.FindFileByPath("identity/v1/identity.proto")
	if err != nil {
		return servicesPayload{}, fmt.Errorf("load identity.proto descriptor: %w", err)
	}
	comments, err := parseIdentityProtoComments(filepath.Join(root, "proto", "identity", "v1", "identity.proto"))
	if err != nil {
		return servicesPayload{}, err
	}

	filled := map[string]bool{}
	svcs := fd.Services()
	out := make([]serviceDoc, 0, svcs.Len())
	for i := range svcs.Len() {
		svc := svcs.Get(i)
		methods := svc.Methods()
		rpcs := make([]rpcDoc, 0, methods.Len())
		for j := range methods.Len() {
			m := methods.Get(j)
			name := string(m.Name())
			proc := fmt.Sprintf("/%s/%s", svc.FullName(), name)
			rule, asked := asks[name]
			if !asked {
				return servicesPayload{}, fmt.Errorf("%s has no row of what it asks", name)
			}
			who, err := whoMayMake(name, rule)
			if err != nil {
				return servicesPayload{}, err
			}
			group, err := groupOf(name, rule)
			if err != nil {
				return servicesPayload{}, err
			}
			filled[group] = true
			rpcs = append(rpcs, rpcDoc{
				Name:        name,
				Procedure:   proc,
				Request:     string(m.Input().Name()),
				Response:    string(m.Output().Name()),
				Group:       group,
				Asks:        string(rule.Ask),
				Auth:        who,
				RunsAs:      rule.As,
				Description: comments[name],
			})
		}
		out = append(out, serviceDoc{
			Name:     string(svc.Name()),
			FullName: string(svc.FullName()),
			RPCs:     rpcs,
		})
	}
	if len(out) == 0 {
		return servicesPayload{}, fmt.Errorf("no services found in %s", fd.Path())
	}

	var groups []string
	for _, group := range callGroups {
		if !filled[group.name] {
			return servicesPayload{}, fmt.Errorf("no call is under %q in the reference", group.name)
		}
		groups = append(groups, group.name)
	}

	routes, err := extractIdentityHTTPRoutes(root)
	if err != nil {
		return servicesPayload{}, err
	}
	return servicesPayload{
		Package:    string(fd.Package()),
		Groups:     groups,
		Services:   out,
		HTTPRoutes: routes,
	}, nil
}

var (
	identityServiceStartRE = regexp.MustCompile(`^service\s+IdentityService\s*\{`)
	identityRPCDeclRE      = regexp.MustCompile(`^rpc\s+([A-Za-z0-9_]+)\s*\(`)
)

// parseIdentityProtoComments tracks brace depth inside `service IdentityService`
// so single-line `rpc Foo(...) returns (...) {}` declarations do not end the
// service scan prematurely.
func parseIdentityProtoComments(path string) (map[string]string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // fixed in-repo proto path
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	out := map[string]string{}
	inSvc := false
	depth := 0
	var buf []string
	for line := range strings.SplitSeq(string(b), "\n") {
		trimmed := strings.TrimSpace(line)
		if !inSvc {
			if identityServiceStartRE.MatchString(trimmed) {
				inSvc = true
				depth = 1
			}
			continue
		}
		if strings.HasPrefix(trimmed, "//") {
			if c := strings.TrimSpace(strings.TrimPrefix(trimmed, "//")); c != "" {
				buf = append(buf, c)
			}
			continue
		}
		if trimmed == "" {
			buf = nil
			continue
		}
		if m := identityRPCDeclRE.FindStringSubmatch(trimmed); m != nil && depth == 1 {
			if len(buf) > 0 {
				out[m[1]] = oneLine(strings.Join(buf, " "))
			}
			buf = nil
		} else {
			buf = nil
		}
		depth += strings.Count(trimmed, "{") - strings.Count(trimmed, "}")
		if depth <= 0 {
			break
		}
	}
	return out, nil
}

const (
	// staffCallsGroup holds the calls of those who run the server and of a product's own staff.
	staffCallsGroup = "Operators and staff"
	// olderCallsGroup holds the calls that run as a newer one until they are taken away.
	olderCallsGroup = "Older calls"
)

// callGroups are the parts of the reference in the order they are shown, each with the pieces of a call's name that put
// the call there. The longest piece wins, so CreateProjectNonHumanIdentity stands with the non-human identities and not
// with the projects.
var callGroups = []struct {
	name   string
	pieces []string
}{
	{"Signing in and signing up", []string{
		"FindWays", "StartProof", "FinishProof", "PasskeySignup", "PasswordSignup", "UsernameSignup", "SignInAnonymously",
		"UpgradeAnonymousAccount", "QrLogin", "QrLoginSession", "PasswordReset", "RequiredPasswordChange",
		"Reauthentication", "AcceptInvitation",
	}},
	{"A person's names and ways in", []string{
		"Identifier", "Passkey", "Totp", "RecoveryCodes", "ChangePassword", "MergeAccounts",
	}},
	{"Sessions and the account", []string{
		"RefreshToken", "Logout", "SignOutEverywhere", "Session", "CurrentUser", "UpdateProfile", "AccountMarket",
		"DeleteMyAccount", "AccountDeletion", "ExportMyData", "IdentityVerification", "RequestAdminHelp",
	}},
	{"Proof that it is the real app", []string{"Assurance"}},
	{"Tenants, their domains and their rule", []string{"Tenant", "Domain", "TenantAuditEvent"}},
	{"Members, invitations and groups of a tenant", []string{
		"TenantMember", "TenantInvitation", "TenantGroup", "TenantVisit", "TenantAddress", "ReportInvitation",
		"Membership", "ManagedAddress", "Address", "AttachedLogin", "ReleaseAccount", "ResetManagedAccount",
	}},
	{"A tenant's own sign-in", []string{"SignInConnection"}},
	{"A tenant's directory", []string{"Directory"}},
	{"Apps that sign in with this login", []string{"OIDCClient", "OIDCAuthorization", "TenantApp", "MyApps", "AppAccess"}},
	{"Programs that act for a person", []string{"Program", "ProjectProgram", "ResourceServer"}},
	{"Passwords for other apps", []string{"AppPassword", "CheckSender"}},
	{"What people see and are sent", []string{
		"GetLook", "TenantLook", "Surface", "Message", "ReportDelivery", "EmailDelivery",
	}},
	{"Projects", []string{"Project", "AuthDomain", "ProjectUserPasswordReset"}},
	{"The users of a project", []string{
		"User", "Group", "ClassifyAccounts", "MatchTenantMemberPhones", "AuditEvent", "HelpRequest",
	}},
	{staffCallsGroup, nil},
	{"Children and their guardians", []string{"ManagedChild", "Guardian", "ParentalConsent", "DateOfBirth"}},
	{"Non-human identities", []string{"NonHumanIdentit"}},
	{olderCallsGroup, nil},
}

// groupOf says under which heading of the reference a call stands. It guesses nothing: a call whose name no piece
// takes, or two headings take alike, stops the generator.
func groupOf(name string, rule identity.Rule) (string, error) {
	if rule.As != "" {
		return olderCallsGroup, nil
	}
	if rule.Ask == identity.AskOperator || strings.HasPrefix(name, "Admin") {
		return staffCallsGroup, nil
	}
	found, other, longest := "", "", 0
	for _, group := range callGroups {
		for _, piece := range group.pieces {
			switch {
			case !strings.Contains(name, piece) || len(piece) < longest:
			case len(piece) > longest:
				found, other, longest = group.name, "", len(piece)
			case group.name != found:
				other = group.name
			}
		}
	}
	if found == "" {
		return "", fmt.Errorf("%s stands under no heading of the reference: add a piece of its name to callGroups", name)
	}
	if other != "" {
		return "", fmt.Errorf("%s stands under two headings of the reference, %q and %q", name, found, other)
	}
	return found, nil
}

// whoMayMake says in words what a call's row asks of whoever makes it. A kind of asking without words stops the
// generator.
func whoMayMake(name string, rule identity.Rule) (string, error) {
	asked := whoIsAsked(rule)
	if asked == "" {
		return "", fmt.Errorf("%s asks for %q, which the reference has no words for", name, rule.Ask)
	}
	said := []string{asked}
	add := func(when bool, sentence string) {
		if when {
			said = append(said, sentence)
		}
	}
	add(rule.Duty != "", "An admin with duties needs the "+rule.Duty+" duty.")
	add(rule.Recent && (rule.Ask == identity.AskTenant || rule.Ask == identity.AskProject || rule.Ask == identity.AskOperator),
		"A person needs two steps proved a short while ago.")
	add(rule.Human, "No non-human identity may.")
	add(rule.NoChild, "Not an account in a guardian's care.")
	add(rule.Self, "Anybody with a place in the tenant may do it to themselves.")
	add(rule.Staff, "The product's staff may too.")
	add(rule.Credential == "app_client", "Or the app's own client id and secret, for its own sessions.")
	add(rule.Credential != "" && rule.Credential != "app_client", "Or the project's "+rule.Credential+" credential.")
	add(rule.Guardian != "" && rule.ProjectRole != "", "The child's guardian may too.")
	add(rule.Guardian != "" && rule.ProjectRole == "", "Only the child's guardian.")
	add(rule.Ticket != "", "Or an "+rule.Ticket+" ticket.")
	return strings.Join(said, " "), nil
}

func whoIsAsked(rule identity.Rule) string {
	switch rule.Ask {
	case identity.AskNothing:
		return "Anybody. The call is public, or carries its own proof."
	case identity.AskSession:
		return "Anybody signed in."
	case identity.AskTenant:
		switch rule.Role {
		case "owner":
			return "An owner of the tenant."
		case "admin":
			return "An admin or owner of the tenant."
		}
		return "Anybody with a place in the tenant."
	case identity.AskItsOwner:
		return "Whoever owns the non-human identity."
	case identity.AskOwnSpace:
		return "Somebody signed in, for their own account."
	case identity.AskOwnSpaceRecent:
		return "Somebody signed in who proved a way of theirs a short while ago."
	case identity.AskProject:
		if rule.ProjectRole == "owner" {
			return "The owner of the project."
		}
		return "An admin or the owner of the project."
	case identity.AskOperator:
		return "The staff who run the server."
	}
	return ""
}

// programRoutes are the addresses at which programs and the people they act for reach the service, read from the
// constants of the file that holds them.
func programRoutes(path string) ([]httpRouteDoc, error) {
	consts, err := extractStringConsts(path)
	if err != nil {
		return nil, err
	}
	var routes []httpRouteDoc
	for _, key := range []string{
		"MetadataPath", "RegisterPath", "AuthorizePath", "DevicePath", "TokenPath", "IntrospectPath", "RevokePath",
		"AskPage", "CodePage",
	} {
		p := consts[key]
		if p == "" {
			return nil, fmt.Errorf("missing program constant %s", key)
		}
		routes = append(routes, httpRouteDoc{Path: p, Auth: "program / browser", Surface: "Programs", Description: key})
	}
	return routes, nil
}

func extractIdentityHTTPRoutes(root string) ([]httpRouteDoc, error) {
	var routes []httpRouteDoc

	healthPaths, err := extractHealthPaths(filepath.Join(root, "internal", "middleware", "health.go"))
	if err != nil {
		return nil, err
	}
	for _, p := range healthPaths {
		routes = append(routes, httpRouteDoc{Path: p, Auth: "none", Surface: "health", Description: "Liveness/readiness HTTP probe"})
	}

	metricPaths, err := extractMuxStringHandles(filepath.Join(root, "cmd", "identity", "main.go"), "metricsMux")
	if err != nil {
		return nil, err
	}
	for _, p := range metricPaths {
		routes = append(routes, httpRouteDoc{Path: p, Auth: "none", Surface: "metrics port", Description: "Prometheus metrics endpoint"})
	}

	for _, at := range []struct{ path, what string }{
		{apps.DiscoveryPath, "What the provider offers, for an app to set itself up"},
		{apps.AuthorizePath, "Where an app sends somebody to sign in"},
		{apps.TokenPath, "Where an app trades its code for tokens"},
		{apps.UserInfoPath, "What an app may know of who signed in"},
		{apps.EndSessionPath, "Where an app signs somebody out"},
		{apps.KeysPath, "The keys that tokens are signed with"},
		{apps.SignInPath, "The page where somebody signs in to an app"},
		{apps.SignedOutPath, "The page that says that somebody is signed out"},
	} {
		routes = append(routes, httpRouteDoc{Path: at.path, Auth: "OIDC client / browser", Surface: "OIDC & JWKS", Description: at.what})
	}

	programs, err := programRoutes(filepath.Join(root, "internal", "grant", "types.go"))
	if err != nil {
		return nil, err
	}
	routes = append(routes, programs...)

	samlConsts, err := extractStringConsts(filepath.Join(root, "pkg", "samlidp", "samlidp.go"))
	if err != nil {
		return nil, err
	}
	if p := samlConsts["MetadataPath"]; p != "" {
		routes = append(routes, httpRouteDoc{Path: p, Auth: "none", Surface: "SAML IdP", Description: "IdP EntityDescriptor XML"})
	}

	authConsts, err := extractStringConsts(filepath.Join(root, "internal", "middleware", "auth.go"))
	if err != nil {
		return nil, err
	}
	projectConsts, err := extractStringConsts(filepath.Join(root, "internal", "middleware", "project.go"))
	if err != nil {
		return nil, err
	}
	hostedConsts, err := extractStringConsts(filepath.Join(root, "internal", "app", "hosted_pages.go"))
	if err != nil {
		return nil, err
	}
	scimPrefix, authPrefix := authConsts["SCIMPathPrefix"], projectConsts["authUIPathPrefix"]
	hostedStart, hostedCallback := hostedConsts["hostedStartPath"], hostedConsts["hostedCallbackPath"]
	if scimPrefix == "" || authPrefix == "" || hostedStart == "" || hostedCallback == "" {
		return nil, fmt.Errorf("missing page address consts: scim=%q auth=%q start=%q callback=%q", scimPrefix, authPrefix, hostedStart, hostedCallback)
	}
	consoleConsts, err := extractStringConsts(filepath.Join(root, "internal", "service", "project_console.go"))
	if err != nil {
		return nil, err
	}
	consolePrefix := consoleConsts["ConsolePagePath"]
	if consolePrefix == "" {
		return nil, fmt.Errorf("missing ConsolePagePath const")
	}
	appConsts, err := extractStringConsts(filepath.Join(root, "internal", "app", "routes.go"))
	if err != nil {
		return nil, err
	}
	companyReturn := appConsts["companyReturnPath"]
	if companyReturn == "" {
		return nil, fmt.Errorf("missing companyReturnPath const")
	}
	for _, method := range []string{"GET", "POST"} {
		routes = append(routes, httpRouteDoc{
			Path: method + " " + companyReturn, Auth: "browser", Surface: "Company sign-in",
			Description: "Where a tenant's identity provider sends people back to",
		})
	}
	codePageConsts, err := extractStringConsts(filepath.Join(root, "internal", "app", "ui", "code_page.go"))
	if err != nil {
		return nil, err
	}
	codePagePath := codePageConsts["CodePagePath"]
	if codePagePath == "" {
		return nil, fmt.Errorf("missing CodePagePath const")
	}
	routes = append(routes,
		httpRouteDoc{Path: hostedStart + "{provider}", Auth: "browser", Surface: "Hosted OAuth", Description: "Start hosted OAuth sign-in"},
		httpRouteDoc{Path: hostedCallback + "{provider}", Auth: "browser", Surface: "Hosted OAuth", Description: "Complete hosted OAuth callback"},
		httpRouteDoc{Path: codePagePath, Auth: "browser", Surface: "Hosted OAuth", Description: "Hosted OAuth code-display page"},
		httpRouteDoc{Path: scimPrefix + "*", Auth: "SCIM bearer token", Surface: "SCIM 2.0", Description: "Inbound SCIM 2.0 user provisioning"},
		httpRouteDoc{Path: consolePrefix + "*", Auth: "browser (session in page RPCs)", Surface: "Project console", Description: "Hosted project console UI"},
		httpRouteDoc{Path: authPrefix + "*", Auth: "browser", Surface: "Auth UI", Description: "Hosted auth UI & magic-link landing"},
	)

	sort.Slice(routes, func(i, j int) bool { return routes[i].Path < routes[j].Path })
	return routes, nil
}

func extractHealthPaths(path string) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	var out []string
	ast.Inspect(file, func(n ast.Node) bool {
		cc, ok := n.(*ast.CaseClause)
		if !ok {
			return true
		}
		for _, expr := range cc.List {
			if s, ok := stringLit(expr); ok && strings.HasPrefix(s, "/") && s != "/" {
				out = append(out, s)
			}
		}
		return true
	})
	if len(out) == 0 {
		return nil, fmt.Errorf("no health routes found in %s", path)
	}
	return out, nil
}

func extractMuxStringHandles(path, ident string) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	var out []string
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || (sel.Sel.Name != "Handle" && sel.Sel.Name != "HandleFunc") {
			return true
		}
		recv, ok := sel.X.(*ast.Ident)
		if !ok || recv.Name != ident {
			return true
		}
		if s, ok := stringLit(call.Args[0]); ok {
			out = append(out, s)
		}
		return true
	})
	if len(out) == 0 {
		return nil, fmt.Errorf("no %s routes found in %s", ident, path)
	}
	return out, nil
}

func extractStringConsts(path string) (map[string]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	out := map[string]string{}
	ast.Inspect(file, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok || len(vs.Names) == 0 {
			return true
		}
		for i, name := range vs.Names {
			if i < len(vs.Values) {
				if s, ok := evalStringExpr(vs.Values[i], out); ok {
					out[name.Name] = s
				}
			}
		}
		return true
	})
	return out, nil
}

func evalStringExpr(expr ast.Expr, known map[string]string) (string, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		return stringLit(e)
	case *ast.Ident:
		s, ok := known[e.Name]
		return s, ok
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		l, ok1 := evalStringExpr(e.X, known)
		r, ok2 := evalStringExpr(e.Y, known)
		if ok1 && ok2 {
			return l + r, true
		}
	}
	return "", false
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
}
