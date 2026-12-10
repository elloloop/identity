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
	"google.golang.org/protobuf/reflect/protoregistry"
)

type rpcDoc struct {
	Name        string `json:"name"`
	Procedure   string `json:"procedure"`
	Request     string `json:"request"`
	Response    string `json:"response"`
	Group       string `json:"group"`
	Auth        string `json:"auth"`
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
	Services   []serviceDoc   `json:"services"`
	HTTPRoutes []httpRouteDoc `json:"httpRoutes"`
}

func generateServices(root string) (servicesPayload, error) {
	fd, err := protoregistry.GlobalFiles.FindFileByPath("identity/v1/identity.proto")
	if err != nil {
		return servicesPayload{}, fmt.Errorf("load identity.proto descriptor: %w", err)
	}
	comments, err := parseIdentityProtoComments(filepath.Join(root, "proto", "identity", "v1", "identity.proto"))
	if err != nil {
		return servicesPayload{}, err
	}
	authInfo, err := parseIdentityAuthInfo(root)
	if err != nil {
		return servicesPayload{}, err
	}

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
			rpcs = append(rpcs, rpcDoc{
				Name:        name,
				Procedure:   proc,
				Request:     string(m.Input().Name()),
				Response:    string(m.Output().Name()),
				Group:       classifyRPCGroup(name, authInfo),
				Auth:        classifyRPCAuth(name, proc, authInfo),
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

	routes, err := extractIdentityHTTPRoutes(root)
	if err != nil {
		return servicesPayload{}, err
	}
	return servicesPayload{
		Package:    string(fd.Package()),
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

type handlerAuthInfo struct {
	exempt         map[string]bool
	tenantOperator map[string]bool
	controlAdmin   map[string]bool
	projectAdmin   map[string]bool
	console        map[string]bool
	serviceKey     map[string]bool
}

func parseIdentityAuthInfo(root string) (handlerAuthInfo, error) {
	info := handlerAuthInfo{
		exempt:         map[string]bool{},
		tenantOperator: map[string]bool{},
		controlAdmin:   map[string]bool{},
		projectAdmin:   map[string]bool{},
		console:        map[string]bool{},
		serviceKey:     map[string]bool{},
	}
	if err := collectAuthExemptPaths(filepath.Join(root, "internal", "middleware", "auth.go"), info.exempt); err != nil {
		return info, err
	}
	if err := collectTenantOperatorProcedures(filepath.Join(root, "internal", "app", "app.go"), info.tenantOperator); err != nil {
		return info, err
	}
	serviceAdmins, err := collectServiceAdminMethods(filepath.Join(root, "internal", "service"))
	if err != nil {
		return info, err
	}
	if err := collectConnectMethodAuth(filepath.Join(root, "internal", "connect"), serviceAdmins, &info); err != nil {
		return info, err
	}
	return info, nil
}

func collectAuthExemptPaths(path string, out map[string]bool) error {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	ast.Inspect(file, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok || len(vs.Names) == 0 || vs.Names[0].Name != "AuthExemptPaths" {
			return true
		}
		for _, v := range vs.Values {
			ast.Inspect(v, func(inner ast.Node) bool {
				kv, ok := inner.(*ast.KeyValueExpr)
				if !ok {
					return true
				}
				if s, ok := stringLit(kv.Key); ok && strings.HasPrefix(s, "/identity.v1.") {
					out[s] = true
				}
				return true
			})
		}
		return false
	})
	if len(out) == 0 {
		return fmt.Errorf("no RPC paths parsed from AuthExemptPaths in %s", path)
	}
	return nil
}

func collectTenantOperatorProcedures(path string, out map[string]bool) error {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	const prefix = "IdentityService"
	const suffix = "Procedure"
	ast.Inspect(file, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok || len(vs.Names) == 0 || vs.Names[0].Name != "TenantOperatorProcedures" {
			return true
		}
		for _, v := range vs.Values {
			ast.Inspect(v, func(inner ast.Node) bool {
				sel, ok := inner.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				name := sel.Sel.Name
				if strings.HasPrefix(name, prefix) && strings.HasSuffix(name, suffix) {
					rpcName := strings.TrimSuffix(strings.TrimPrefix(name, prefix), suffix)
					out["/identity.v1.IdentityService/"+rpcName] = true
				}
				return true
			})
		}
		return false
	})
	if len(out) == 0 {
		return fmt.Errorf("no procedures parsed from TenantOperatorProcedures in %s", path)
	}
	return nil
}

func collectServiceAdminMethods(serviceDir string) (map[string]bool, error) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, serviceDir, func(fi os.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", serviceDir, err)
	}
	adminMethods := map[string]bool{}
	for _, pkg := range pkgs {
		for _, file := range pkg.Files {
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Recv == nil || fn.Body == nil || !fn.Name.IsExported() {
					continue
				}
				if callsAnyIdentOrSel(fn.Body, map[string]bool{
					"requireAdmin":       true,
					"requireAdminChange": true,
					"requireAdminActor":  true,
				}) {
					adminMethods[fn.Name.Name] = true
				}
			}
		}
	}
	return adminMethods, nil
}

func callsAnyIdentOrSel(body *ast.BlockStmt, targets map[string]bool) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch f := call.Fun.(type) {
		case *ast.Ident:
			if targets[f.Name] {
				found = true
			}
		case *ast.SelectorExpr:
			if targets[f.Sel.Name] {
				found = true
			}
		}
		return !found
	})
	return found
}

func collectConnectMethodAuth(connectDir string, serviceAdmins map[string]bool, info *handlerAuthInfo) error {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, connectDir, func(fi os.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		return fmt.Errorf("parse %s: %w", connectDir, err)
	}
	for _, pkg := range pkgs {
		for _, file := range pkg.Files {
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Recv == nil || fn.Body == nil || !recvIsIdentityHandler(fn.Recv) {
					continue
				}
				inspectHandlerBody(fn.Name.Name, fn.Body, serviceAdmins, info)
			}
		}
	}
	return nil
}

func recvIsIdentityHandler(fl *ast.FieldList) bool {
	if len(fl.List) == 0 {
		return false
	}
	star, ok := fl.List[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	id, ok := star.X.(*ast.Ident)
	return ok && id.Name == "IdentityHandler"
}

func inspectHandlerBody(method string, body *ast.BlockStmt, serviceAdmins map[string]bool, info *handlerAuthInfo) {
	ast.Inspect(body, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		switch sel.Sel.Name {
		case "controlAdmin", "adminSecret":
			info.controlAdmin[method] = true
		case "admin":
			if isHandlerField(sel.X) {
				info.projectAdmin[method] = true
			}
		case "console":
			if isHandlerField(sel.X) {
				info.console[method] = true
			}
		case "DirectoryKeyHeader", "ManagedChildReaderKeyHeader":
			info.serviceKey[method] = true
		default:
			if sub, ok := sel.X.(*ast.SelectorExpr); ok && isHandlerField(sub.X) && serviceAdmins[sel.Sel.Name] {
				info.projectAdmin[method] = true
			}
		}
		return true
	})
	if method == "LookupUsers" || method == "ClassifyAccounts" || method == "MatchTenantMemberPhones" || method == "GetManagedChildAuthorization" {
		info.serviceKey[method] = true
	}
}

func isHandlerField(expr ast.Expr) bool {
	id, ok := expr.(*ast.Ident)
	return ok && id.Name == "h"
}

func classifyRPCAuth(name, proc string, info handlerAuthInfo) string {
	switch {
	case info.tenantOperator[proc]:
		return "admin secret / platform admin / tenant_operator key"
	case info.controlAdmin[name]:
		return "admin secret or platform admin bearer"
	case info.serviceKey[name]:
		return "project machine credential"
	case !info.exempt[proc] && info.console[name]:
		return "bearer (project console + recent 2FA)"
	case !info.exempt[proc] && info.projectAdmin[name]:
		return "bearer (project admin)"
	case !info.exempt[proc]:
		return "bearer"
	case name == "GetCurrentUser":
		return "optional bearer"
	case name == "BeginPasskeyRegistration" || name == "CompletePasskeyRegistration":
		return "bearer or enrolment ticket"
	default:
		return "none / credential in body"
	}
}

func classifyRPCGroup(name string, info handlerAuthInfo) string {
	if info.controlAdmin[name] {
		return "Platform operator & control plane"
	}
	if info.console[name] {
		return "Project console"
	}
	for _, rule := range []struct {
		match func(string) bool
		group string
	}{
		{func(s string) bool {
			return strings.Contains(s, "NonHumanIdentity") || strings.Contains(s, "NonHumanIdentities")
		}, "Non-human identities & delegation"},
		{func(s string) bool {
			return strings.Contains(s, "OAuth") || strings.Contains(s, "OIDC") || s == "BeginOAuthLogin" || s == "OAuthLogin"
		}, "OAuth clients, OIDC & federated sign-in"},
		{func(s string) bool {
			return strings.Contains(s, "Passkey")
		}, "Passkey / WebAuthn"},
		{func(s string) bool {
			return strings.Contains(s, "Totp") || strings.Contains(s, "RecoveryCodes")
		}, "Two-factor (TOTP)"},
		{func(s string) bool {
			return strings.Contains(s, "QrLogin")
		}, "QR cross-device login"},
		{func(s string) bool {
			return strings.Contains(s, "EmailLoginCode") || strings.Contains(s, "MagicLink") ||
				strings.Contains(s, "Password") || strings.Contains(s, "Email") ||
				strings.Contains(s, "LinkedIdentit") || s == "LinkIdentity" || s == "UnlinkIdentity" ||
				s == "UsernameSignup" || s == "SignInAnonymously" || s == "UpgradeAnonymousAccount"
		}, "Authentication, passwordless & recovery"},
		{func(s string) bool {
			return strings.Contains(s, "Assurance")
		}, "Client assurance"},
		{func(s string) bool {
			return strings.Contains(s, "Phone") || strings.Contains(s, "IdentityVerification")
		}, "Phone & identity verification"},
		{func(s string) bool {
			return strings.Contains(s, "ParentalConsent") || strings.Contains(s, "ManagedChild") ||
				strings.Contains(s, "Guardian") || strings.Contains(s, "ManagedA") || s == "SubmitDateOfBirth"
		}, "Age gating, guardians & managed children"},
		{func(s string) bool {
			return strings.Contains(s, "Session") || strings.Contains(s, "Reauthentication") ||
				s == "Logout" || s == "RefreshToken" ||
				s == "SignOutEverywhere" || s == "GetCurrentUser" || s == "UpdateProfile" ||
				s == "SetAccountMarket" || s == "DeleteMyAccount" || s == "CancelAccountDeletion" ||
				s == "ExportMyData" || s == "MergeAccounts"
		}, "Sessions & self-service profile"},
		{func(s string) bool {
			return strings.Contains(s, "Tenant") || strings.Contains(s, "Domain")
		}, "Tenants, domains & invitations"},
		{func(s string) bool {
			return strings.Contains(s, "Group")
		}, "Groups"},
		{func(s string) bool {
			return strings.Contains(s, "LookupUsers") || strings.Contains(s, "ClassifyAccounts") ||
				strings.Contains(s, "MatchTenant") || strings.Contains(s, "AuditEvent") ||
				strings.Contains(s, "User") || strings.Contains(s, "Invitation") ||
				strings.Contains(s, "HelpRequest") || s == "RequestAdminHelp"
		}, "Users, directory & audit"},
	} {
		if rule.match(name) {
			return rule.group
		}
	}
	return "Other"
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

	oidcConsts, err := extractStringConsts(filepath.Join(root, "internal", "service", "oidc_provider.go"))
	if err != nil {
		return nil, err
	}
	for _, key := range []string{
		"OIDCDiscoveryPath", "OIDCAuthorizePath", "OIDCTokenPath",
		"OIDCUserInfoPath", "OIDCEndSessionPath", "OIDCJWKSPath",
		"OIDCSignInPagePath", "OIDCSignedOutPagePath",
	} {
		p := resolveOIDCPathConst(key, oidcConsts)
		if p == "" {
			return nil, fmt.Errorf("missing OIDC constant %s", key)
		}
		routes = append(routes, httpRouteDoc{Path: p, Auth: "OIDC client / browser", Surface: "OIDC & JWKS", Description: key})
	}

	nhiConsts, err := extractStringConsts(filepath.Join(root, "internal", "app", "non_human_identity_delegation.go"))
	if err != nil {
		return nil, err
	}
	for _, key := range []string{
		"nonHumanIdentityDelegationMetadataPath",
		"nonHumanIdentityDelegationAuthorizePath",
		"nonHumanIdentityDelegationTokenPath",
		"nonHumanIdentityDelegationIntrospectPath",
		"nonHumanIdentityDelegationRevokePath",
		"nonHumanIdentityDelegationConsentPath",
	} {
		p := nhiConsts[key]
		if p == "" {
			return nil, fmt.Errorf("missing delegation constant %s", key)
		}
		routes = append(routes, httpRouteDoc{Path: p, Auth: "OAuth client / browser", Surface: "Delegated OAuth", Description: key})
	}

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
	scimPrefix := authConsts["SCIMPathPrefix"]
	hostedPrefix := authConsts["hostedOAuthPrefix"]
	authPrefix := authConsts["authUIPrefix"]
	if scimPrefix == "" || hostedPrefix == "" || authPrefix == "" {
		return nil, fmt.Errorf("missing auth route prefix consts: scim=%q hosted=%q auth=%q", scimPrefix, hostedPrefix, authPrefix)
	}
	consoleConsts, err := extractStringConsts(filepath.Join(root, "internal", "service", "project_console.go"))
	if err != nil {
		return nil, err
	}
	consolePrefix := consoleConsts["ConsolePagePath"]
	if consolePrefix == "" {
		return nil, fmt.Errorf("missing ConsolePagePath const")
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
		httpRouteDoc{Path: hostedPrefix + "start/{provider}", Auth: "browser", Surface: "Hosted OAuth", Description: "Start hosted OAuth sign-in"},
		httpRouteDoc{Path: hostedPrefix + "callback/{provider}", Auth: "browser", Surface: "Hosted OAuth", Description: "Complete hosted OAuth callback"},
		httpRouteDoc{Path: codePagePath, Auth: "browser", Surface: "Hosted OAuth", Description: "Hosted OAuth code-display page"},
		httpRouteDoc{Path: scimPrefix + "*", Auth: "SCIM bearer token", Surface: "SCIM 2.0", Description: "Inbound SCIM 2.0 user provisioning"},
		httpRouteDoc{Path: consolePrefix + "*", Auth: "browser (session in page RPCs)", Surface: "Project console", Description: "Hosted project console UI"},
		httpRouteDoc{Path: authPrefix + "*", Auth: "browser", Surface: "Auth UI", Description: "Hosted auth UI & magic-link landing"},
	)

	sort.Slice(routes, func(i, j int) bool { return routes[i].Path < routes[j].Path })
	return routes, nil
}

func resolveOIDCPathConst(key string, consts map[string]string) string {
	if key == "OIDCDiscoveryPath" {
		if base := consts["OIDCIssuerPath"]; base != "" {
			return base + "/.well-known/openid-configuration"
		}
	}
	return consts[key]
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
