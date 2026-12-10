package docs_test

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	_ "github.com/elloloop/identity/gen/go/identity/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/dynamicpb"
)

var (
	astroCodeBlockRe  = regexp.MustCompile(`(?s)<Code\b([^>]*)code=\{` + "`" + `(.*?)` + "`" + `\}([^>]*)/?>`)
	astroTokenRe      = regexp.MustCompile(`(?s)<h[1-6][^>]*>|<Code\b[^>]*code=\{` + "`" + `.*?` + "`" + `\}[^>]*/?>`)
	codeLangAttrRe    = regexp.MustCompile(`\blang="([^"]*)"`)
	codeTitleAttrRe   = regexp.MustCompile(`\btitle="([^"]*)"`)
	mdCodeFenceRe     = regexp.MustCompile("(?s)```[^\\n]*\\n(.*?)```")
	curlCallSplitRe   = regexp.MustCompile(`(?m)\bcurl\b`)
	curlDataSingleRe  = regexp.MustCompile(`(?s)(?:-d|--data(?:-raw)?)\s+'([^']*)'`)
	curlDataDoubleRe  = regexp.MustCompile(`(?s)(?:-d|--data(?:-raw)?)\s+"((?:\\.|[^"\\])*)"`)
	shellVarRe        = regexp.MustCompile(`\$\{?[A-Za-z0-9_]+\}?`)
	bashStringSplice  = regexp.MustCompile(`'"\$[A-Za-z0-9_]+"'`)
	fetchCallRe       = regexp.MustCompile(`(?s)fetch\(\s*"(/identity\.v1\.IdentityService/([A-Za-z0-9_]+))"[^` + "`" + `]*?JSON\.stringify\(\s*\{`)
	jsPropNameRe      = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\s*(?::|,|$)`)
	trailingEllipsis  = regexp.MustCompile(`,\s*\.\.\.\s*([}\]])`)
	leadingEllipsis   = regexp.MustCompile(`([{\[])\s*\.\.\.\s*,`)
	protoMethodURLRe  = regexp.MustCompile(`/identity\.v1\.IdentityService/([A-Za-z0-9_]+)`)
	bareServiceNameRe = regexp.MustCompile(`identity\.v1\.([A-Za-z0-9_]+)`)
)

// TestProtoRPCsCoveredInDocs enforces bidirectional coverage from
// identity.proto to generated docs/OpenAPI catalogs and grpc.astro.
func TestProtoRPCsCoveredInDocs(t *testing.T) {
	root := repoRoot(t)
	fd, err := protoregistry.GlobalFiles.FindFileByPath("identity/v1/identity.proto")
	if err != nil {
		t.Fatalf("load proto descriptor: %v", err)
	}

	var svcPayload struct {
		Services []struct {
			Name string `json:"name"`
			RPCs []struct {
				Name      string `json:"name"`
				Procedure string `json:"procedure"`
			} `json:"rpcs"`
		} `json:"services"`
		HTTPRoutes []struct {
			Path string `json:"path"`
		} `json:"httpRoutes"`
	}
	raw, err := os.ReadFile(filepath.Join(root, "docs-site", "src", "data", "generated", "services.json"))
	if err != nil {
		t.Fatalf("read services.json: %v", err)
	}
	if err := json.Unmarshal(raw, &svcPayload); err != nil {
		t.Fatalf("parse services.json: %v", err)
	}

	documented := map[string]bool{}
	for _, s := range svcPayload.Services {
		for _, r := range s.RPCs {
			documented[r.Name] = true
		}
	}

	grpcPage, err := os.ReadFile(filepath.Join(root, "docs-site", "src", "pages", "docs", "api-reference", "grpc.astro"))
	if err != nil {
		t.Fatalf("read grpc.astro: %v", err)
	}
	if !strings.Contains(string(grpcPage), "generated/services.json") {
		t.Error("grpc.astro must import docs-site/src/data/generated/services.json rather than hand-coding RPC tables")
	}

	openapiBytes, err := os.ReadFile(filepath.Join(root, "gen", "openapi", "identity.openapi.yaml"))
	if err != nil {
		t.Fatalf("read OpenAPI spec: %v", err)
	}
	openapi := string(openapiBytes)

	svcs := fd.Services()
	if svcs.Len() != 1 {
		t.Fatalf("expected 1 service in identity.proto, got %d", svcs.Len())
	}
	methods := svcs.Get(0).Methods()
	for i := range methods.Len() {
		name := string(methods.Get(i).Name())
		if !documented[name] {
			t.Errorf("proto RPC %s missing from services.json — run `make docs-gen`", name)
		}
		proc := fmt.Sprintf("/%s/%s:", svcs.Get(0).FullName(), name)
		if !strings.Contains(openapi, proc) {
			t.Errorf("gen/openapi/identity.openapi.yaml missing %s — run `make generate`", proc)
		}
	}
	if len(svcPayload.HTTPRoutes) == 0 {
		t.Error("services.json has zero httpRoutes")
	}
}

// TestDocsCurlPayloadsMatchProto validates every Connect JSON curl request body
// in docs-site and docs/ against the compiled protobuf request message.
func TestDocsCurlPayloadsMatchProto(t *testing.T) {
	root := repoRoot(t)
	fd, err := protoregistry.GlobalFiles.FindFileByPath("identity/v1/identity.proto")
	if err != nil {
		t.Fatalf("load proto descriptor: %v", err)
	}
	methods := map[string]protoreflect.MethodDescriptor{}
	svcs := fd.Services()
	for i := range svcs.Len() {
		ms := svcs.Get(i).Methods()
		for j := range ms.Len() {
			m := ms.Get(j)
			methods[string(m.Name())] = m
		}
	}

	var violations []string
	checked := 0
	for _, df := range collectDocs(t, root) {
		if df.relPath != filepath.Join("docs", "UPGRADE.md") {
			for _, m := range bareServiceNameRe.FindAllStringSubmatch(df.text, -1) {
				if m[1] != "IdentityService" {
					violations = append(violations, df.relPath+": references unknown proto service identity.v1."+m[1])
				}
			}
		}

		isAstro := filepath.Ext(df.relPath) == ".astro"
		for _, blk := range extractCodeBlocks(df.text, isAstro) {
			for _, cmd := range splitCurlCommands(blk) {
				pm := protoMethodURLRe.FindStringSubmatch(cmd)
				if pm == nil {
					continue
				}
				md, ok := methods[pm[1]]
				if !ok {
					continue
				}
				dm := extractCurlJSON(cmd)
				if dm == "" {
					continue
				}
				checked++
				normalized := bashStringSplice.ReplaceAllString(dm, `"placeholder"`)
				msg := dynamicpb.NewMessage(md.Input())
				if err := protojson.Unmarshal([]byte(normalized), msg); err != nil {
					violations = append(violations, fmt.Sprintf("%s: curl %s JSON fails protojson validation: %v", df.relPath, pm[1], err))
				}
			}
			for _, f := range extractFetchObjectKeys(blk) {
				md, ok := methods[f.method]
				if !ok {
					violations = append(violations, fmt.Sprintf("%s: unknown fetch RPC %s", df.relPath, f.method))
					continue
				}
				for _, k := range f.keys {
					if !hasProtoField(md.Input().Fields(), k) {
						violations = append(violations, fmt.Sprintf("%s: fetch %s JSON body uses unknown field %q for %s", df.relPath, f.method, k, md.Input().FullName()))
					}
				}
				checked++
			}
		}
	}
	if checked == 0 {
		t.Fatal("checked zero curl/fetch JSON payloads; extractor is broken")
	}
	if len(violations) > 0 {
		sort.Strings(violations)
		t.Fatalf("documented curl/fetch payloads diverge from identity.proto:\n  - %s", strings.Join(violations, "\n  - "))
	}
	t.Logf("validated %d request curl/fetch payloads", checked)
}

// TestDocsResponsePayloadsMatchProto validates concrete JSON blocks paired with
// Connect RPC calls against the protobuf Output (or Input when titled request).
func TestDocsResponsePayloadsMatchProto(t *testing.T) {
	root := repoRoot(t)
	methods, err := loadIdentityMethods()
	if err != nil {
		t.Fatal(err)
	}

	var violations []string
	checked := 0
	for _, df := range collectDocs(t, root) {
		if filepath.Ext(df.relPath) != ".astro" {
			continue
		}
		var lastMethod protoreflect.MethodDescriptor
		for _, tok := range astroTokenRe.FindAllString(df.text, -1) {
			if strings.HasPrefix(tok, "<h") {
				lastMethod = nil
				continue
			}
			m := astroCodeBlockRe.FindStringSubmatch(tok)
			if m == nil {
				continue
			}
			attrs := m[1] + " " + m[3]
			lang := matchAttr(codeLangAttrRe, attrs)
			title := strings.ToLower(matchAttr(codeTitleAttrRe, attrs))
			body := unescapeAstro(m[2])
			if md, seenNonRPC := lastConnectMethod(body, methods); md != nil || seenNonRPC {
				lastMethod = md
				continue
			}
			if lang != "json" || lastMethod == nil {
				continue
			}
			target := lastMethod.Output()
			kind := "response"
			if strings.Contains(title, "request") {
				target = lastMethod.Input()
				kind = "request"
			}
			cleaned := cleanEllipsisJSON(body)
			checked++
			msg := dynamicpb.NewMessage(target)
			if err := protojson.Unmarshal([]byte(cleaned), msg); err != nil {
				violations = append(violations, fmt.Sprintf("%s: JSON %s after %s fails protojson validation: %v", df.relPath, kind, lastMethod.Name(), err))
			}
		}
	}
	if checked == 0 {
		t.Fatal("checked zero JSON response blocks; extractor is broken")
	}
	if len(violations) > 0 {
		sort.Strings(violations)
		t.Fatalf("documented JSON responses diverge from identity.proto:\n  - %s", strings.Join(violations, "\n  - "))
	}
	t.Logf("validated %d paired response/request JSON blocks", checked)
}

// TestMuxRoutesCoveredInServicesJSON walks all non-test Go files in
// internal/app and cmd/identity and asserts every ServeMux registration maps
// either to IdentityService or to an entry in services.json httpRoutes.
func TestMuxRoutesCoveredInServicesJSON(t *testing.T) {
	root := repoRoot(t)
	var svcPayload struct {
		Services []struct {
			FullName string `json:"fullName"`
		} `json:"services"`
		HTTPRoutes []struct {
			Path string `json:"path"`
		} `json:"httpRoutes"`
	}
	raw, err := os.ReadFile(filepath.Join(root, "docs-site", "src", "data", "generated", "services.json"))
	if err != nil {
		t.Fatalf("read services.json: %v", err)
	}
	if err := json.Unmarshal(raw, &svcPayload); err != nil {
		t.Fatalf("parse services.json: %v", err)
	}
	consts, sliceConsts := collectMuxPathConsts(t, root)
	registered := collectServeMuxRoutes(t, root, consts, sliceConsts)
	if len(registered) == 0 {
		t.Fatal("found zero ServeMux registrations; AST scanner is broken")
	}
	var missing []string
	for _, r := range registered {
		if !routeCoveredByServices(r, svcPayload.Services, svcPayload.HTTPRoutes) {
			missing = append(missing, r)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		t.Fatalf("ServeMux routes missing from services.json:\n  - %s", strings.Join(missing, "\n  - "))
	}
}

func loadIdentityMethods() (map[string]protoreflect.MethodDescriptor, error) {
	fd, err := protoregistry.GlobalFiles.FindFileByPath("identity/v1/identity.proto")
	if err != nil {
		return nil, fmt.Errorf("load proto descriptor: %w", err)
	}
	methods := map[string]protoreflect.MethodDescriptor{}
	svcs := fd.Services()
	for i := range svcs.Len() {
		ms := svcs.Get(i).Methods()
		for j := range ms.Len() {
			m := ms.Get(j)
			methods[string(m.Name())] = m
		}
	}
	return methods, nil
}

func extractCurlJSON(cmd string) string {
	// Collapse valid bash `'...' "$VAR" '...'` string splices before locating single-quoted -d.
	normalized := bashStringSplice.ReplaceAllString(cmd, `placeholder`)
	if m := curlDataSingleRe.FindStringSubmatch(normalized); m != nil {
		return m[1]
	}
	if m := curlDataDoubleRe.FindStringSubmatch(cmd); m != nil {
		if strings.HasPrefix(strings.TrimSpace(m[1]), "$(") {
			return ""
		}
		unescaped := strings.ReplaceAll(m[1], `\"`, `"`)
		unescaped = strings.ReplaceAll(unescaped, `\\`, `\`)
		return shellVarRe.ReplaceAllString(unescaped, "placeholder")
	}
	return ""
}

type fetchCall struct {
	method string
	keys   []string
}

func extractFetchObjectKeys(blk string) []fetchCall {
	var out []fetchCall
	for _, loc := range fetchCallRe.FindAllStringSubmatchIndex(blk, -1) {
		method := blk[loc[4]:loc[5]]
		bodyStart := loc[1] - 1 // '{' of JSON.stringify({ ... })
		depth, end := 0, -1
		for i := bodyStart; i < len(blk); i++ {
			switch blk[i] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					end = i
					i = len(blk)
				}
			}
		}
		if end == -1 {
			continue
		}
		inner := blk[bodyStart+1 : end]
		var keys []string
		for line := range strings.SplitSeq(inner, "\n") {
			if m := jsPropNameRe.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
				keys = append(keys, m[1])
			}
		}
		if len(keys) > 0 {
			out = append(out, fetchCall{method: method, keys: keys})
		}
	}
	return out
}

func hasProtoField(fields protoreflect.FieldDescriptors, key string) bool {
	for i := range fields.Len() {
		f := fields.Get(i)
		if string(f.Name()) == key || f.JSONName() == key {
			return true
		}
	}
	return false
}

func matchAttr(re *regexp.Regexp, attrs string) string {
	if m := re.FindStringSubmatch(attrs); m != nil {
		return m[1]
	}
	return ""
}

func unescapeAstro(s string) string {
	s = strings.ReplaceAll(s, `\\`, `\`)
	s = strings.ReplaceAll(s, "\\`", "`")
	return strings.ReplaceAll(s, `\$`, `$`)
}

func cleanEllipsisJSON(s string) string {
	s = trailingEllipsis.ReplaceAllString(s, `$1`)
	return leadingEllipsis.ReplaceAllString(s, `$1`)
}

func lastConnectMethod(body string, methods map[string]protoreflect.MethodDescriptor) (md protoreflect.MethodDescriptor, nonRPC bool) {
	cmds := splitCurlCommands(body)
	if len(cmds) == 0 {
		return nil, false
	}
	for _, cmd := range cmds {
		if pm := protoMethodURLRe.FindStringSubmatch(cmd); pm != nil {
			md = methods[pm[1]]
			nonRPC = false
		} else {
			md = nil
			nonRPC = true
		}
	}
	return md, nonRPC
}

func extractCodeBlocks(text string, isAstro bool) []string {
	var blocks []string
	if isAstro {
		for _, m := range astroCodeBlockRe.FindAllStringSubmatch(text, -1) {
			blocks = append(blocks, unescapeAstro(m[2]))
		}
		return blocks
	}
	for _, m := range mdCodeFenceRe.FindAllStringSubmatch(text, -1) {
		blocks = append(blocks, m[1])
	}
	return blocks
}

func routeCoveredByServices(route string, svcs []struct {
	FullName string `json:"fullName"`
}, httpRoutes []struct {
	Path string `json:"path"`
},
) bool {
	for _, s := range svcs {
		if route == "/"+s.FullName+"/" {
			return true
		}
	}
	for _, r := range httpRoutes {
		if r.Path == route || strings.HasSuffix(r.Path, "*") && strings.HasPrefix(route, strings.TrimSuffix(r.Path, "*")) {
			return true
		}
		if idx := strings.Index(r.Path, "{"); idx != -1 && strings.HasPrefix(route, r.Path[:idx]) {
			return true
		}
	}
	return false
}

func collectMuxPathConsts(t *testing.T, root string) (consts map[string]string, slices map[string][]string) {
	t.Helper()
	consts = map[string]string{}
	slices = map[string][]string{}
	dirs := []string{
		filepath.Join(root, "internal", "service"),
		filepath.Join(root, "internal", "middleware"),
		filepath.Join(root, "internal", "app"),
		filepath.Join(root, "internal", "app", "ui"),
		filepath.Join(root, "pkg", "samlidp"),
	}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("readdir %s: %v", dir, err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			parseConstsAndSlices(t, filepath.Join(dir, e.Name()), consts, slices)
		}
	}
	// Resolve second pass for constants referencing earlier files (e.g. OIDCDiscoveryPath).
	for _, dir := range dirs {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".go") && !strings.HasSuffix(e.Name(), "_test.go") {
				parseConstsAndSlices(t, filepath.Join(dir, e.Name()), consts, slices)
			}
		}
	}
	return consts, slices
}

func parseConstsAndSlices(t *testing.T, path string, consts map[string]string, slices map[string][]string) {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	ast.Inspect(file, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i, id := range vs.Names {
			if i >= len(vs.Values) {
				continue
			}
			if s, ok := evalPathExpr(vs.Values[i], consts); ok {
				consts[id.Name] = s
			} else if items := evalStringSlice(vs.Values[i], consts); len(items) > 0 {
				slices[id.Name] = items
			}
		}
		return true
	})
}

func evalPathExpr(expr ast.Expr, consts map[string]string) (string, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(e.Value)
		return s, err == nil
	case *ast.Ident:
		s, ok := consts[e.Name]
		return s, ok
	case *ast.SelectorExpr:
		s, ok := consts[e.Sel.Name]
		return s, ok
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		l, ok1 := evalPathExpr(e.X, consts)
		r, ok2 := evalPathExpr(e.Y, consts)
		if ok1 && ok2 {
			return l + r, true
		}
	}
	return "", false
}

func evalStringSlice(expr ast.Expr, consts map[string]string) []string {
	cl, ok := expr.(*ast.CompositeLit)
	if !ok {
		return nil
	}
	var out []string
	for _, elt := range cl.Elts {
		if s, ok := evalPathExpr(elt, consts); ok {
			out = append(out, s)
		}
	}
	return out
}

func collectServeMuxRoutes(t *testing.T, root string, consts map[string]string, sliceConsts map[string][]string) []string {
	t.Helper()
	var routes []string
	for _, dir := range []string{filepath.Join(root, "internal", "app"), filepath.Join(root, "cmd", "identity")} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("readdir %s: %v", dir, err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, e.Name()), nil, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", e.Name(), err)
			}
			localLoops := collectRangeSlices(file, consts, sliceConsts)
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
				if !ok || (recv.Name != "mux" && recv.Name != "metricsMux") {
					return true
				}
				if s, ok := evalPathExpr(call.Args[0], consts); ok {
					routes = append(routes, s)
					return true
				}
				if id, ok := call.Args[0].(*ast.Ident); ok {
					if items := localLoops[id.Name]; len(items) > 0 {
						routes = append(routes, items...)
						return true
					}
					if id.Name == "path" {
						// Connect generated service handler tuple: path, _ := identityconnectgen.NewIdentityServiceHandler(...)
						routes = append(routes, "/identity.v1.IdentityService/")
						return true
					}
					t.Errorf("%s: unresolved mux.%s target %q", e.Name(), sel.Sel.Name, id.Name)
				}
				return true
			})
		}
	}
	return routes
}

func collectRangeSlices(file *ast.File, consts map[string]string, sliceConsts map[string][]string) map[string][]string {
	out := map[string][]string{}
	ast.Inspect(file, func(n ast.Node) bool {
		rs, ok := n.(*ast.RangeStmt)
		if !ok {
			return true
		}
		valID, ok := rs.Value.(*ast.Ident)
		if !ok {
			return true
		}
		var items []string
		switch x := rs.X.(type) {
		case *ast.Ident:
			items = sliceConsts[x.Name]
		case *ast.CompositeLit:
			items = evalStringSlice(x, consts)
		}
		if len(items) > 0 {
			out[valID.Name] = append(out[valID.Name], items...)
		}
		return true
	})
	return out
}

func splitCurlCommands(block string) []string {
	locs := curlCallSplitRe.FindAllStringIndex(block, -1)
	if len(locs) == 0 {
		return nil
	}
	cmds := make([]string, 0, len(locs))
	for i, loc := range locs {
		end := len(block)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		cmds = append(cmds, block[loc[0]:end])
	}
	return cmds
}
