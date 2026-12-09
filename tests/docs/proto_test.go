package docs_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	_ "github.com/elloloop/identity/gen/go/identity/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/dynamicpb"
)

var (
	astroCodeBlockRe  = regexp.MustCompile(`(?s)code=\{` + "`" + `(.*?)` + "`" + `\}`)
	mdCodeFenceRe     = regexp.MustCompile("(?s)```[^\\n]*\\n(.*?)```")
	curlCallSplitRe   = regexp.MustCompile(`(?m)\bcurl\b`)
	curlDataSingleRe  = regexp.MustCompile(`(?s)(?:-d|--data(?:-raw)?)\s+'([^']*)'`)
	bashStringSplice  = regexp.MustCompile(`'"\$[A-Za-z0-9_]+"'`)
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
		}
	}
	if checked == 0 {
		t.Fatal("checked zero curl JSON payloads; extractor is broken")
	}
	if len(violations) > 0 {
		sort.Strings(violations)
		t.Fatalf("documented curl payloads diverge from identity.proto:\n  - %s", strings.Join(violations, "\n  - "))
	}
}

func extractCurlJSON(cmd string) string {
	// Collapse valid bash `'...' "$VAR" '...'` string splices before locating single-quoted -d.
	normalized := bashStringSplice.ReplaceAllString(cmd, `placeholder`)
	m := curlDataSingleRe.FindStringSubmatch(normalized)
	if m == nil {
		return ""
	}
	return m[1]
}

func extractCodeBlocks(text string, isAstro bool) []string {
	var blocks []string
	if isAstro {
		for _, m := range astroCodeBlockRe.FindAllStringSubmatch(text, -1) {
			s := strings.ReplaceAll(m[1], `\\`, `\`)
			s = strings.ReplaceAll(s, "\\`", "`")
			s = strings.ReplaceAll(s, `\$`, `$`)
			blocks = append(blocks, s)
		}
		return blocks
	}
	for _, m := range mdCodeFenceRe.FindAllStringSubmatch(text, -1) {
		blocks = append(blocks, m[1])
	}
	return blocks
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
