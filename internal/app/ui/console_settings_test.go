package ui

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
)

// How the console's script says what it offers.
var (
	drawnSection  = regexp.MustCompile(`(?m)^    (\w+): \{$`)
	drawnField    = regexp.MustCompile(`\bkey: '(\w+)'|\bpolicySwitch\('(\w+)'|\bpolicy(Source)\(`)
	describedName = regexp.MustCompile(`(\w+): '`)
	onOnePage     = regexp.MustCompile(`\bsections: \[([^\]]+)\]`)
	quotedName    = regexp.MustCompile(`'(\w+)'`)
	rangeOf       = regexp.MustCompile(`\bpolicyRange\('([^']+)'\)`)
)

// TestTheConsoleOffersWhatTheServerHas holds the page to the server's own list of settings, both ways. A field whose
// setting is gone is refused on saving, or stops the whole page where it asks for a range; and a setting without a field
// is one that no owner can change here.
func TestTheConsoleOffersWhatTheServerHas(t *testing.T) {
	script := servedConsole(t).script
	catalog, err := service.DescribeProjectSettings()
	if err != nil {
		t.Fatal(err)
	}
	drawn := drawnByHand(t, script)

	for name, keys := range drawn {
		for _, key := range keys {
			if !slices.ContainsFunc(catalog.Settings, func(s service.ProjectSetting) bool { return standsIn(s.Path, name, key) }) {
				t.Errorf("the page has a field for %s.%s, which the server does not know", name, key)
			}
		}
	}
	for _, setting := range catalog.Settings {
		keys, byHand := drawn[setting.Section]
		if byHand && !slices.ContainsFunc(keys, func(key string) bool { return standsIn(setting.Path, setting.Section, key) }) {
			t.Errorf("the page has no field for %s", setting.Path)
		}
	}
	for _, asked := range rangeOf.FindAllStringSubmatch(script, -1) {
		if !slices.ContainsFunc(config.PolicyValues(), func(v config.PolicyValue) bool { return v.Path == asked[1] }) {
			t.Errorf("the page asks for the range of %s, which the server does not tell it", asked[1])
		}
	}

	described := blockOf(t, script, "const DESCRIBED = Object.freeze({", "}")
	var fromTheServer, onPages []string
	for _, one := range describedName.FindAllStringSubmatch(described, -1) {
		fromTheServer = append(fromTheServer, one[1])
	}
	for _, page := range onOnePage.FindAllStringSubmatch(script, -1) {
		for _, name := range quotedName.FindAllStringSubmatch(page[1], -1) {
			onPages = append(onPages, name[1])
		}
	}
	offered := slices.Clone(fromTheServer)
	for name := range drawn {
		offered = append(offered, name)
	}
	var owners []string
	for _, section := range catalog.Sections {
		if section.MemberEditable {
			owners = append(owners, section.Name)
		}
	}
	for what, names := range map[string][]string{"offers": offered, "shows on its pages": onPages} {
		slices.Sort(names)
		slices.Sort(owners)
		if !slices.Equal(names, owners) {
			t.Errorf("the page %s the sections %v, and an owner may change %v", what, names, owners)
		}
	}
}

// drawnByHand are the sections that the page itself knows the fields of, with the key of each field.
func drawnByHand(t *testing.T, script string) map[string][]string {
	t.Helper()
	block := blockOf(t, script, "const SECTIONS = Object.freeze({", "\n  });")
	drawn := map[string][]string{}
	heads := drawnSection.FindAllStringSubmatchIndex(block, -1)
	for i, head := range heads {
		end := len(block)
		if i+1 < len(heads) {
			end = heads[i+1][0]
		}
		name := block[head[2]:head[3]]
		for _, field := range drawnField.FindAllStringSubmatch(block[head[1]:end], -1) {
			drawn[name] = append(drawn[name], field[1]+field[2]+strings.ToLower(field[3]))
		}
	}
	return drawn
}

// blockOf is what stands in the script from start to the end that follows it.
func blockOf(t *testing.T, script, start, end string) string {
	t.Helper()
	_, rest, starts := strings.Cut(script, start)
	block, _, ends := strings.Cut(rest, end)
	if !starts || !ends {
		t.Fatalf("the page has no block that starts with %q", start)
	}
	return block
}

// standsIn says whether a setting is the value at section.key, or a part of it.
func standsIn(path, section, key string) bool {
	whole := section + "." + key
	return path == whole || strings.HasPrefix(path, whole+".")
}
