package docs_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/settings"
)

// companyPages are the pages that together have every field of a tenant's rule and every setting of the sections ways
// and look.
var companyPages = []string{
	tenantsPage, rulePage, connectionsPage, membersPage, directoryPage, auditPage, appsPage, settingsPage, messagesPage,
	looksPage, consolePage, staffPage, programsPage,
}

const (
	// ruleDefaults is where a project says what the rule of a new tenant is. The page on the rule has these settings, as
	// the fields they are.
	ruleDefaults = "ways.default_rule."

	doorTable     = "Field of a door"
	ruleTable     = "Field of the rule"
	settingsTable = "Setting"

	// companyWordsShown is the longest list of words a page repeats. A longer one is read from the server.
	companyWordsShown = 8
)

// TestEveryRuleAndSettingIsOnOnePage keeps a field of a tenant's rule and a setting of a product from being nowhere, or
// in two places that come to differ: each has one row on one of these pages, and the row says what the server says.
// A field that is added later has none until somebody writes it.
func TestEveryRuleAndSettingIsOnOnePage(t *testing.T) {
	t.Parallel()
	doors, fields, own := companyRowsBy{}, companyRowsBy{}, companyRowsBy{}
	for _, path := range companyPages {
		page := mustReadPage(t, path)
		doors.add(page, doorTable)
		fields.add(page, ruleTable)
		own.add(page, settingsTable)
	}
	maps.DeleteFunc(own, func(name string, _ []companyRow) bool { // The others are of sections that are older.
		return !strings.HasPrefix(name, "ways.") && !strings.HasPrefix(name, "look.")
	})

	t.Run("the fields of a rule", func(t *testing.T) {
		t.Parallel()
		for _, fault := range slices.Concat(doors.faults(companyFields(t, "DoorRule")), fields.faults(companyFields(t, "TenantRule"))) {
			t.Error(fault)
		}
	})

	t.Run("the settings", func(t *testing.T) {
		t.Parallel()
		var paths []string
		for _, row := range settings.Rows() {
			start, err := settings.Default(row.Path)
			require.NoError(t, err)
			field, ofRule := strings.CutPrefix(row.Path, ruleDefaults)
			on, name := own, row.Path
			if !ofRule {
				paths = append(paths, row.Path)
			} else {
				on, name = fields, field
				if door, inside, is := strings.Cut(field, "."); is && door != "non_human" && door != "programs" {
					on, name = doors, inside
				}
				assert.NotEmpty(t, on[name], "%s is no field that the page on the rule has", row.Path)
			}
			for _, at := range on[name] {
				for _, fault := range companyRowFaults(row, start, at.cells, ofRule) {
					t.Errorf("%s: %s: %s", at.page, name, fault)
				}
			}
		}
		for _, fault := range own.faults(paths) {
			t.Error(fault)
		}
	})
}

// companyRow is one row of a table, and the page it is on.
type companyRow struct {
	page  string
	cells []string
}

// companyRowsBy are the rows about each name.
type companyRowsBy map[string][]companyRow

// add takes the rows of a page's tables whose first heading is this one.
func (r companyRowsBy) add(page docFile, heading string) {
	for _, table := range companyTableRe.FindAllString(page.text, -1) {
		first := companyHeadRe.FindStringSubmatch(table)
		if first == nil || plainText(first[1]) != heading {
			continue
		}
		for _, cells := range companyRows(table) {
			for _, name := range companyNames(cells[0]) {
				r[name] = append(r[name], companyRow{page: page.relPath, cells: cells})
			}
		}
	}
}

var (
	companyTableRe = regexp.MustCompile(`(?s)<table\b.*?</table>`)
	companyHeadRe  = regexp.MustCompile(`(?s)<th\b[^>]*>(.*?)</th>`)
)

// faults names each of names that has no row or more than one, and each row about something else.
func (r companyRowsBy) faults(names []string) []string {
	var faults []string
	for _, name := range names {
		switch rows := r[name]; len(rows) {
		case 0:
			faults = append(faults, name+" has no row on any of the pages")
		case 1:
		default:
			on := make([]string, 0, len(rows))
			for _, row := range rows {
				on = append(on, row.page)
			}
			faults = append(faults, name+" has more than one row: "+strings.Join(on, ", "))
		}
	}
	for name, rows := range r {
		if !slices.Contains(names, name) {
			faults = append(faults, rows[0].page+": there is no "+name)
		}
	}
	slices.Sort(faults)
	return faults
}

// companyRowFaults compares a row of a table with the setting it is about: what it may be is the third cell, and what
// it starts as the fourth. inContract says that the page writes its words as the contract does, such as
// GUESTS_ELSEWHERE_NOWHERE for nowhere.
func companyRowFaults(row settings.Row, start json.RawMessage, cells []string, inContract bool) []string {
	const mayBeCell, startsCell = 2, 3
	if len(cells) <= startsCell {
		return []string{"does not say what it may be and what it starts as"}
	}
	var faults []string
	mayBe, starts := plainText(cells[mayBeCell]), plainText(cells[startsCell])
	if row.Bounds != nil {
		if want := fmt.Sprintf("%d to %d", row.Bounds.Least, row.Bounds.Most); !companyStarts(mayBe, want) {
			faults = append(faults, "may be "+want+", and the page says "+strconv.Quote(mayBe))
		}
	}
	switch {
	case row.Most > 0:
		if want := fmt.Sprintf("up to %d", row.Most); !companyStarts(mayBe, want) {
			faults = append(faults, "may hold "+want+", and the page says "+strconv.Quote(mayBe))
		}
	case row.Longest > 0:
		if want := fmt.Sprintf("at most %d characters", row.Longest); !strings.Contains(mayBe, want) {
			faults = append(faults, "may have "+want+", and the page says "+strconv.Quote(mayBe))
		}
	}
	if len(row.Words) <= companyWordsShown {
		for _, word := range row.Words {
			if !companySaysWord(companyNames(cells[mayBeCell]), word, inContract) {
				faults = append(faults, "may be "+word+", which the page does not say")
			}
		}
	}
	want, err := companyStart(row, start)
	switch {
	case err != nil:
		faults = append(faults, err.Error())
	case !companyStarts(starts, want):
		faults = append(faults, "starts as "+want+", and the page says "+strconv.Quote(starts))
	}
	return faults
}

// companyStarts says whether text begins with want, and want is not the beginning of a longer number or word there.
func companyStarts(text, want string) bool {
	rest, is := strings.CutPrefix(text, want)
	return is && (rest == "" || strings.HasPrefix(rest, " ") || strings.HasPrefix(rest, ","))
}

// companySaysWord says whether one of the names in a cell is the word.
func companySaysWord(names []string, word string, inContract bool) bool {
	return slices.ContainsFunc(names, func(name string) bool {
		return name == word || inContract && strings.HasSuffix(name, "_"+strings.ToUpper(word))
	})
}

// companyStart is a default as the pages write it: on or off, a number, a word, "empty", or "all of them" for a list
// with every word it may have.
func companyStart(row settings.Row, start json.RawMessage) (string, error) {
	var value any
	if err := json.Unmarshal(start, &value); err != nil {
		return "", fmt.Errorf("the default of %s: %w", row.Path, err)
	}
	switch value := value.(type) {
	case nil:
		return "empty", nil
	case bool:
		if value {
			return "on", nil
		}
		return "off", nil
	case float64:
		return strconv.FormatInt(int64(value), 10), nil
	case string:
		if value == "" {
			return "empty", nil
		}
		return value, nil
	case []any:
		switch len(value) {
		case 0:
			return "empty", nil
		case len(row.Words):
			return "all of them", nil
		}
	}
	return "", fmt.Errorf("the default of %s is %s, which the pages have no way to write", row.Path, start)
}

func TestCompanyRowsBy(t *testing.T) {
	t.Parallel()
	page := docFile{relPath: "one.astro", text: `
<table><tr><th>Setting</th><th>More</th></tr>
<tr><td><code>ways.a</code>, <code>ways.b</code></td><td><code>ways.c</code></td></tr>
<tr><td><code>ways.gone</code></td><td>x</td></tr></table>
<table><tr><th>Another setting</th></tr><tr><td><code>ways.d</code></td></tr></table>`}
	rows := companyRowsBy{}
	rows.add(page, "Setting")
	rows.add(docFile{relPath: "two.astro", text: `<table><tr><th>Setting</th></tr><tr><td><code>ways.b</code></td></tr></table>`}, "Setting")
	assert.Equal(t, []string{
		"one.astro: there is no ways.gone",
		"ways.b has more than one row: one.astro, two.astro",
		"ways.d has no row on any of the pages",
	}, rows.faults([]string{"ways.a", "ways.b", "ways.d"}))
}

func TestCompanyRowFaults(t *testing.T) {
	t.Parallel()
	cells := func(mayBe, starts string) []string { return []string{"<code>x</code>", "What it is.", mayBe, starts} }
	number := settings.Row{Path: "ways.x", Bounds: &settings.Bounds{Least: 60, Most: 3600}}
	words := settings.Row{Path: "ways.x", Words: []string{"anywhere", "nowhere"}}
	for _, tt := range []struct {
		name       string
		row        settings.Row
		start      string
		cells      []string
		inContract bool
		is         []string
	}{
		{name: "a number", row: number, start: `900`, cells: cells("60 to 3600 (one hour)", "900")},
		{name: "another least, and another start", row: number, start: `900`, cells: cells("0 to 3600", "90"), is: []string{
			`may be 60 to 3600, and the page says "0 to 3600"`, `starts as 900, and the page says "90"`,
		}},
		{name: "a longer number", row: number, start: `90`, cells: cells("60 to 36000", "900"), is: []string{
			`may be 60 to 3600, and the page says "60 to 36000"`, `starts as 90, and the page says "900"`,
		}},
		{name: "a switch", row: settings.Row{Path: "ways.x"}, start: `true`, cells: cells("on, off", "on")},
		{name: "a switch that starts off", row: settings.Row{Path: "ways.x"}, start: `false`, cells: cells("on, off", "on"), is: []string{
			`starts as off, and the page says "on"`,
		}},
		{name: "words", row: words, start: `"anywhere"`, cells: cells("<code>anywhere</code>, <code>nowhere</code>", "<code>anywhere</code>")},
		{name: "a word that is not there", row: words, start: `""`, cells: cells("<code>anywhere</code>, or none", "empty"), is: []string{
			"may be nowhere, which the page does not say",
		}},
		{
			name: "words as the contract writes them", row: words, start: `"nowhere"`, inContract: true,
			cells: cells("<code>GUESTS_ELSEWHERE_ANYWHERE</code>, <code>GUESTS_ELSEWHERE_NOWHERE</code>", "<code>nowhere</code>"),
		},
		{name: "a list with all of them", row: words, start: `["anywhere","nowhere"]`, cells: cells("<code>anywhere</code>, <code>nowhere</code>", "all of them")},
		{name: "a list with some of them", row: words, start: `["anywhere"]`, cells: cells("<code>anywhere</code>, <code>nowhere</code>", "anywhere"), is: []string{
			`the default of ways.x is ["anywhere"], which the pages have no way to write`,
		}},
		{name: "a text", row: settings.Row{Path: "look.x", Longest: 80}, start: `""`, cells: cells("a text of at most 80 characters", "empty")},
		{name: "a text of any length", row: settings.Row{Path: "look.x", Longest: 80}, start: `""`, cells: cells("a text", "empty"), is: []string{
			`may have at most 80 characters, and the page says "a text"`,
		}},
		{name: "a list", row: settings.Row{Path: "look.x", Longest: 43, Most: 100}, start: `null`, cells: cells("up to 100 ranges", "empty")},
		{name: "a longer list", row: settings.Row{Path: "look.x", Longest: 43, Most: 100}, start: `[]`, cells: cells("ranges", "empty"), is: []string{
			`may hold up to 100, and the page says "ranges"`,
		}},
		{name: "no cells for it", row: number, start: `900`, cells: []string{"<code>x</code>", "What it is."}, is: []string{
			"does not say what it may be and what it starts as",
		}},
		{name: "no default", row: settings.Row{Path: "ways.x"}, start: `{`, cells: cells("on, off", "on"), is: []string{
			"the default of ways.x: unexpected end of JSON input",
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.is, companyRowFaults(tt.row, json.RawMessage(tt.start), tt.cells, tt.inContract))
		})
	}
}
