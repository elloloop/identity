package grant

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// questionScopes are scopes with words in English. One whose name ends in "write" changes something, and the first is
// what a program gets that asks for none.
func questionScopes(names ...string) []identity.ServiceScope {
	scopes := make([]identity.ServiceScope, 0, len(names))
	for n, name := range names {
		scopes = append(scopes, identity.ServiceScope{
			Scope: name, Labels: map[string]string{"en": "Use " + name}, Changes: strings.HasSuffix(name, "write"), ByDefault: n == 0,
		})
	}
	return scopes
}

func TestWanted(t *testing.T) {
	t.Parallel()
	has := questionScopes("notes.read", "notes.write", "boards.read")
	for says, c := range map[string]struct {
		asked string
		want  []string
	}{
		"in the service's order":           {"boards.read notes.read", []string{"notes.read", "boards.read"}},
		"twice is once":                    {"notes.write notes.write", []string{"notes.write"}},
		"unknown ones are left out":        {"notes.delete notes.write", []string{"notes.write"}},
		"offline_access is left out":       {"offline_access notes.write", []string{"notes.write"}},
		"none asked":                       {"", []string{"notes.read"}},
		"nothing but spaces":               {"   ", []string{"notes.read"}},
		"only offline_access asked":        {"offline_access", []string{"notes.read"}},
		"only unknown ones asked":          {"notes.delete", nil},
		"unknown ones and offline_access":  {"notes.delete offline_access", nil},
		"upper case is another":            {"Notes.Read", nil},
		"more than one space between them": {"notes.read  notes.write ", []string{"notes.read", "notes.write"}},
		"a tab is no space":                {"notes.read\tnotes.write", nil},
		"part of a name is no name":        {"notes", nil},
		"as long as is read":               {strings.Repeat(" ", mostAsked-len("notes.write")) + "notes.write", []string{"notes.write"}},
		"longer than is read":              {strings.Repeat(" ", mostAsked) + "notes.write", nil},
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, wanted(has, c.asked))
		})
	}
	assert.Empty(t, wanted(nil, "notes.read"), "a service with no scopes gives none")
	assert.Empty(t, wanted(has[1:], ""), "nor one that marks none for who asks for none")
}

func FuzzWanted(f *testing.F) {
	for _, asked := range []string{"", "notes.read", "notes.write notes.write", "offline_access", "\x00 notes.read", "  é "} {
		f.Add(asked)
	}
	has := questionScopes("notes.read", "notes.write", "boards.read")
	f.Fuzz(func(t *testing.T, asked string) {
		given := wanted(has, asked)
		last := -1
		for _, scope := range given {
			at := slices.IndexFunc(has, func(s identity.ServiceScope) bool { return s.Scope == scope })
			assert.Greater(t, at, last, "only the service's own, each once and in its order")
			last = at
		}
		if slices.Contains(given, "notes.write") {
			assert.Contains(t, asked, "notes.write", "none that changes something without its name")
		}
	})
}

func TestScopesLeft(t *testing.T) {
	t.Parallel()
	reach := func(resource string, scopes ...string) []identity.ProgramReach {
		return []identity.ProgramReach{{Resource: resource, Scopes: scopes}}
	}
	app := func(actsAt []identity.ProgramReach) questionWith {
		return func(q *query) {
			questionApp("")(q)
			q.Program.ActsAt = actsAt
		}
	}
	word := func(said, reach string) questionWith {
		return func(q *query) { q.ByCompany = identity.ProgramWord{Word: said, Reach: json.RawMessage(reach)} }
	}
	lets := identity.ProgramRule{ChangesAllowed: true}
	both := []string{"notes.read", "notes.write"}

	for says, c := range map[string]struct {
		rule    identity.ProgramRule
		changes []questionWith
		want    []string
	}{
		"everything": {lets, nil, both},
		"what was not asked for is not given": {
			lets, []questionWith{func(q *query) { q.Scopes = []string{"notes.write"} }}, []string{"notes.write"},
		},
		"in the service's order": {
			lets, []questionWith{func(q *query) { q.Scopes = []string{"notes.write", "notes.read"} }}, both,
		},
		"the service has one no more": {
			lets, []questionWith{func(q *query) { q.Service.Scopes = q.Service.Scopes[:1] }}, []string{"notes.read"},
		},
		"the app may ask for one":      {lets, []questionWith{app(reach(questionAt, "notes.write"))}, []string{"notes.write"}},
		"the app may ask for all":      {lets, []questionWith{app(reach(questionAt))}, both},
		"the app may not ask here":     {lets, []questionWith{app(reach("https://boards.example/mcp"))}, nil},
		"the app may ask nowhere":      {lets, []questionWith{app(nil)}, nil},
		"the company leaves one":       {lets, []questionWith{word(identity.ProgramAllowed, `[{"resource":"`+questionAt+`","scopes":["notes.read"]}]`)}, []string{"notes.read"}},
		"the company leaves all here":  {lets, []questionWith{word(identity.ProgramAllowed, `[{"resource":"`+questionAt+`"}]`)}, both},
		"the company means another":    {lets, []questionWith{word(identity.ProgramAllowed, `[{"resource":"https://boards.example/mcp"}]`)}, nil},
		"the company allows it all":    {lets, []questionWith{word(identity.ProgramAllowed, `[]`)}, both},
		"the company wrote no reach":   {lets, []questionWith{word(identity.ProgramAllowed, "")}, both},
		"the company's cannot be read": {lets, []questionWith{word(identity.ProgramAllowed, `[{"resource":`)}, nil},
		"one field of it is not known": {lets, []questionWith{word(identity.ProgramAllowed, `[{"resource":"`+questionAt+`","scope":["notes.read"]}]`)}, nil},
		"a reach with no word is none": {lets, []questionWith{word("", `[{"resource":"https://boards.example/mcp"}]`)}, both},
		"the rule lets it only read":   {identity.ProgramRule{}, nil, []string{"notes.read"}},
		"one that began to change something": {
			identity.ProgramRule{}, []questionWith{func(q *query) { q.Service.Scopes[0].Changes = true }}, nil,
		},
		"all four at once": {
			identity.ProgramRule{}, []questionWith{
				func(q *query) {
					q.Service.Scopes = questionScopes("notes.read", "notes.write", "boards.read", "boards.write", "tags.read")
					q.Scopes = []string{"notes.read", "notes.write", "boards.read", "gone.read", "tags.read"}
				},
				app(reach(questionAt, "notes.read", "notes.write", "boards.read")),
				word(identity.ProgramAllowed, `[{"resource":"`+questionAt+`","scopes":["boards.read","notes.write","tags.read"]}]`),
			}, []string{"boards.read"},
		},
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, scopesLeft(questionOf(c.changes...), c.rule))
		})
	}
}

func TestWithin(t *testing.T) {
	t.Parallel()
	both := []string{"notes.read", "notes.write"}
	for says, c := range map[string]struct {
		reach []identity.ProgramReach
		want  []string
	}{
		"named":                       {[]identity.ProgramReach{{Resource: questionAt, Scopes: []string{"notes.write"}}}, []string{"notes.write"}},
		"not named":                   {[]identity.ProgramReach{{Resource: "https://boards.example/mcp"}}, nil},
		"no list at all":              {nil, nil},
		"no scopes is all":            {[]identity.ProgramReach{{Resource: questionAt}}, both},
		"an empty list of them too":   {[]identity.ProgramReach{{Resource: questionAt, Scopes: []string{}}}, both},
		"named with what is not here": {[]identity.ProgramReach{{Resource: questionAt, Scopes: []string{"boards.read"}}}, nil},
		"another by a slash at its end": {
			[]identity.ProgramReach{{Resource: questionAt + "/", Scopes: []string{"notes.write"}}}, nil,
		},
		"named twice adds up": {
			[]identity.ProgramReach{
				{Resource: questionAt, Scopes: []string{"notes.write"}}, {Resource: questionAt, Scopes: []string{"notes.read"}},
			}, both,
		},
		"named twice, once for all": {
			[]identity.ProgramReach{{Resource: questionAt, Scopes: []string{"notes.write"}}, {Resource: questionAt}}, both,
		},
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, within(c.reach, questionAt, both))
		})
	}
}

func TestReadScopes(t *testing.T) {
	t.Parallel()
	for _, nothing := range []string{"", " ", "null", "[]"} {
		scopes, err := readScopes(json.RawMessage(nothing))
		require.NoError(t, err, nothing)
		assert.Empty(t, scopes, nothing)
	}

	scopes, err := readScopes(json.RawMessage(
		`[{"scope":"notes.read","labels":{"en":"Read your notes"},"by_default":true},{"scope":"notes.write","changes":true}]`,
	))
	require.NoError(t, err)
	assert.Equal(t, []identity.ServiceScope{
		{Scope: "notes.read", Labels: map[string]string{"en": "Read your notes"}, ByDefault: true},
		{Scope: "notes.write", Changes: true},
	}, scopes)

	kept, err := json.Marshal(scopes)
	require.NoError(t, err)
	again, err := readScopes(kept)
	require.NoError(t, err)
	assert.Equal(t, scopes, again, "what is kept is read as it was")

	for says, raw := range map[string]string{
		"a field nobody knows": `[{"scope":"notes.write","change":true}]`,
		"cut short":            `[{"scope":"notes.write"`,
		"an object":            `{"scope":"notes.write"}`,
		"two lists":            `[{"scope":"notes.write"}] []`,
		"no JSON":              `notes.write`,
	} {
		_, err := readScopes(json.RawMessage(raw))
		assert.Error(t, err, says)
	}
}

func TestReadReach(t *testing.T) {
	t.Parallel()
	for _, nothing := range []string{"", "null", "[]"} {
		reach, err := readReach(json.RawMessage(nothing))
		require.NoError(t, err, nothing)
		assert.Empty(t, reach, nothing)
	}

	reach, err := readReach(json.RawMessage(
		`[{"resource":"https://notes.example/mcp","scopes":["notes.read"]},{"resource":"https://boards.example/mcp"}]`,
	))
	require.NoError(t, err)
	assert.Equal(t, []identity.ProgramReach{
		{Resource: "https://notes.example/mcp", Scopes: []string{"notes.read"}}, {Resource: "https://boards.example/mcp"},
	}, reach)

	for says, raw := range map[string]string{
		"a field nobody knows": `[{"resource":"https://notes.example/mcp","scope":["notes.read"]}]`,
		"cut short":            `[{"resource":"https://notes.example/mcp"`,
		"a text":               `"https://notes.example/mcp"`,
		"something after it":   `[]{}`,
	} {
		_, err := readReach(json.RawMessage(raw))
		assert.Error(t, err, says)
	}
}

func TestGoodScopes(t *testing.T) {
	t.Parallel()
	labels := func(pairs ...string) map[string]string {
		said := map[string]string{}
		for n := 0; n < len(pairs); n += 2 {
			said[pairs[n]] = pairs[n+1]
		}
		return said
	}
	of := func(scope string, labels map[string]string) []identity.ServiceScope {
		return []identity.ServiceScope{{Scope: scope, Labels: labels}}
	}
	many := func(n int) []identity.ServiceScope {
		scopes := make([]identity.ServiceScope, 0, n)
		for i := range n {
			scopes = append(scopes, identity.ServiceScope{Scope: "s" + strings.Repeat("a", i%100) + string(rune('A'+i/100)), Labels: labels("en", "Read")})
		}
		return scopes
	}

	for says, scopes := range map[string][]identity.ServiceScope{
		"none, which takes no program":  nil,
		"one":                           of("notes.read", labels("en", "Read your notes")),
		"every sign a scope may have":   of("https://notes.example/read:all!#[]~", labels("en", "Read")),
		"in several languages":          of("notes.read", labels("en", "Read", "pt-BR", "Ler", "zh-Hant", "讀取", "hi", "अपने नोट पढ़ें")),
		"the longest name":              of(strings.Repeat("a", mostScopeRunes), labels("en", "Read")),
		"the longest label":             of("notes.read", labels("en", strings.Repeat("é", mostLabelRunes))),
		"as many as a service may have": many(mostScopes),
		"two by their case alone":       append(of("notes", labels("en", "Read")), of("Notes", labels("en", "Read"))...),
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			assert.NoError(t, goodScopes(scopes, "en"))
		})
	}

	const turns = "\u202e"
	for says, c := range map[string]struct {
		scopes []identity.ServiceScope
		names  string
	}{
		"no name":                          {of("", labels("en", "Read")), "scopes[0].scope"},
		"a space":                          {of("notes read", labels("en", "Read")), "scopes[0].scope"},
		"a quote":                          {of(`notes"read`, labels("en", "Read")), "scopes[0].scope"},
		"a backslash":                      {of(`notes\read`, labels("en", "Read")), "scopes[0].scope"},
		"a letter that is not ASCII":       {of("notés", labels("en", "Read")), "scopes[0].scope"},
		"a control":                        {of("notes\x7f", labels("en", "Read")), "scopes[0].scope"},
		"a name too long":                  {of(strings.Repeat("a", mostScopeRunes+1), labels("en", "Read")), "scopes[0].scope"},
		"offline_access":                   {of("offline_access", labels("en", "Read")), "scopes[0].scope"},
		"openid":                           {of("openid", labels("en", "Read")), "scopes[0].scope"},
		"no label":                         {of("notes.read", nil), "scopes[0].labels"},
		"no label in the first language":   {of("notes.read", labels("fr", "Lire")), "scopes[0].labels"},
		"an empty label in it":             {of("notes.read", labels("en", "")), "scopes[0].labels"},
		"an empty label in another":        {of("notes.read", labels("en", "Read", "fr", "")), "scopes[0].labels.fr"},
		"nothing but spaces":               {of("notes.read", labels("en", "  ")), "scopes[0].labels.en"},
		"a new line":                       {of("notes.read", labels("en", "Read\nyour notes")), "scopes[0].labels.en"},
		"a character that turns the text":  {of("notes.read", labels("en", "Read "+turns+"seton")), "scopes[0].labels.en"},
		"a label too long":                 {of("notes.read", labels("en", strings.Repeat("a", mostLabelRunes+1))), "scopes[0].labels.en"},
		"a label under no language":        {of("notes.read", labels("en", "Read", "english", "Read")), "scopes[0].labels"},
		"a tag in another form":            {of("notes.read", labels("en", "Read", "pt-br", "Ler")), "scopes[0].labels"},
		"the second is wrong":              {append(of("notes.read", labels("en", "Read")), of("", nil)...), "scopes[1].scope"},
		"one twice":                        {append(of("notes.read", labels("en", "Read")), of("notes.read", labels("en", "Read"))...), "scopes[1].scope"},
		"one more than a service may have": {many(mostScopes + 1), "scopes may be at most 200"},
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			refused := benchRefused(t, goodScopes(c.scopes, "en"), connect.CodeInvalidArgument, refusal.ServiceInvalid)
			assert.Contains(t, refused.Say, c.names)
			assert.NotContains(t, refused.Say, turns)
		})
	}

	assert.NoError(t, goodScopes(of("notes.read", labels("fr", "Lire")), "fr"))
}

func TestUsualTag(t *testing.T) {
	t.Parallel()
	for asked, want := range map[string][2]string{
		"en":                    {"en", "en"},
		"EN":                    {"en", "en"},
		"pt-br":                 {"pt-BR", "pt"},
		"pt_BR":                 {"pt-BR", "pt"},
		"zh-Hant":               {"zh-Hant", "zh-Hant"},
		"zh-TW":                 {"zh-TW", "zh-Hant"},
		"zh-CN":                 {"zh-CN", "zh"},
		"sr-Latn-RS":            {"sr-Latn-RS", "sr-Latn"},
		"":                      {"", ""},
		"und":                   {"", ""},
		"english":               {"", ""},
		"en us":                 {"", ""},
		strings.Repeat("a", 36): {"", ""},
		"en-" + strings.Repeat("abcdefgh-", 10_000) + "x": {"", ""},
	} {
		tag, noRegion := usualTag(asked)
		assert.Equal(t, want, [2]string{tag, noRegion}, "%.40q", asked)
	}
}

func TestPlainText(t *testing.T) {
	t.Parallel()
	for says, c := range map[string]struct {
		text  string
		lines bool
		want  bool
	}{
		"words":                             {"Alice's notes, 2nd (new)", false, true},
		"accents":                           {"Émile Zoë", false, true},
		"accents as marks of their own":     {"E\u0301mile", false, true},
		"Devanagari":                        {"आलिस", false, true},
		"Han":                               {"筆記", false, true},
		"Arabic":                            {"ملاحظات", false, true},
		"a sign and a picture":              {"Notes + 📓", false, true},
		"a space that does not break":       {"Alice\u00a0Example", false, true},
		"nothing":                           {"", false, false},
		"a joiner inside a word":            {"Ac\u200dme", false, false},
		"a space of no width":               {"Ac\u200bme", false, false},
		"a soft hyphen":                     {"Ac\u00adme", false, false},
		"a bell":                            {"Ac\ame", false, false},
		"a NUL":                             {"Ac\x00me", false, false},
		"an override of the direction":      {"Ac\u202eme", false, false},
		"an isolate of the direction":       {"Ac\u2066me", false, false},
		"a mark that is the first of bytes": {"\ufeffAcme", false, false},
		"a letter drawn as nothing":         {"Ac\u3164me", false, false},
		"a private character":               {"Ac\ue000me", false, false},
		"a character with no meaning yet":   {"Ac\u0378me", false, false},
		"no UTF-8":                          {"Ac\xffme", false, false},
		"a space before":                    {" Acme", false, false},
		"a space after":                     {"Acme ", false, false},
		"a wide space after":                {"Acme\u3000", false, false},
		"as long as may be":                 {strings.Repeat("é", 30), false, true},
		"one too long":                      {strings.Repeat("é", 31), false, false},
		"two lines":                         {"One\nTwo", false, false},
		"two lines of a note":               {"One\nTwo", true, true},
		"a note with a separator of lines":  {"One\u2028Two", true, false},
		"a note with a carriage return":     {"One\r\nTwo", true, false},
		"a note with a tab":                 {"One\tTwo", true, false},
		"a note with a new line at its end": {"One\n", true, false},
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, plainText(c.text, 30, c.lines))
		})
	}
}

func FuzzPlainText(f *testing.F) {
	for _, text := range []string{"Acme", "", "Ac\u200dme", "One\nTwo", "Ac\u202eme", "\xff", "é", " a", "\u3164"} {
		f.Add(text, 8, false)
		f.Add(text, 3, true)
	}
	f.Fuzz(func(t *testing.T, text string, most int, lines bool) {
		if !plainText(text, most, lines) {
			return
		}
		assert.NotEmpty(t, text)
		assert.True(t, utf8.ValidString(text))
		assert.LessOrEqual(t, utf8.RuneCountInString(text), most)
		assert.Equal(t, strings.TrimSpace(text), text)
		for _, r := range text {
			if lines && r == '\n' {
				continue
			}
			assert.False(t, unicode.In(r, unicode.Cc, unicode.Cf, unicode.Co, unicode.Cs, unicode.Zl, unicode.Zp), "%U", r)
			assert.True(t, unicode.IsGraphic(r), "%U has a meaning", r)
		}
	})
}

func TestInWords(t *testing.T) {
	t.Parallel()
	notes := service{
		ID: "notes", Resource: questionAt, Name: "Notes", Scopes: []identity.ServiceScope{
			{Scope: "notes.read", Labels: map[string]string{"en": "Read your notes", "pt": "Ler", "pt-BR": "Ler as suas notas"}},
			{Scope: "notes.write", Labels: map[string]string{"en": "Change your notes", "pt": "Mudar"}, Changes: true},
			{Scope: "notes.old"},
		},
	}
	all := []string{"notes.old", "notes.write", "notes.read"}
	shown := func(read, write string) ShownService {
		return ShownService{Resource: questionAt, Name: "Notes", Scopes: []ShownScope{
			{Scope: "notes.read", Label: read},
			{Scope: "notes.write", Label: write, Changes: true},
			{Scope: "notes.old", Label: "notes.old"},
		}}
	}
	for says, c := range map[string]struct {
		languages []string
		want      ShownService
	}{
		"the first language":              {[]string{"en"}, shown("Read your notes", "Change your notes")},
		"the one asked for":               {[]string{"pt", "en"}, shown("Ler", "Mudar")},
		"one with a region, where it has": {[]string{"pt-BR", "en"}, shown("Ler as suas notas", "Mudar")},
		"however it is written":           {[]string{"PT-br", "en"}, shown("Ler as suas notas", "Mudar")},
		"a region it has no words in":     {[]string{"pt-PT", "en"}, shown("Ler", "Mudar")},
		"one it has no words in":          {[]string{"fr", "en"}, shown("Read your notes", "Change your notes")},
		"several, the first that it has":  {[]string{"fr", "pt-BR", "en"}, shown("Ler as suas notas", "Mudar")},
		"what is no language":             {[]string{"<script>", "en"}, shown("Read your notes", "Change your notes")},
		"no language at all":              {nil, shown("notes.read", "notes.write")},
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, inWords(notes, all, c.languages...))
		})
	}

	assert.Equal(t,
		ShownService{Resource: questionAt, Name: "Notes", Scopes: []ShownScope{{Scope: "notes.read", Label: "Read your notes"}}},
		inWords(notes, []string{"notes.gone", "notes.read"}, "en"), "a scope that is gone is left out")
	assert.Equal(t, ShownService{Resource: questionAt, Name: "Notes"}, inWords(notes, nil, "en"))
}
