package words

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/elloloop/identity/internal/identity"
)

// builtin holds the words this service ships: one folder for each language, named by its tag, and in it one file for
// each kind of message and one, phrases.txt, for everything the drawing itself says.
//
// A file of a kind reads like a mail: "Subject:" and, for a kind with a link, "Button:", then an empty line, then the
// body. A text has no header at all, and starts with the empty line. A value stands in braces, as in {code}.
// phrases.txt has one phrase on a line, "key: text". A line that starts with "#" is for whoever translates.
//
//go:embed builtin
var builtin embed.FS

// English is the one language that always has every kind and every phrase: what is found nowhere else is said in it.
const English = identity.English

// shipped is the folder of all of them, and phrasesFile the one file of a language that is no kind of message.
const (
	shipped     = "builtin"
	phrasesFile = "phrases.txt"
)

// phraseKeys are the phrases each language that ships must have. The ones of a fixed list ("role.owner",
// "what.passkey"), of the months ("month.1" to "month.12") and of the browsers and systems ("browser.firefox",
// "system.windows") are asked for from their lists. A language whose numbers have more forms than one and many has
// phrases for those too, such as "minutes.few".
var phraseKeys = []string{
	// How a value is written.
	"quoted", "time", "asked_from", "asked_from.unknown",
	"minutes.one", "minutes.other", "hours.one", "hours.other", "days.one", "days.other",
	// The subject, where a code leads it and where a message is a test.
	"subject.code", "subject.test",
	// What every code and link says, whatever the words say.
	"notice.sign_in_code", "notice.add_address_code", "notice.merge_code", "notice.set_up_account",
	"notice.reset_password", "notice.asked", "notice.never_pass_on", "notice.not_you",
	"text.sign_in_code_text", "text.add_phone_code_text", "text.merge_code_text",
	// The company's box.
	"box.company", "box.verified", "box.not_verified", "box.note", "box.help",
	// The way to report, the foot and the mark of a test.
	"report", "foot.help", "foot.terms", "foot.privacy", "test.mark",
	// Who acted, where it was the product's staff.
	"who.staff",
	// What stands for the name of a program or a person where nothing of it can be seen, and for the host of a program
	// that proved none.
	"program.none", "name.none", "host.none",
	// What stands for the account that asked for a code where its session came in by no address.
	"account.none",
}

// Library is the built-in words, read and checked. Nothing changes it after it is made.
type Library struct {
	kinds   map[string]map[string]identity.Words // by language, then kind
	phrases map[string]map[string]string         // by language, then key
}

// Load reads the words this service ships. It fails on a file that is missing, has too much or breaks a rule of the
// words, so a server with a broken message never starts.
func Load() (*Library, error) { return read(builtin) }

// read makes a Library of a tree of files. What ships passes the same Check as a project's own words. Every language
// has every phrase and none that nobody asks for, so that none is left behind when the drawing changes. English has
// every kind too. Another language may lack one, and then says it in English. An error names the file.
func read(files fs.FS) (*Library, error) {
	folders, err := fs.ReadDir(files, shipped)
	if err != nil {
		return nil, fmt.Errorf("reading the words that ship: %w", err)
	}
	l := &Library{kinds: make(map[string]map[string]identity.Words), phrases: make(map[string]map[string]string)}
	for _, folder := range folders {
		language := folder.Name()
		if tag, err := tagOf(language); err != nil || tag != language || !folder.IsDir() {
			return nil, fmt.Errorf("%s: only folders stand here, each named by the tag of its language in its usual form",
				path.Join(shipped, language))
		}
		if err := l.readLanguage(files, language); err != nil {
			return nil, err
		}
	}
	for _, group := range Groups {
		for _, kind := range group.Kinds {
			if _, ok := l.builtIn(kind, English); !ok {
				return nil, fmt.Errorf("%s: it is missing, and English has every kind", fileOf(English, kind))
			}
		}
	}
	return l, nil
}

// fileOf returns where the words of a kind stand.
func fileOf(language, kind string) string { return path.Join(shipped, language, kind+".txt") }

// readLanguage adds the files of one language.
func (l *Library) readLanguage(files fs.FS, language string) error {
	folder := path.Join(shipped, language)
	entries, err := fs.ReadDir(files, folder)
	if err != nil {
		return fmt.Errorf("reading the words of a language: %w", err)
	}
	l.kinds[language] = make(map[string]identity.Words)
	for _, entry := range entries {
		file := path.Join(folder, entry.Name())
		kind, isText := strings.CutSuffix(entry.Name(), ".txt")
		if _, ok := identity.Kinds[kind]; entry.Name() != phrasesFile && (!ok || !isText) {
			return fmt.Errorf("%s: it is neither %s nor the words of a kind of message", file, phrasesFile)
		}
		text, err := fs.ReadFile(files, file)
		if err != nil {
			return fmt.Errorf("reading a file of words: %w", err)
		}
		if entry.Name() == phrasesFile {
			phrases, err := readPhrases(string(text))
			if err != nil {
				return fmt.Errorf("%s: %w", file, err)
			}
			l.phrases[language] = phrases
			continue
		}
		w, err := parseWords(kind, language, string(text))
		if err == nil {
			err = Check(kind, w)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		l.kinds[language][kind] = w
	}
	if _, ok := l.phrases[language]; !ok {
		return fmt.Errorf("%s: it is missing, and every language has one", path.Join(folder, phrasesFile))
	}
	return nil
}

// readPhrases reads a language's phrases and holds them to what the drawing asks for.
func readPhrases(text string) (map[string]string, error) {
	phrases, err := parsePhrases(text)
	if err != nil {
		return nil, err
	}
	for _, key := range phrasesAsked() {
		if _, ok := phrases[key]; !ok {
			return nil, fmt.Errorf("the phrase %s is missing", key)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(phrases)) {
		may := phraseValues(key)
		if may == nil {
			return nil, fmt.Errorf("nothing asks for a phrase %s", key)
		}
		if err := checkLine(key, phrases[key], bodyMost); err != nil {
			return nil, err
		}
		pieces, err := piecesOf(key, phrases[key])
		if err != nil {
			return nil, err
		}
		for _, p := range pieces {
			if p.name != "" && !slices.Contains(may, p.name) {
				return nil, fmt.Errorf("the phrase %s has no value {%s}", key, p.name)
			}
		}
	}
	return phrases, nil
}

// phrasesAsked returns the key of every phrase a language must have.
func phrasesAsked() []string {
	keys := slices.Clone(phraseKeys)
	for _, name := range slices.Sorted(maps.Keys(fixed)) {
		for _, word := range fixed[name] {
			keys = append(keys, name+"."+word)
		}
	}
	for month := 1; month <= 12; month++ {
		keys = append(keys, "month."+strconv.Itoa(month))
	}
	for _, name := range browsers {
		keys = append(keys, "browser."+name)
	}
	for _, name := range systems {
		keys = append(keys, "system."+name)
	}
	return keys
}

var errCarriageReturn = errors.New("a line ends in a carriage return, and here it ends in a line feed alone")

// parseWords reads the file of one kind in one language: lines for whoever translates, the header, an empty line and
// the body. An error says on which line it is. The rules of the words themselves are Check's.
func parseWords(kind, language, text string) (identity.Words, error) {
	if strings.Contains(text, "\r") {
		return identity.Words{}, errCarriageReturn
	}
	w := identity.Words{Kind: kind, Language: language}
	header := map[string]*string{"Subject": &w.Subject, "Button": &w.Button}
	lines := strings.Split(text, "\n")
	at := 0
	for at < len(lines) && strings.HasPrefix(lines[at], "#") {
		at++
	}
	for ; at < len(lines) && lines[at] != ""; at++ {
		name, said, found := strings.Cut(lines[at], ":")
		said = strings.TrimSpace(said)
		into, known := header[name]
		switch {
		case !found || !known:
			return identity.Words{}, fmt.Errorf(`line %d: above the first empty line stand "Subject: text" and "Button: text" alone`, at+1)
		case *into != "":
			return identity.Words{}, fmt.Errorf("line %d: %s stands there twice", at+1, name)
		case said == "":
			return identity.Words{}, fmt.Errorf("line %d: %s has no text", at+1, name)
		}
		*into = said
	}
	if at == len(lines) {
		return identity.Words{}, errors.New("no empty line stands between the header and the body")
	}
	w.Body = strings.Trim(strings.Join(lines[at:], "\n"), "\n")
	if strings.TrimSpace(w.Body) == "" {
		return identity.Words{}, errors.New("no body stands below the empty line")
	}
	return w, nil
}

// parsePhrases reads a language's phrases, one on a line. A text is kept as it is but for spaces at its end.
func parsePhrases(text string) (map[string]string, error) {
	if strings.Contains(text, "\r") {
		return nil, errCarriageReturn
	}
	phrases := make(map[string]string)
	for i, line := range strings.Split(text, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, said, _ := strings.Cut(line, ": ")
		said = strings.TrimRight(said, " ")
		if key == "" || said == "" {
			return nil, fmt.Errorf(`line %d: a phrase is written as "key: text"`, i+1)
		}
		if _, twice := phrases[key]; twice {
			return nil, fmt.Errorf("line %d: the phrase %s stands there twice", i+1, key)
		}
		phrases[key] = said
	}
	return phrases, nil
}

// builtIn returns the shipped words of a kind in exactly that language, and whether there are any.
func (l *Library) builtIn(kind, language string) (identity.Words, bool) {
	w, ok := l.kinds[language][kind]
	return w, ok
}

// Languages returns the languages that ship, English first and the others by their tag.
func (l *Library) Languages() []string {
	others := slices.Sorted(maps.Keys(l.phrases))
	others = slices.DeleteFunc(others, func(tag string) bool { return tag == English })
	return append([]string{English}, others...)
}

// saidIn returns the language that phrases are said in for a message in another. A product may have words in a
// language this service does not ship: then it is that language without its region, and otherwise English.
func (l *Library) saidIn(language string) string {
	for _, tag := range []string{language, baseOf(language)} {
		if _, ok := l.phrases[tag]; ok {
			return tag
		}
	}
	return English
}

// phrase returns what the drawing says for a key in the language of a message (saidIn), with values put in its
// braces. The values are already drawn, and nothing in them is read as a brace again.
func (l *Library) phrase(language, key string, with map[string]string) (string, error) {
	text, ok := l.phrases[l.saidIn(language)][key]
	if !ok {
		return "", fmt.Errorf("no phrase has the key %q", key)
	}
	pieces, err := split(text)
	if err != nil {
		return "", fmt.Errorf("the phrase %s: %w", key, err)
	}
	var said strings.Builder
	for _, p := range pieces {
		if p.name == "" {
			said.WriteString(p.text)
			continue
		}
		value, given := with[p.name]
		if !given {
			return "", fmt.Errorf("the phrase %s names {%s}, and it was not given", key, p.name)
		}
		said.WriteString(value)
	}
	return said.String(), nil
}

// phraseValues returns what a phrase may name, by its key: nothing at all for most, and nil for a key nobody asks for.
func phraseValues(key string) []string {
	switch key {
	case "quoted":
		return []string{"name"}
	case "time":
		return []string{"day", "month", "year", "hour", "minute"}
	case "asked_from":
		return []string{"browser", "system"}
	case "subject.code":
		return []string{"code", "subject"}
	case "subject.test":
		return []string{"subject"}
	case "notice.asked":
		return []string{"asked_from", "asked_at"}
	case "box.company", "box.help":
		return []string{"tenant"}
	case "box.note":
		return []string{"inviter"}
	case "box.verified":
		return []string{"domain"}
	case "foot.help":
		return []string{"support"}
	}
	group, of, _ := strings.Cut(key, ".")
	if slices.Contains(units, group) && slices.Contains(slices.Collect(maps.Values(forms)), of) {
		return []string{"count"}
	}
	if !slices.Contains(phrasesAsked(), key) {
		return nil
	}
	may := []string{}
	kind, ofKind := identity.Kinds[of]
	if group == "text" || group == "notice" && ofKind {
		may = append(may, "product")
	}
	for _, name := range []string{"account", "tenant"} {
		if group == "notice" && slices.Contains(kind.Required, name) {
			may = append(may, name)
		}
	}
	return may
}
