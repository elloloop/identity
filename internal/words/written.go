package words

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/feature/plural"
	"golang.org/x/text/language"
)

// browsers and systems are what askedFrom may say. Each has a phrase in every language that ships. They are in the
// order in which they are looked for: Edge says that it is Chrome, Chrome says that it is Safari, an iPhone names the
// system of a Mac and Android names Linux.
var (
	browsers = []string{"edge", "opera", "samsung", "firefox", "chrome", "safari"}
	systems  = []string{"ios", "android", "windows", "macos", "chromeos", "linux"}
)

// marks are what stands in the User-Agent of each of them.
var marks = map[string][]string{
	"edge":     {"Edg"},
	"opera":    {"OPR"},
	"samsung":  {"SamsungBrowser"},
	"firefox":  {"Firefox", "FxiOS"},
	"chrome":   {"Chrome", "CriOS"},
	"safari":   {"Safari"},
	"ios":      {"iPhone", "iPad"},
	"android":  {"Android"},
	"windows":  {"Windows"},
	"macos":    {"Macintosh", "Mac OS X"},
	"chromeos": {"CrOS"},
	"linux":    {"Linux"},
}

// askedFrom names the browser and the system that asked, out of fixed lists. A User-Agent is written by whoever
// asks, so nothing of it is ever shown. Where only one of the two is known it stands alone. No version is said, as it
// means nothing to a person.
func (l *Library) askedFrom(language, userAgent string) (string, error) {
	browser, system := firstNamed(browsers, userAgent), firstNamed(systems, userAgent)
	with := make(map[string]string)
	for group, name := range map[string]string{"browser": browser, "system": system} {
		if name == "" {
			continue
		}
		text, err := l.phrase(language, group+"."+name, nil)
		if err != nil {
			return "", err
		}
		with[group] = text
	}
	switch {
	case browser == "" && system == "":
		return l.phrase(language, "asked_from.unknown", nil)
	case browser == "":
		return with["system"], nil
	case system == "":
		return with["browser"], nil
	}
	return l.phrase(language, "asked_from", with)
}

// firstNamed returns the first of a list that a User-Agent names, or nothing.
func firstNamed(list []string, userAgent string) string {
	at := slices.IndexFunc(list, func(name string) bool {
		return slices.ContainsFunc(marks[name], func(mark string) bool { return strings.Contains(userAgent, mark) })
	})
	if at < 0 {
		return ""
	}
	return list[at]
}

// writeTime writes a moment as a language does, in UTC and saying so: the reader's own time zone is not known here.
func (l *Library) writeTime(language, ms string) (string, error) {
	n, err := strconv.ParseInt(ms, 10, 64)
	if err != nil || n <= 0 {
		return "", errors.New("a time is a whole number of milliseconds above 0")
	}
	at := time.UnixMilli(n).UTC()
	month, err := l.phrase(language, "month."+strconv.Itoa(int(at.Month())), nil)
	if err != nil {
		return "", err
	}
	return l.phrase(language, "time", map[string]string{
		"day": strconv.Itoa(at.Day()), "month": month, "year": strconv.Itoa(at.Year()),
		"hour": at.Format("15"), "minute": at.Format("04"),
	})
}

// units are what a wait is written in. The phrase of one is "<unit>.<form>", in the form that the number has.
var units = []string{"minutes", "hours", "days"}

// forms are the forms a language may have for a number of things. Only "one" and "other" are in every file.
var forms = map[plural.Form]string{
	plural.Other: "other",
	plural.Zero:  "zero",
	plural.One:   "one",
	plural.Two:   "two",
	plural.Few:   "few",
	plural.Many:  "many",
}

// writeWait writes how long something works, such as "10 minutes": under an hour in minutes, up to two days in hours,
// and above that in days. It rounds down, so that nothing is promised longer than it lasts, but never below a minute.
func (l *Library) writeWait(language, seconds string) (string, error) {
	n, err := strconv.Atoi(seconds)
	if err != nil || n <= 0 {
		return "", errors.New("a wait is a whole number of seconds above 0")
	}
	unit, count := "minutes", max(n/60, 1)
	switch {
	case n > 2*24*60*60:
		unit, count = "days", n/(24*60*60)
	case n >= 60*60:
		unit, count = "hours", n/(60*60)
	}
	// The rule is the one of the language the phrase is said in, which is English where the reader's own does not ship.
	said := l.saidIn(language)
	form, err := formOf(said, count)
	if err != nil {
		return "", err
	}
	key := unit + "." + form
	if _, ok := l.phrases[said][key]; !ok {
		key = unit + ".other"
	}
	return l.phrase(said, key, map[string]string{"count": strconv.Itoa(count)})
}

// formOf returns the form a language gives to so many things, such as "one" for 1 in English.
func formOf(tag string, count int) (string, error) {
	parsed, err := language.Parse(tag)
	if err != nil {
		return "", fmt.Errorf("the language %q of the phrases: %w", tag, err)
	}
	// The last seven digits decide: no language looks further, and the rule takes no more.
	return forms[plural.Cardinal.MatchPlural(parsed, count%10_000_000, 0, 0, 0, 0)], nil
}
