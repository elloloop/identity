package words

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAskedFrom(t *testing.T) {
	t.Parallel()
	const (
		webkit = "AppleWebKit/537.36 (KHTML, like Gecko) "
		mac    = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) " + webkit
		win    = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) " + webkit
		droid  = "Mozilla/5.0 (Linux; Android 10; K) " + webkit
		iphone = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) "
	)
	l := testLibrary(t)
	for name, c := range map[string]struct{ agent, want string }{
		"Chrome on a Mac":         {mac + "Chrome/140.0.0.0 Safari/537.36", "browser chrome on system macos"},
		"Safari on a Mac":         {mac + "Version/18.5 Safari/605.1.15", "browser safari on system macos"},
		"Edge is not Chrome":      {win + "Chrome/140.0.0.0 Safari/537.36 Edg/140.0.0.0", "browser edge on system windows"},
		"Opera is not Chrome":     {win + "Chrome/140.0.0.0 Safari/537.36 OPR/120.0.0.0", "browser opera on system windows"},
		"Samsung's own":           {droid + "SamsungBrowser/28.0 Chrome/130.0.0.0 Mobile Safari/537.36", "browser samsung on system android"},
		"Chrome on Android":       {droid + "Chrome/140.0.0.0 Mobile Safari/537.36", "browser chrome on system android"},
		"Safari on an iPhone":     {iphone + "Version/18.5 Mobile/15E148 Safari/604.1", "browser safari on system ios"},
		"Chrome on an iPhone":     {iphone + "CriOS/140.0.0.0 Mobile/15E148 Safari/604.1", "browser chrome on system ios"},
		"Firefox on an iPhone":    {iphone + "FxiOS/140.0 Mobile/15E148 Safari/605.1.15", "browser firefox on system ios"},
		"Firefox on Linux":        {"Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", "browser firefox on system linux"},
		"Chrome on a Chromebook":  {"Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) " + webkit + "Chrome/140.0.0.0 Safari/537.36", "browser chrome on system chromeos"},
		"an app on Android":       {"Acme/2.1 (Android 16; Pixel)", "system android"},
		"a browser and no system": {"Firefox/140.0", "browser firefox"},
		"nothing":                 {"", "an unknown browser"},
		"a page":                  {"https://example.com", "an unknown browser"},
		"a page and a system":     {"https://example.com {code} Windows", "system windows"},
		"10,000 characters":       {strings.Repeat("x", 10_000), "an unknown browser"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := l.askedFrom(English, c.agent)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
	assert.ElementsMatch(t, slices.Concat(browsers, systems), slices.Collect(maps.Keys(marks)), "each has its marks")
}

func TestWriteTime(t *testing.T) {
	t.Parallel()
	l := testLibrary(t, "pt")
	for ms, want := range map[string]string{
		"1767276000000":  "1 January 2026 at 14:00 UTC",
		"1767225660000":  "1 January 2026 at 00:01 UTC",
		"1767225659999":  "1 January 2026 at 00:00 UTC",
		"1767225599999":  "31 December 2025 at 23:59 UTC",
		"1":              "1 January 1970 at 00:00 UTC",
		"01767276000000": "1 January 2026 at 14:00 UTC",
	} {
		got, err := l.writeTime(English, ms)
		require.NoError(t, err)
		assert.Equal(t, want, got, ms)
	}
	got, err := l.writeTime("pt-BR", "1767276000000")
	require.NoError(t, err)
	assert.Equal(t, "pt 1 pt January 2026 at 14:00 UTC", got)

	for _, ms := range []string{"", "0", "-1", "soon", "1.5", "99999999999999999999"} {
		_, err := l.writeTime(English, ms)
		require.Error(t, err, ms)
		assert.NotContains(t, err.Error(), "soon", "the value is not said")
	}
}

func TestWriteWait(t *testing.T) {
	t.Parallel()
	l := testLibrary(t)
	for seconds, want := range map[string]string{
		"1": "1 minute", "59": "1 minute", "60": "1 minute", "90": "1 minute", "120": "2 minutes", "600": "10 minutes",
		"3599": "59 minutes", "3600": "1 hour", "5400": "1 hour", "7200": "2 hours", "86400": "24 hours",
		"172800": "48 hours", "172801": "2 days", "259199": "2 days", "604800": "7 days",
	} {
		got, err := l.writeWait(English, seconds)
		require.NoError(t, err)
		assert.Equal(t, want, got, seconds)
	}
	for _, seconds := range []string{"", "0", "-60", "ten", "1.5"} {
		_, err := l.writeWait(English, seconds)
		require.Error(t, err, seconds)
		assert.NotContains(t, err.Error(), "ten", "the value is not said")
	}

	t.Run("in the forms of a language", func(t *testing.T) {
		t.Parallel()
		l := testLibrary(t, "pl")
		l.phrases["pl"]["minutes.few"] = "{count} minuty"
		l.phrases["pl"]["minutes.many"] = "{count} minut"
		for seconds, want := range map[string]string{
			"60": "pl 1 minute", "120": "2 minuty", "300": "5 minut", "1320": "22 minuty",
			"7200": "pl 2 hours", // The file has no form of its own for a few hours.
		} {
			got, err := l.writeWait("pl", seconds)
			require.NoError(t, err)
			assert.Equal(t, want, got, seconds)
		}
	})
	t.Run("by the rule of the language it is said in", func(t *testing.T) {
		t.Parallel()
		// French has "one" for 0 and 1, Japanese for no number at all. Neither ships, so both are told in English.
		for _, language := range []string{"fr", "ja", "pl"} {
			got, err := l.writeWait(language, "60")
			require.NoError(t, err)
			assert.Equal(t, "1 minute", got, language)
			got, err = l.writeWait(language, "120")
			require.NoError(t, err)
			assert.Equal(t, "2 minutes", got, language)
		}
	})
}
