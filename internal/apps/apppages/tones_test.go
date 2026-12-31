package apppages

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tonesFor are the brand colors that the pages are held to, all around the circle and at both its ends.
var tonesFor = map[string]string{
	"red": "#e11d48", "orange": "#f28c28", "yellow": "#facc15", "green": "#12805c", "teal": "#14b8a6", "blue": "#1a73e8",
	"indigo": "#4b5bf5", "pink": "#d6219c", "near black": "#0b0f14", "near white": "#fafaf5",
	"black": "#000000", "white": "#ffffff", "gray": "#808080", "violet": "#7c3aed", "pure blue": "#0000ff", "pure yellow": "#ffff00",
}

// tonesHold checks everything that has to be read or made out on a page of one color.
func tonesHold(t *testing.T, own tone) {
	t.Helper()
	for scheme, th := range map[string]theme{"light": lightOf(own), "dark": darkOf(own)} {
		at := fmt.Sprintf("%v in the %s", own, scheme)
		for _, part := range []float64{0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1} {
			fill := mix(th.first, th.second, part)
			assert.GreaterOrEqual(t, contrast(fill, th.onMain), 4.5, "the words on the main button of %s", at)
			assert.GreaterOrEqual(t, contrast(fill, th.card), 3.0, "the main button of %s", at)
		}
		assert.NotEqual(t, th.first, th.second, "the main button of %s goes from one tone to another", at)
		for name, under := range map[string]tone{"page": th.page, "card": th.card, "field": th.well} {
			assert.GreaterOrEqual(t, contrast(th.link, under), 4.5, "a link on the %s of %s", name, at)
			assert.GreaterOrEqual(t, contrast(th.quiet, under), 4.5, "the quiet words on the %s of %s", name, at)
		}
		assert.GreaterOrEqual(t, contrast(th.edge, th.card), 3.0, "the edge of a field on the card of %s", at)
		assert.GreaterOrEqual(t, contrast(th.edge, th.well), 3.0, "the edge of a field around it in %s", at)
		for _, glow := range th.glows {
			assert.GreaterOrEqual(t, contrast(glow, th.quiet), 4.5, "the quiet words in a light of %s", at)
			assert.GreaterOrEqual(t, contrast(mix(th.card, glow, seeThrough), th.quiet), 4.5, "the quiet words on the card over a light of %s", at)
			assert.NotEqual(t, th.page, glow, "%s has its lights", at)
		}
	}
}

func TestTonesOfABrand(t *testing.T) {
	t.Parallel()
	for name, color := range tonesFor {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			own, ok := colorOf(color)
			require.True(t, ok)
			tonesHold(t, own)
		})
	}
}

// TestTonesAroundTheCircle holds every hue to the same, pale and deep, dull and full.
func TestTonesAroundTheCircle(t *testing.T) {
	t.Parallel()
	for degrees := 0.0; degrees < 360; degrees += 5 {
		for _, full := range []float64{0.25, 0.6, 1} {
			for _, height := range []float64{0.15, 0.35, 0.5, 0.65, 0.85} {
				tonesHold(t, hue{degrees: degrees, full: full, way: 1}.at(0, 1, height))
			}
		}
	}
}

func TestHueOf(t *testing.T) {
	t.Parallel()
	for name, color := range tonesFor {
		own, ok := colorOf(color)
		require.True(t, ok)
		h := hueOf(own)
		if h.full > 0.5 {
			assert.Equal(t, own, h.at(0, 1, own.height()), "%s is itself where nothing is turned", name)
		}
		for _, turn := range []float64{turnButton, turnLight} {
			from, to := hueOf(h.at(0, 1, 0.5)), hueOf(h.at(turn, 1, 0.5))
			if h.full > 0.5 {
				assert.Greater(t, turned(from.degrees, to.degrees), turn-2, name)
				assert.Less(t, turned(from.degrees, to.degrees), turn+2, name)
			}
		}
	}
}

// turned is how many degrees lie between two hues.
func turned(from, to float64) float64 {
	apart := from - to
	if apart < 0 {
		apart = -apart
	}
	return min(apart, 360-apart)
}

func TestColorOf(t *testing.T) {
	t.Parallel()
	read, ok := colorOf("#1A73e8")
	assert.True(t, ok)
	assert.Equal(t, tone{0x1a, 0x73, 0xe8}, read)
	for _, setting := range []string{
		"", "#", "#fff", "1a73e8", "#1a73e8 ", "#1a73e80", "#1a73g8", "red", "rgb(1 2 3)", "#12345;", "#</styl", "url(#1)",
	} {
		_, ok := colorOf(setting)
		assert.False(t, ok, "%q", setting)
	}
}

func TestTonesOf(t *testing.T) {
	t.Parallel()

	t.Run("nothing but numbers goes into the style", func(t *testing.T) {
		t.Parallel()
		line := regexp.MustCompile(`^  --[a-z-]+-(light|dark): rgb\(\d{1,3} \d{1,3} \d{1,3}\);$`)
		for _, setting := range []string{"#1a73e8", "", "}</style><script>alert(1)</script>", "#12;}</"} {
			lines := strings.Split(strings.TrimSuffix(tonesOf(setting), "\n"), "\n")
			require.Equal(t, []string{":root {", "}"}, []string{lines[0], lines[len(lines)-1]})
			for _, one := range lines[1 : len(lines)-1] {
				assert.Regexp(t, line, one)
			}
		}
	})

	t.Run("what is no color changes nothing", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, tonesOf(""), tonesOf("red"))
		assert.NotEqual(t, tonesOf(""), tonesOf("#12805c"))
	})

	t.Run("page.css and the tones know the same names", func(t *testing.T) {
		t.Parallel()
		names := func(pattern, text string) []string {
			seen := map[string]bool{}
			var found []string
			for _, one := range regexp.MustCompile(pattern).FindAllStringSubmatch(text, -1) {
				if !seen[one[1]] {
					seen[one[1]] = true
					found = append(found, one[1])
				}
			}
			return found
		}
		assert.ElementsMatch(t, names(`--([a-z-]+-(?:light|dark)):`, tonesOf("")), names(`var\(--([a-z-]+-(?:light|dark))\)`, string(style)))
	})

	t.Run("the card lets through no more than the tones were held to", func(t *testing.T) {
		t.Parallel()
		for _, one := range regexp.MustCompile(`--glass: (\d+)%`).FindAllStringSubmatch(string(style), -1) {
			assert.GreaterOrEqual(t, one[1], fmt.Sprintf("%.0f", 100*(1-seeThrough)))
		}
	})
}

func BenchmarkTonesOf(b *testing.B) {
	for b.Loop() {
		tonesOf("#facc15")
	}
}
