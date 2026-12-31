package apppages

import (
	"encoding/hex"
	"fmt"
	"math"
	"strings"
)

// tone is a color by its red, its green and its blue.
type tone [3]uint8

var (
	white = tone{255, 255, 255}
	black = tone{}
	// indigo is what the pages are worked out from for a project that gives no color.
	indigo = tone{83, 88, 213}
	// quietLight and quietDark are the quietest words of a page. Every light behind them is held to be weak enough.
	quietLight, quietDark = tone{86, 90, 107}, tone{171, 173, 192}
)

const (
	// violet is where violet is on the circle of colors. The other tones go toward it, and the edge of the card away.
	violet = 265.0
	// turnButton, turnLight and turnRim are how far: the end of the main button, the second light and the edge.
	turnButton, turnLight, turnRim = 22.0, 32.0, 24.0

	// readsWords and standsOut are the least contrast of words, and of an edge or a button, with what is behind them.
	readsWords, standsOut = 4.5, 3.0
	// seeThrough is how much of the light behind it the card lets through at most, as page.css has it.
	seeThrough = 0.26
)

// colorOf reads "#rrggbb" and nothing else, so that no other text of a setting is ever near a style.
func colorOf(setting string) (tone, bool) {
	var read tone
	digits, found := strings.CutPrefix(setting, "#")
	if !found || len(digits) != 2*len(read) {
		return tone{}, false
	}
	if _, err := hex.Decode(read[:], []byte(digits)); err != nil {
		return tone{}, false
	}
	return read, true
}

// tonesOf works every tone of a page out of the project's one color, for the light and for the dark, and returns them as
// the variables that page.css is written with. Only numbers that were worked out here are in it.
//
// The main button goes from the color to one a step nearer to violet. The page and the card are the color in its
// lightest and its darkest. Links and the edges of the fields are the nearest tones of it that can be made out there.
// Where words could not be read, it is the color that gives way.
func tonesOf(color string) string {
	own, ok := colorOf(color)
	if !ok {
		own = indigo
	}
	var css strings.Builder
	css.WriteString(":root {\n")
	for _, one := range []struct {
		scheme string
		tones  theme
	}{{"light", lightOf(own)}, {"dark", darkOf(own)}} {
		t := one.tones
		for _, v := range []struct {
			name string
			tone tone
		}{
			{"first", t.first},
			{"second", t.second},
			{"on-main", t.onMain},
			{"link", t.link},
			{"edge", t.edge},
			{"page", t.page},
			{"card", t.card},
			{"rim", t.rim},
			{"glow-one", t.glows[0]},
			{"glow-two", t.glows[1]},
			{"quiet", t.quiet},
		} {
			_, _ = fmt.Fprintf(&css, "  --%s-%s: rgb(%d %d %d);\n", v.name, one.scheme, v.tone[0], v.tone[1], v.tone[2]) // A Builder never fails.
		}
	}
	css.WriteString("}\n")
	return css.String()
}

// theme is a page in the light or in the dark. well is what the fields are filled with, and glows are the middles of the
// two lights behind the card.
type theme struct {
	first, second, onMain tone
	link, edge            tone
	page, card, well, rim tone
	glows                 [2]tone
	quiet                 tone
}

func lightOf(own tone) theme {
	h := hueOf(own)
	t := theme{page: mix(white, h.at(turnButton/2, 1, 0.6), 0.055), card: white, well: white, quiet: quietLight}
	t.rim = h.at(-turnRim, 0.6, 0.8)
	return t.painted(own, h, false, readsWords, [2]tone{h.at(0, 1, 0.66), h.at(turnLight, 0.9, 0.68)}, 0.24)
}

func darkOf(own tone) theme {
	h := hueOf(own)
	night := h.at(turnButton/2, math.Min(1, 0.73/math.Max(h.full, 0.01)), 0.06)
	t := theme{page: night, card: h.at(turnButton/2, math.Min(1, 0.62/math.Max(h.full, 0.01)), 0.12), well: night, quiet: quietDark}
	t.rim = h.at(-turnRim, 0.32, 0.47)
	return t.painted(own, h, true, 7, [2]tone{h.at(0, 0.7, 0.36), h.at(turnLight, 0.64, 0.34)}, 1)
}

// painted puts what stands on a page on it. up says that a color is made lighter to be made out there, links is the
// contrast they have, and strongest is how strong the lights are where nothing stops them.
func (t theme) painted(own tone, h hue, up bool, links float64, lights [2]tone, strongest float64) theme {
	t.first, t.second, t.onMain = button(own, h, t.card, up)
	t.link = h.until(own, up, 1, func(one tone) bool {
		return contrast(one, t.page) >= links && contrast(one, t.card) >= links && contrast(one, t.well) >= links
	})
	t.edge = until(t.card, t.link, func(one tone) bool {
		return contrast(one, t.card) >= standsOut && contrast(one, t.well) >= standsOut
	})
	for i, light := range lights {
		t.glows[i] = until(mix(t.page, light, strongest), t.page, func(one tone) bool {
			return contrast(one, t.quiet) >= readsWords && contrast(mix(t.card, one, seeThrough), t.quiet) >= readsWords
		})
	}
	return t
}

// button returns the two ends of the main button, and the words on it: white ones where the color need only be a little
// deeper for that, and black ones else. The first end is held to a little more than has to be, for room on the way to
// the second.
func button(own tone, h hue, card tone, up bool) (first, second, words tone) {
	const room, deepest = 1.06, 0.7
	stands := h.until(own, up, 1, func(one tone) bool { return contrast(one, card) >= room*standsOut })
	first, words = h.until(stands, false, stands.height()*(1-deepest), func(one tone) bool { return contrast(one, white) >= room*readsWords }), white
	if contrast(first, white) < room*readsWords || contrast(first, card) < room*standsOut {
		first, words = h.until(stands, true, 1, func(one tone) bool { return contrast(one, black) >= room*readsWords }), black
	}
	return first, end(first, h, card, words), words
}

// end is where the main button goes to from first. Of one hue some heights are too bright for the words and some too
// dark for the card, so it is the nearest height at which the whole way there can be read and made out.
func end(first tone, h hue, card, words tone) tone {
	const step, steps = 0.01, 100
	wanted := first.height() * 0.94
	for i := range steps {
		for _, height := range [...]float64{wanted - float64(i)*step, wanted + float64(i)*step} {
			if height <= 0 || height >= 1 {
				continue
			}
			if one := h.at(turnButton, 0.9, height); reads(first, one, card, words) {
				return one
			}
		}
	}
	return first
}

// reads says whether words can be read, and the button made out on its card, all the way from one end to the other.
func reads(first, second, card, words tone) bool {
	const steps = 20
	for i := range steps + 1 {
		one := mix(first, second, float64(i)/steps)
		if contrast(one, words) < readsWords || contrast(one, card) < standsOut {
			return false
		}
	}
	return true
}

// until goes from a color toward another as far as it has to.
func until(from, toward tone, does func(tone) bool) tone {
	const step = 0.02
	for part := 0.0; part < 1; part += step {
		if one := mix(from, toward, part); does(one) {
			return one
		}
	}
	return toward
}

func mix(from, toward tone, part float64) tone {
	var made tone
	for i := range made {
		made[i] = uint8(math.Round(float64(from[i]) + (float64(toward[i])-float64(from[i]))*part))
	}
	return made
}

// contrast is how far two colors are apart, by the measure of the WCAG.
func contrast(one, other tone) float64 {
	high, low := one.light(), other.light()
	return (math.Max(high, low) + 0.05) / (math.Min(high, low) + 0.05)
}

func (t tone) light() float64 {
	return 0.2126*linear(t[0]) + 0.7152*linear(t[1]) + 0.0722*linear(t[2])
}

func linear(part uint8) float64 {
	p := float64(part) / 255
	if p <= 0.04045 {
		return p / 12.92
	}
	return math.Pow((p+0.055)/1.055, 2.4)
}

// height is how light a color is as HSL counts it: half of its strongest part and its weakest.
func (t tone) height() float64 {
	return (float64(max(t[0], t[1], t[2])) + float64(min(t[0], t[1], t[2]))) / 510
}

// hue is where a color is on the circle, in degrees, and how full it is. way is 1 or -1, whichever leads to violet.
type hue struct {
	degrees, full, way float64
}

func hueOf(own tone) hue {
	red, green, blue := float64(own[0])/255, float64(own[1])/255, float64(own[2])/255
	most, least := max(red, green, blue), min(red, green, blue)
	spread := most - least
	if spread == 0 {
		return hue{way: 1}
	}
	var sixth float64
	switch most {
	case red:
		sixth = math.Mod((green-blue)/spread+6, 6)
	case green:
		sixth = (blue-red)/spread + 2
	default:
		sixth = (red-green)/spread + 4
	}
	h := hue{degrees: sixth * 60, way: 1}
	// Next to black and to white the least trace of a hue counts as a full one, and the page would be of a color that
	// nobody sees in the project's.
	h.full = min(spread/(1-math.Abs(most+least-1)), 4*spread)
	if math.Mod(violet-h.degrees+360, 360) > 180 {
		h.way = -1
	}
	return h
}

// until makes a color of this hue lighter (up) or deeper as far as it has to, and by no more than most of its height. It
// stays as full as it is, where white or black mixed into it would make it dull.
func (h hue) until(from tone, up bool, most float64, does func(tone) bool) tone {
	const step = 0.01
	way := -step
	if up {
		way = step
	}
	one := from
	for i := 1; !does(one); i++ {
		height := from.height() + float64(i)*way
		if height < 0 || height > 1 || float64(i)*step > most {
			break
		}
		one = h.at(0, 1, height)
	}
	return one
}

// at is a tone near the hue: turned toward violet by some degrees, or away from it, as full as a part of what the color
// is, and of a height.
func (h hue) at(turn, part, height float64) tone {
	full := h.full * part
	at := math.Mod(h.degrees+h.way*turn+360, 360) / 30
	reach := full * math.Min(height, 1-height)
	var made tone
	for i, from := range [...]float64{0, 8, 4} {
		k := math.Mod(from+at, 12)
		made[i] = uint8(math.Round(255 * (height - reach*math.Max(-1, math.Min(min(k-3, 9-k), 1)))))
	}
	return made
}
