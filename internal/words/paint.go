package words

import (
	"encoding/hex"
	"errors"
	"math"
)

// paint is the colours of one mail, made from the project's one colour so that everything on it can be read.
type paint struct {
	// Button is behind the button's text, and Ink is that text.
	Button string
	Ink    string
	// Edge is the line round the button. It shows where a button ends whose colour is almost that of the mail.
	Edge string
	// Text is for links and the code on white. It is the project's colour only where that can be read there.
	Text string
}

const (
	// dark is the colour of the text of every mail, and of the button where the project set no colour.
	dark = "#111827"
	// edge is the line round a button that would not be seen without one.
	edge = "#6b7280"

	black = "#000000"
	white = "#ffffff"
)

// Contrasts that WCAG asks for.
const (
	// readable is the least one between ordinary text and what is behind it.
	readable = 4.5
	// noticed is the least one between a button and what is around it.
	noticed = 3
)

var (
	blackParts = [3]uint8{}
	whiteParts = [3]uint8{0xff, 0xff, 0xff}
)

// paintFor makes the colours of a mail. The server has no colour of its own to put where the project set none.
func paintFor(colour string) (paint, error) {
	if colour == "" {
		return paint{Button: dark, Ink: white, Edge: dark, Text: dark}, nil
	}
	parts, ok := parseColour(colour)
	if !ok {
		return paint{}, errors.New("the project's colour is not written as #rrggbb")
	}
	p := paint{Button: colour, Ink: inkOn(parts), Edge: colour, Text: colour}
	onWhite := contrast(parts, whiteParts)
	if onWhite < noticed {
		p.Edge = edge
	}
	if onWhite < readable {
		p.Text = dark
	}
	return p, nil
}

// inkOn returns black or white, whichever can be read better on a colour. One of the two always has a contrast of 4.5.
func inkOn(c [3]uint8) string {
	if contrast(c, whiteParts) >= contrast(c, blackParts) {
		return white
	}
	return black
}

// contrast is how well one colour can be read on another, from 1 to 21, as WCAG counts it.
func contrast(a, b [3]uint8) float64 {
	lighter, darker := luminance(a), luminance(b)
	if lighter < darker {
		lighter, darker = darker, lighter
	}
	return (lighter + 0.05) / (darker + 0.05)
}

// luminance is how bright a colour is to the eye, from 0 for black to 1 for white.
func luminance(c [3]uint8) float64 {
	var parts [3]float64
	for i, part := range c {
		share := float64(part) / 255
		if share <= 0.04045 {
			parts[i] = share / 12.92
			continue
		}
		parts[i] = math.Pow((share+0.055)/1.055, 2.4)
	}
	return 0.2126*parts[0] + 0.7152*parts[1] + 0.0722*parts[2]
}

// parseColour reads "#rrggbb" and nothing else. A colour goes into the style of a mail, where any other form of CSS
// would be a way to write more than a colour.
func parseColour(text string) ([3]uint8, bool) {
	var parts [3]uint8
	if len(text) != len(dark) || text[0] != '#' {
		return parts, false
	}
	if _, err := hex.Decode(parts[:], []byte(text[1:])); err != nil {
		return [3]uint8{}, false
	}
	return parts, true
}
