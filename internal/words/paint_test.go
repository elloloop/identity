package words

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPaint(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		colour string
		want   paint
	}{
		"no colour": {
			want: paint{Button: dark, Ink: white, Edge: dark, Text: dark},
		},
		"a dark blue is read on white too": {
			colour: "#1a3c8c",
			want:   paint{Button: "#1a3c8c", Ink: white, Edge: "#1a3c8c", Text: "#1a3c8c"},
		},
		"an orange that is seen on white and not read there": {
			colour: "#e8590c",
			want:   paint{Button: "#e8590c", Ink: black, Edge: "#e8590c", Text: dark},
		},
		"yellow": {
			colour: "#ffdd00",
			want:   paint{Button: "#ffdd00", Ink: black, Edge: edge, Text: dark},
		},
		"white": {
			colour: "#FFFFFF",
			want:   paint{Button: "#FFFFFF", Ink: black, Edge: edge, Text: dark},
		},
		"black": {
			colour: "#000000",
			want:   paint{Button: "#000000", Ink: white, Edge: "#000000", Text: "#000000"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := paintFor(c.colour)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	_, err := paintFor("red")
	assert.Error(t, err, "a name of a colour")
}

func TestInkOnEveryColour(t *testing.T) {
	t.Parallel()
	inks := map[string][3]uint8{black: blackParts, white: whiteParts}
	for r := range uint8(16) {
		for g := range uint8(16) {
			for b := range uint8(16) {
				c := [3]uint8{r * 17, g * 17, b * 17}
				ink, ok := inks[inkOn(c)]
				require.True(t, ok, "%v", c)
				require.GreaterOrEqual(t, contrast(c, ink), readable, "%v", c)
			}
		}
	}
	assert.Equal(t, black, inkOn([3]uint8{0xff, 0xff, 0}), "yellow")
	assert.Equal(t, white, inkOn([3]uint8{0, 0, 0x80}), "navy")
}

func TestContrast(t *testing.T) {
	t.Parallel()
	red, blue := [3]uint8{0xff, 0, 0}, [3]uint8{0, 0, 0xff}
	assert.InDelta(t, 21, contrast(blackParts, whiteParts), 0.001)
	assert.InDelta(t, 1, contrast(red, red), 0.001)
	assert.InDelta(t, contrast(red, blue), contrast(blue, red), 0.000001)

	assert.Greater(t, contrast([3]uint8{0x76, 0x76, 0x76}, whiteParts), readable)
	assert.Less(t, contrast([3]uint8{0x77, 0x77, 0x77}, whiteParts), readable)
}

func TestParseColour(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]struct {
		parts [3]uint8
		ok    bool
	}{
		"#1a73e8":                   {parts: [3]uint8{0x1a, 0x73, 0xe8}, ok: true},
		"#1A73E8":                   {parts: [3]uint8{0x1a, 0x73, 0xe8}, ok: true},
		"#abc":                      {},
		"1a73e8":                    {},
		"1a73e8#":                   {},
		"#1a73eg":                   {},
		"#1a73e8;background:url(x)": {},
		"red":                       {},
		"":                          {},
	} {
		parts, ok := parseColour(text)
		assert.Equal(t, want.ok, ok, "%q", text)
		assert.Equal(t, want.parts, parts, "%q", text)
	}
}
