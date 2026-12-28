package connection

import (
	"strconv"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSafeXML(t *testing.T) {
	t.Parallel()
	// attributes is an element with that many attributes, and children one with that many elements inside it.
	attributes := func(n int) string {
		var all strings.Builder
		for i := range n {
			all.WriteString(` a` + strconv.Itoa(i) + `=""`)
		}
		return "<a" + all.String() + "/>"
	}
	children := func(n int) string { return "<a>" + strings.Repeat("<b/>", n) + "</a>" }
	levels := func(n int) string { return strings.Repeat("<a>", n) + strings.Repeat("</a>", n) }

	for _, tc := range []struct {
		name string
		doc  string
		why  xmlError
	}{
		{name: "a plain answer", doc: samlRight().xml()},
		{name: "a declaration", doc: `<?xml version="1.0" encoding="UTF-8" standalone="no"?><a/>`},
		{name: "a declaration in small letters", doc: `<?xml version='1.0' encoding='utf-8'?><a/>`},
		{name: "blanks around the root", doc: " \r\n\t<a/>\n"},
		{name: "a comment", doc: "<!-- one --><a>one<!-- two -->two</a><!-- three -->"},
		{name: "a section of plain text", doc: "<a>one<![CDATA[<b>&]]></a>"},
		{name: "the characters that XML itself names", doc: `<a b="&quot;&lt;&#13;&#10;&#9;">&amp;&gt;&#13;</a>`},
		{name: "the prefix of XML itself", doc: `<a xml:lang="en"/>`},
		{name: "one prefix for two namespaces, one after the other", doc: `<a><x:b xmlns:x="one"/><x:b xmlns:x="two"/></a>`},

		{name: "a document type", doc: "<!DOCTYPE a><a/>", why: errXMLDirective},
		{name: "an entity", doc: `<!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>`, why: errXMLDirective},
		{name: "an entity nobody declared", doc: "<a>&x;</a>", why: errXMLNotRead},

		{name: "a processing instruction", doc: "<a><?run this?></a>", why: errXMLInstruction},
		{name: "a style sheet", doc: `<?xml-stylesheet href="a.xsl"?><a/>`, why: errXMLInstruction},
		{name: "a declaration after a blank", doc: ` <?xml version="1.0"?><a/>`, why: errXMLInstruction},
		{name: "another instruction where the declaration may stand", doc: `<?other version="1.0"?><a/>`, why: errXMLInstruction},
		{name: "a declaration at the end", doc: `<a/><?xml version="1.0"?>`, why: errXMLInstruction},
		{name: "a declaration that says more", doc: `<?xml version="1.0" more="1"?><a/>`, why: errXMLInstruction},

		{name: "another encoding", doc: `<?xml version="1.0" encoding="ISO-8859-1"?><a/>`, why: errXMLEncoding},
		{name: "a byte that is no UTF-8", doc: "<a>\xff</a>", why: errXMLEncoding},
		{name: "UTF-16", doc: "\xff\xfe<\x00a\x00/\x00>\x00", why: errXMLEncoding},

		{name: "64 levels", doc: levels(maxXMLDepth)},
		{name: "65 levels", doc: levels(maxXMLDepth + 1), why: errXMLTooMany},
		{name: "as many elements as there may be", doc: children(maxXMLElements - 1)},
		{name: "one element more", doc: children(maxXMLElements), why: errXMLTooMany},
		{name: "as many attributes as there may be", doc: attributes(maxXMLAttributes)},
		{name: "one attribute more", doc: attributes(maxXMLAttributes + 1), why: errXMLTooMany},

		{name: "an attribute twice", doc: `<a b="1" b="2"/>`, why: errXMLTwice},
		{name: "an attribute twice under two prefixes", doc: `<a xmlns:x="one" xmlns:y="one" x:b="1" y:b="2"/>`, why: errXMLTwice},
		{name: "a prefix declared twice", doc: `<a xmlns:x="one" xmlns:x="two"/>`, why: errXMLTwice},

		{name: "a second root", doc: "<a/><b/>", why: errXMLOutside},
		{name: "text beside the root", doc: "<a/>more", why: errXMLOutside},
		{name: "a blank that is none in XML beside the root", doc: "<a/>\u00a0", why: errXMLOutside},

		{name: "an element whose prefix is empty", doc: `<:a xmlns="one"/>`, why: errXMLPrefix},
		{name: "an attribute whose prefix is empty", doc: `<a :xmlns="one"/>`, why: errXMLPrefix},
		{name: "a prefix nobody declared", doc: "<x:a/>", why: errXMLPrefix},
		{name: "a prefix of an attribute nobody declared", doc: `<a x:b="1"/>`, why: errXMLPrefix},
		{name: "a prefix after the element that declares it", doc: `<a><x:b xmlns:x="one"/><x:b/></a>`, why: errXMLPrefix},
		{name: "a prefix whose meaning is taken away", doc: `<a xmlns:x="one"><x:b xmlns:x=""/></a>`, why: errXMLPrefix},
		{name: "another meaning for the prefix of XML itself", doc: `<a xmlns:xml="one"/>`, why: errXMLPrefix},
		{name: "a meaning for the prefix that declares", doc: `<a xmlns:xmlns="one"/>`, why: errXMLPrefix},
		{name: "another prefix for the namespace of XML itself", doc: `<a xmlns:x="http://www.w3.org/XML/1998/namespace"/>`, why: errXMLPrefix},
		{name: "another prefix for the namespace that declares", doc: `<a xmlns:x="http://www.w3.org/2000/xmlns/"/>`, why: errXMLPrefix},
		{name: "no prefix for the namespace of XML itself", doc: `<a xmlns="http://www.w3.org/XML/1998/namespace"/>`, why: errXMLPrefix},
		{name: "no prefix for the namespace that declares", doc: `<a xmlns="http://www.w3.org/2000/xmlns/"/>`, why: errXMLPrefix},
		{name: "an element with the prefix that declares", doc: "<xmlns:a/>", why: errXMLPrefix},
		{name: "two colons in a name", doc: `<x::a xmlns:x="one"/>`, why: errXMLNotRead},

		{name: "not XML", doc: `{"a": "b"}`, why: errXMLOutside},
		{name: "nothing", doc: "", why: errXMLNotRead},
		{name: "blanks alone", doc: " \n", why: errXMLNotRead},
		{name: "an element that does not end", doc: "<a>", why: errXMLNotRead},
		{name: "an element that ends as another", doc: "<a></b>", why: errXMLNotRead},
		{name: "an end alone", doc: "</a>", why: errXMLNotRead},
		{name: "an attribute with no quotes", doc: "<a b=c/>", why: errXMLNotRead},
		{name: "another version of XML", doc: `<?xml version="1.1"?><a/>`, why: errXMLNotRead},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := safeXML([]byte(tc.doc), maxAnswerBytes)
			if tc.why == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, tc.why)
		})
	}

	t.Run("exactly as long as it may be", func(t *testing.T) {
		t.Parallel()
		assert.NoError(t, safeXML([]byte("<a/>"), 4))
		assert.ErrorIs(t, safeXML([]byte("<a/>"), 3), errXMLTooLong)
	})
}

func TestPiecesOfWhatDoesNotEnd(t *testing.T) {
	t.Parallel()
	for name, doc := range map[string]string{
		"an element that does not end":    "<a><b></b>",
		"an element that ends as another": "<a><b></a></b>",
		"an end alone":                    "<a></a></a>",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := piecesOf([]byte(doc))
			require.ErrorIs(t, err, errXMLNotRead)
		})
	}
}

func TestStayTheSame(t *testing.T) {
	t.Parallel()
	first, err := piecesOf([]byte(`<a xmlns:x="one" x:b="1">text<c/></a>`))
	require.NoError(t, err)
	for _, tc := range []struct {
		name    string
		written string
		same    bool
	}{
		{"the same", `<a xmlns:x="one" x:b="1">text<c></c></a>`, true},
		{"another text", `<a xmlns:x="one" x:b="1">other<c/></a>`, false},
		{"another value", `<a xmlns:x="one" x:b="2">text<c/></a>`, false},
		{"another meaning of a prefix", `<a xmlns:x="two" x:b="1">text<c/></a>`, false},
		{"an attribute that lost its prefix", `<a xmlns:x="one" b="1">text<c/></a>`, false},
		{"an element less", `<a xmlns:x="one" x:b="1">text</a>`, false},
		{"what cannot be read", `<a xmlns:x="one" x:b="1">text<c/>`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := stayTheSame(first, []byte(tc.written))
			if tc.same {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, errXMLTwoWays)
		})
	}
}

func FuzzSafeXML(f *testing.F) {
	for _, doc := range []string{
		samlRight().xml(),
		`<?xml version="1.0" encoding="UTF-8"?><a xmlns="one" xmlns:x="two"><x:b x:c="&#13;">one<!-- -->two</x:b></a>`,
		`<!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>`,
		`<:a xmlns="one"/>`, `<a :xmlns="one"/>`, `<x::a/>`, "<a><![CDATA[<b>]]></a>", "<a/><b/>", "<a><?b?></a>", "",
	} {
		f.Add([]byte(doc))
	}
	f.Fuzz(func(t *testing.T, doc []byte) {
		if safeXML(doc, maxAnswerBytes) != nil {
			return
		}
		tree := etree.NewDocument()
		require.NoError(t, tree.ReadFromBytes(doc))
		tree.WriteSettings = etree.WriteSettings{CanonicalEndTags: true, CanonicalText: true, CanonicalAttrVal: true}
		written, err := tree.WriteToBytes()
		require.NoError(t, err)
		assert.NoError(t, safeXML(written, len(written)))
	})
}

func TestRootOf(t *testing.T) {
	t.Parallel()
	root, err := rootOf([]byte("<!-- one --><a/>"))
	require.NoError(t, err)
	assert.Equal(t, "a", root.Tag)
	for _, doc := range []string{"", "<!-- one -->", "<a>"} {
		_, err := rootOf([]byte(doc))
		assert.ErrorIs(t, err, errXMLNotRead, doc)
	}
}

func TestReadingElements(t *testing.T) {
	t.Parallel()
	root := samlRead(t, `<a xmlns="one" xmlns:x="two" x:id="with a prefix" id="without">`+
		`<b>one<!-- --> and<c/> two</b><x:b/><b/></a>`)

	var tags []string
	for _, el := range elementsOf(root) {
		tags = append(tags, el.FullTag())
	}
	assert.Equal(t, []string{"a", "b", "c", "x:b", "b"}, tags)

	assert.Equal(t, "without", attributeOf(root, "id"))
	assert.Empty(t, attributeOf(root, "x"))
	assert.Empty(t, attributeOf(samlRead(t, `<a xmlns:x="two" x:id="with a prefix"/>`), "id"))

	assert.Equal(t, "one and two", wholeText(childOf(root, "one", "b")))
	assert.Empty(t, wholeText(root))

	assert.True(t, isNamed(root, "one", "a"))
	assert.False(t, isNamed(root, "two", "a"))
	assert.Equal(t, "x:b", childOf(root, "two", "b").FullTag())
	assert.Nil(t, childOf(root, "one", "c"), "it is not directly inside")

	assert.True(t, holds(samlRead(t, `<a xmlns="one"><b/> <c/></a>`), "one", "b", "c"))
	assert.False(t, holds(samlRead(t, `<a xmlns="one"><c/><b/></a>`), "one", "b", "c"))
	assert.False(t, holds(samlRead(t, `<a xmlns="one"><b/><c/><c/></a>`), "one", "b", "c"))
	assert.False(t, holds(root, "one", "b", "b", "b"), "one of them is in another namespace")
	assert.True(t, holds(samlRead(t, "<a>text</a>"), "one"))
}
