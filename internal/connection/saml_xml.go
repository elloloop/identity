package connection

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/beevik/etree"
)

// The most that one SAML document may hold. An answer has a few dozen elements, and one provider's metadata a few
// hundred. Without these, a short document could keep a reader busy for a long time.
const (
	maxXMLDepth      = 64
	maxXMLElements   = 10_000
	maxXMLAttributes = 64
)

// The namespaces that XML itself owns. Their prefixes mean the same in every document.
const (
	xmlSpace   = "http://www.w3.org/XML/1998/namespace"
	xmlnsSpace = "http://www.w3.org/2000/xmlns/"
)

// xmlBlanks is what XML takes for white space. No other blank may stand beside the root element.
const xmlBlanks = " \t\r\n"

// xmlError says in one word why XML is not read. The word is for a log line and for choosing what to tell somebody, and
// nothing of the document is in it.
type xmlError string

func (f xmlError) Error() string { return "the XML is refused: " + string(f) }

const (
	errXMLTooLong     xmlError = "too_long"    // longer than it may be
	errXMLTooMany     xmlError = "too_many"    // too deep, too many elements, or too many attributes on one
	errXMLEncoding    xmlError = "encoding"    // not UTF-8, or said to be something else
	errXMLDirective   xmlError = "directive"   // a document type or an entity
	errXMLInstruction xmlError = "instruction" // a processing instruction, or a declaration that is not at the start
	errXMLOutside     xmlError = "outside"     // something beside the root element
	errXMLTwice       xmlError = "twice"       // an attribute that stands twice on one element
	errXMLPrefix      xmlError = "prefix"      // a prefix that means nothing, or another thing than it must
	errXMLNotRead     xmlError = "not_read"    // no XML
	errXMLTwoWays     xmlError = "two_ways"    // XML that reads differently after it is written again
)

// xmlDeclaration is what may stand in the declaration at the start of a document.
var xmlDeclaration = regexp.MustCompile(`^version\s*=\s*["']1\.0["']` +
	`(\s+encoding\s*=\s*["'](?i:utf-8)["'])?(\s+standalone\s*=\s*["'](yes|no)["'])?\s*$`)

// piecesOf reads a document piece by piece and refuses the first that safeXML does not let through. Text that stands
// in several parts next to each other is one piece, and blanks around the root element are none.
func piecesOf(doc []byte) ([]xml.Token, error) {
	reader := xml.NewDecoder(bytes.NewReader(doc))
	reader.CharsetReader = func(string, io.Reader) (io.Reader, error) { return nil, errXMLEncoding }
	walk := xmlWalk{meanings: map[string][]string{"xml": {xmlSpace}, "xmlns": {xmlnsSpace}}}
	var pieces []xml.Token
	for {
		atStart := reader.InputOffset() == 0
		piece, err := reader.RawToken()
		if errors.Is(err, io.EOF) {
			return pieces, walk.ends()
		}
		if errors.Is(err, errXMLEncoding) {
			return nil, errXMLEncoding
		}
		if err != nil {
			return nil, errXMLNotRead
		}
		if err := walk.takes(piece, atStart); err != nil {
			return nil, err
		}
		if text, isText := piece.(xml.CharData); isText {
			pieces = withText(pieces, text, len(walk.open) > 0)
			continue
		}
		pieces = append(pieces, xml.CopyToken(piece))
	}
}

// withText adds text to the pieces before it: to the last of them where that is text too, and not at all where the
// text is empty or stands outside the root element.
func withText(pieces []xml.Token, text xml.CharData, inside bool) []xml.Token {
	if !inside || len(text) == 0 {
		return pieces
	}
	if before, isText := pieces[len(pieces)-1].(xml.CharData); isText {
		before = append(before, text...)
		pieces[len(pieces)-1] = before
		return pieces
	}
	return append(pieces, text.Copy())
}

// xmlWalk is where a reader stands in a document.
type xmlWalk struct {
	open     []openElement
	meanings map[string][]string // of each prefix, the innermost last
	elements int
}

// openElement is an element whose end has not come yet, and the prefixes it gave a meaning.
type openElement struct {
	name     xml.Name
	prefixes []string
}

// takes looks at the next piece. atStart says whether it is the first thing in the document.
func (w *xmlWalk) takes(piece xml.Token, atStart bool) error {
	switch piece := piece.(type) {
	case xml.StartElement:
		return w.begins(piece)
	case xml.EndElement:
		return w.closes(piece)
	case xml.CharData:
		if len(w.open) == 0 && len(bytes.Trim(piece, xmlBlanks)) > 0 {
			return errXMLOutside
		}
	case xml.ProcInst:
		if !atStart || piece.Target != "xml" || !xmlDeclaration.Match(piece.Inst) {
			return errXMLInstruction
		}
	case xml.Directive:
		return errXMLDirective
	}
	return nil
}

// begins opens an element, whose own attributes say what the prefixes on it and in it mean.
func (w *xmlWalk) begins(el xml.StartElement) error {
	w.elements++
	if len(w.open) == 0 && w.elements > 1 {
		return errXMLOutside
	}
	if len(w.open) == maxXMLDepth || w.elements > maxXMLElements || len(el.Attr) > maxXMLAttributes {
		return errXMLTooMany
	}
	begun := openElement{name: el.Name}
	for _, a := range el.Attr {
		prefix, declares := declaredPrefix(a.Name)
		if !declares {
			continue
		}
		if !mayMean(prefix, a.Value) {
			return errXMLPrefix
		}
		w.meanings[prefix] = append(w.meanings[prefix], a.Value)
		begun.prefixes = append(begun.prefixes, prefix)
	}
	w.open = append(w.open, begun)

	if _, known := w.meaning(el.Name); !known || el.Name.Space == "xmlns" {
		return errXMLPrefix
	}
	seen := make(map[xml.Name]bool, len(el.Attr))
	for _, a := range el.Attr {
		space, known := w.meaning(a.Name)
		if !known {
			return errXMLPrefix
		}
		name := xml.Name{Space: space, Local: a.Name.Local}
		if seen[name] {
			return errXMLTwice
		}
		seen[name] = true
	}
	return nil
}

// closes ends the innermost element, which must be the one that is named, and forgets what its prefixes meant.
func (w *xmlWalk) closes(el xml.EndElement) error {
	last := len(w.open) - 1
	if last < 0 || w.open[last].name != el.Name {
		return errXMLNotRead
	}
	for _, prefix := range w.open[last].prefixes {
		w.meanings[prefix] = w.meanings[prefix][:len(w.meanings[prefix])-1]
	}
	w.open = w.open[:last]
	return nil
}

// ends says whether the document is whole: one root element, which is closed.
func (w *xmlWalk) ends() error {
	if w.elements == 0 || len(w.open) > 0 {
		return errXMLNotRead
	}
	return nil
}

// meaning is the namespace the prefix of a name stands for here, and whether the name can be read at all. A name
// without a prefix is given none, whatever the namespace around it: for an attribute that is what it means, and for an
// element nobody asks.
func (w *xmlWalk) meaning(name xml.Name) (space string, known bool) {
	// A colon at the start or the end is left in the name. Readers do not agree on what it means.
	if strings.Contains(name.Local, ":") {
		return "", false
	}
	if name.Space == "" {
		return "", true
	}
	spaces := w.meanings[name.Space]
	if len(spaces) == 0 {
		return "", false
	}
	return spaces[len(spaces)-1], true
}

// declaredPrefix is the prefix an attribute gives a meaning, and whether it is such an attribute. The namespace of
// names without a prefix is that of the empty one.
func declaredPrefix(name xml.Name) (string, bool) {
	if name.Space == "xmlns" {
		return name.Local, true
	}
	return "", name.Space == "" && name.Local == "xmlns"
}

// mayMean says whether a prefix may be given a namespace. XML keeps two of each for itself, and a prefix that was given
// a meaning cannot be given none.
func mayMean(prefix, space string) bool {
	switch prefix {
	case "xmlns":
		return false
	case "xml":
		return space == xmlSpace
	case "":
		return space != xmlSpace && space != xmlnsSpace
	default:
		return space != "" && space != xmlSpace && space != xmlnsSpace
	}
}

// rootOf reads a document that safeXML let through.
func rootOf(doc []byte) (*etree.Element, error) {
	tree := etree.NewDocument()
	if err := tree.ReadFromBytes(doc); err != nil {
		return nil, errXMLNotRead
	}
	root := tree.Root()
	if root == nil {
		return nil, errXMLNotRead
	}
	return root, nil
}

// elementsOf is an element and every one inside it, in the order they stand in.
func elementsOf(el *etree.Element) []*etree.Element {
	all := []*etree.Element{el}
	for _, child := range el.ChildElements() {
		all = append(all, elementsOf(child)...)
	}
	return all
}

// isNamed says whether an element has a name in a namespace.
func isNamed(el *etree.Element, space, tag string) bool {
	return el.Tag == tag && el.NamespaceURI() == space
}

// holds says whether the elements directly inside el are exactly those with these names, in this order and in one
// namespace.
func holds(el *etree.Element, space string, tags ...string) bool {
	return slices.EqualFunc(el.ChildElements(), tags, func(child *etree.Element, tag string) bool {
		return isNamed(child, space, tag)
	})
}

// childOf is the first element directly inside el with a name in a namespace, or nil.
func childOf(el *etree.Element, space, tag string) *etree.Element {
	for _, child := range el.ChildElements() {
		if isNamed(child, space, tag) {
			return child
		}
	}
	return nil
}

// attributeOf is the attribute of that name without a prefix, or empty. One with a prefix has another name.
func attributeOf(el *etree.Element, name string) string {
	for _, a := range el.Attr {
		if a.Space == "" && a.Key == name {
			return a.Value
		}
	}
	return ""
}

// wholeText is all the text directly inside an element, also where a comment stands in the middle of it.
func wholeText(el *etree.Element) string {
	var text strings.Builder
	for _, child := range el.Child {
		if part, isText := child.(*etree.CharData); isText {
			text.WriteString(part.Data)
		}
	}
	return text.String()
}

// withoutBlanks takes out the white space that some providers break long base64 with.
var withoutBlanks = strings.NewReplacer(" ", "", "\t", "", "\r", "", "\n", "").Replace

// safeXML refuses XML that says more than elements, attributes and text, or that could be read in two ways. Nothing in
// SAML needs the rest, and all of it has been used to make two readers see two documents.
//
// Comments are let through: what reads text here takes all of an element's text, whatever stands between its parts.
func safeXML(doc []byte, most int) error {
	if len(doc) > most {
		return errXMLTooLong
	}
	if !utf8.Valid(doc) {
		return errXMLEncoding
	}
	first, err := piecesOf(doc)
	if err != nil {
		return err
	}
	// The signature is checked over the document as etree writes it. That must be the document which came.
	tree := etree.NewDocument()
	if err := tree.ReadFromBytes(doc); err != nil {
		return errXMLNotRead
	}
	tree.WriteSettings = etree.WriteSettings{CanonicalEndTags: true, CanonicalText: true, CanonicalAttrVal: true}
	written, err := tree.WriteToBytes()
	if err != nil {
		return errXMLTwoWays
	}
	return stayTheSame(first, written)
}

// stayTheSame refuses a document that is another one once it was written again. No document is known for which that
// is so. Such ones were found in earlier releases of these readers, though, and each let somebody sign in as anybody.
func stayTheSame(first []xml.Token, written []byte) error {
	second, err := piecesOf(written)
	if err != nil || !reflect.DeepEqual(first, second) {
		return errXMLTwoWays
	}
	return nil
}
