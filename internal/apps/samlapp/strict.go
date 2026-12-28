package samlapp

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

// maxDepth is how deep the elements of a message may stand in each other.
const maxDepth = 32

// blank is what XML calls white space, and nothing else.
const blank = " \t\r\n"

// The spaces of names that XML keeps for itself.
const (
	xmlSpace   = "http://www.w3.org/XML/1998/namespace"
	xmlnsSpace = "http://www.w3.org/2000/xmlns/"
)

// namesIn returns the names of the elements and attributes of a document in their order, each with its space of names. It
// refuses a document that is not one element top of the protocol, and whatever another reader could take differently. An
// error never repeats what the document holds.
func namesIn(doc []byte, top string) ([]xml.Name, error) {
	if len(doc) > maxDocBytes || !utf8.Valid(doc) {
		return nil, errUnreadable
	}
	decoder := xml.NewDecoder(bytes.NewReader(doc))
	p := pass{top: xml.Name{Space: protocolSpace, Local: top}, ids: map[string]bool{}}
	for first := true; ; first = false {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, errUnreadable
		}
		if err := p.take(token, first); err != nil {
			return nil, err
		}
	}
	if len(p.names) == 0 {
		return nil, errUnreadable
	}
	return p.names, nil
}

// pass goes once over the tokens of a document.
type pass struct {
	top   xml.Name
	open  []inside
	names []xml.Name
	ids   map[string]bool
}

// inside is what an element that is still open was seen to hold.
type inside struct{ text, comment bool }

func (p *pass) take(token xml.Token, first bool) error {
	switch t := token.(type) {
	case xml.StartElement:
		return p.begin(t)
	case xml.EndElement:
		return p.end()
	case xml.CharData:
		return p.text(t)
	case xml.Comment:
		if len(p.open) > 0 {
			p.open[len(p.open)-1].comment = true
		}
		return nil
	case xml.ProcInst:
		if !first || t.Target != "xml" {
			return errors.New("the message has a processing instruction")
		}
		return nil
	default:
		return errors.New("the message has a document type")
	}
}

func (p *pass) begin(element xml.StartElement) error {
	atTop := len(p.open) == 0
	switch {
	case atTop && (len(p.names) > 0 || element.Name != p.top), !atTop && element.Name.Local == p.top.Local:
		return errors.New("the message is not one " + p.top.Local + " and nothing else")
	case len(p.open) == maxDepth:
		return errors.New("the message is too deep")
	case !goodName(element.Name):
		return errTwoReadings
	}
	p.open = append(p.open, inside{})
	p.names = append(p.names, element.Name)
	return p.attributes(element.Attr)
}

// attributes refuses two attributes of one name on an element, whatever their spaces of names: a reader that looks for
// one by its name alone would find either.
func (p *pass) attributes(attributes []xml.Attr) error {
	seen := make(map[string]bool, len(attributes))
	for _, a := range attributes {
		key := a.Name.Local
		if declares(a.Name) {
			key = a.Name.Space + ":" + a.Name.Local
			if !goodDeclaration(a) {
				return errTwoReadings
			}
		} else {
			if !goodName(a.Name) || strings.EqualFold(key, "ID") && p.ids[a.Value] {
				return errTwoReadings
			}
			if strings.EqualFold(key, "ID") {
				p.ids[a.Value] = true
			}
			p.names = append(p.names, a.Name)
		}
		if seen[key] {
			return errTwoReadings
		}
		seen[key] = true
	}
	return nil
}

// end refuses a value with a comment in it: one reader takes the text before the comment, and another all of it.
func (p *pass) end() error {
	last := len(p.open) - 1
	held := p.open[last]
	p.open = p.open[:last]
	if held.text && held.comment {
		return errors.New("the message has a comment inside a value")
	}
	return nil
}

func (p *pass) text(text xml.CharData) error {
	if len(bytes.Trim(text, blank)) == 0 {
		return nil
	}
	if len(p.open) == 0 {
		return errUnreadable
	}
	p.open[len(p.open)-1].text = true
	return nil
}

// declares says whether an attribute gives a space of names a prefix, or is the space of what has none.
func declares(name xml.Name) bool {
	return name.Space == "xmlns" || name.Space == "" && name.Local == "xmlns"
}

// goodDeclaration refuses to take a prefix back, and to give the two that XML keeps for itself another meaning.
func goodDeclaration(a xml.Attr) bool {
	if a.Name.Space == "" {
		return a.Value == "" || strings.Contains(a.Value, ":")
	}
	return a.Name.Local != "xml" && a.Name.Local != "xmlns" && a.Value != xmlSpace && a.Value != xmlnsSpace &&
		strings.Contains(a.Value, ":")
}

// goodName says whether a name was read whole. The decoder leaves a prefix that nobody declared where the space of names
// stands, and a name it could not split in one piece. Every space of names a message has a use for is an absolute one.
func goodName(name xml.Name) bool {
	return !strings.Contains(name.Local, ":") && (name.Space == "" || strings.Contains(name.Space, ":"))
}
