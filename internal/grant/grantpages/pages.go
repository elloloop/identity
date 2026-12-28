// Package grantpages is the two pages where a person decides what a program may do for them: the one that a program's
// request leads to, and the one where the code is typed that a program shows on another screen.
//
// Both run in the person's browser over the service's own calls, with the person's own token. They are given nothing on
// the way that the person could not have asked for, and they show the program only once the service has: somebody who has
// no place where it could act is told that, and not who asks. A project that has pages of its own uses the same calls
// and none of these.
package grantpages

import (
	_ "embed"
	"html/template"
	"net/http"

	"github.com/elloloop/identity/internal/grant"
)

// Frame writes a page with the look, the policy and the way to sign in that the pages of this service share.
type Frame interface {
	// Scripted answers a GET with a page that runs the shared script and then this one, under a policy that lets nothing
	// else run and nobody frame it. Any other method is refused.
	Scripted(w http.ResponseWriter, r *http.Request, title string, script template.JS)
}

// What the pages run after the shared script: the words, the walk from the request to the answer, and which of the two
// ways in it begins with.
var (
	//go:embed assets/words.js
	wordsScript string
	//go:embed assets/asking.js
	askingScript string
	//go:embed assets/begin_request.js
	beginRequest string
	//go:embed assets/begin_code.js
	beginCode string
)

// Pages serves the pages.
type Pages struct {
	frame Frame
}

// New returns the pages.
func New(frame Frame) *Pages { return &Pages{frame: frame} }

// Mount puts both pages on a mux.
func (p *Pages) Mount(mux *http.ServeMux) {
	mux.HandleFunc(grant.AskPage, p.ask)
	mux.HandleFunc(grant.CodePage, p.typeCode)
}

// ask serves the page that a program's request leads to. The page reads the id out of its own address.
func (p *Pages) ask(w http.ResponseWriter, r *http.Request) {
	p.frame.Scripted(w, r, "Let a program act for you", script(beginRequest))
}

// typeCode serves the page where a person types the code that a program shows. A code in its address is not read: whoever
// is sent such an address would say yes to a program on somebody else's desk.
func (p *Pages) typeCode(w http.ResponseWriter, r *http.Request) {
	p.frame.Scripted(w, r, "Type the code", script(beginCode))
}

// script puts together what a page runs. All of it is this package's own, and nothing of a request is ever in it.
func script(begin string) template.JS {
	return template.JS(wordsScript + "\n" + askingScript + "\n" + begin + "\n") //nolint:gosec // G203: files of this package alone.
}
