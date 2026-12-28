package directory

import (
	"strings"

	"github.com/elloloop/identity/pkg/scim"
)

// Where directories are served. A project's own is at Root, or named where the server's own address is called. A
// company's is always named, so a call that is refused is known to be about that company.
const (
	Root         = scim.DefaultBasePath + "/"
	projectsPart = "projects/"
	tenantsPart  = "tenants/"
)

// idLetters is all that the id of a project or a company in a path may be made of. It goes into the route patterns of
// the SCIM provider, where braces and spaces mean something, and into log lines.
const idLetters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_."

// asked is the directory a request's path names. An empty projectID is the project the request came to, and an empty
// tenantID that project's own directory. base is what comes before /Users.
type asked struct {
	projectID string
	tenantID  string
	base      string
}

// whose reads which directory a path is about. It says false for a path that names none.
//
// A path has one of four forms, each followed by what the SCIM provider answers, such as /Users: /scim/v2,
// /scim/v2/tenants/{tenant}, /scim/v2/projects/{project} and /scim/v2/projects/{project}/tenants/{tenant}. base is
// that form as it was called, so every location in an answer stays on the address the directory called.
//
// What comes after it is the id of a person or a group, or is refused later. A path that no id can stand in names no
// directory either, so that nothing behind here is asked for one.
func whose(path string) (asked, bool) {
	rest, inside := strings.CutPrefix(path, Root)
	if !inside || !storable(path) {
		return asked{}, false
	}
	projectID, rest, ok := idAfter(projectsPart, rest)
	if !ok {
		return asked{}, false
	}
	tenantID, rest, ok := idAfter(tenantsPart, rest)
	if !ok {
		return asked{}, false
	}
	base := strings.TrimSuffix(strings.TrimSuffix(path, rest), "/")
	return asked{projectID: projectID, tenantID: tenantID, base: base}, true
}

// idAfter reads the id that follows a word at the start of what is left of a path, and what is left after it. The id
// is empty, and everything is left, where the word is not there. It is false where the word is there without an id.
func idAfter(word, left string) (id, rest string, ok bool) {
	after, there := strings.CutPrefix(left, word)
	if !there {
		return "", left, left+"/" != word
	}
	id, rest, ended := strings.Cut(after, "/")
	return id, rest, ended && id != "" && strings.Trim(id, idLetters) == ""
}

// servedProject says which project a path is about: the one it names, or the one the request came to. A project named
// is served only on that project's address or on the server's own, so one project's address never answers for another.
// It is empty where nothing is served.
func servedProject(named, came, main string) string {
	switch {
	case came == "":
		return ""
	case named == "" || named == came:
		return came
	case came == main:
		return named
	}
	return ""
}

// companyURL is the address an admin pastes into their directory. own says that the origin is the project's alone;
// otherwise the project is named too. There is no slash at its end, as directories add /Users themselves.
func companyURL(origin string, own bool, projectID, tenantID string) string {
	root := strings.TrimSuffix(origin, "/") + Root
	if !own {
		root += projectsPart + projectID + "/"
	}
	return root + tenantsPart + tenantID
}
