package words

import (
	"cmp"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// pages are where the link of each kind leads on the project's own address. They are the product's pages: it serves
// each at LinkBase and the name here, and reads the token from there, where the link carries one.
var pages = map[string]string{
	"sign_in_code":        "sign-in",
	"add_address_code":    "add-address",
	"merge_code":          "merge-accounts",
	"invitation":          "tenant-invitation",
	"product_invitation":  "accept-invitation",
	"guardian_invitation": "guardian-invitation",
	"set_up_account":      "tenant-invitation",
	"reset_password":      "reset-password",
	"program_connected":   "programs",
}

// Pages lists the pages a project serves for the links in its messages, each once.
func Pages() []string { return slices.Compact(slices.Sorted(maps.Values(pages))) }

// signedIn are the kinds of those whose page is shown only to somebody who is signed in. Their link carries no token, as
// it opens nothing by itself, and stands in every message of the kind.
var signedIn = []string{"program_connected"}

// reportPage is where somebody says that an invitation was not expected.
const reportPage = "report-invitation"

// linksOf builds the links of one message, by the names of their values. They are the only ones in it that are not the
// project's own pages.
//
// A message that needs a link is refused where the project names no address for it: one on the server's own address
// would show the host. One that only may have a link is drawn without it. fields may name a page in place of the
// kind's own.
func linksOf(kind string, look identity.ProjectLook, fields, secret map[string]string) (map[string]string, error) {
	links := make(map[string]string)
	if slices.Contains(signedIn, kind) {
		if look.LinkBase != "" {
			links["link"] = pageAt(look.LinkBase, pages[kind])
		}
		return links, nil
	}
	for _, name := range []string{"link", "report_link"} {
		token := secret[name]
		if token == "" {
			continue
		}
		if look.LinkBase == "" {
			if slices.Contains(identity.Kinds[kind].Required, name) {
				return nil, identity.Refuse(connect.CodeFailedPrecondition, refusal.LinkBaseMissing,
					"The project names no address for the links in its messages.")
			}
			continue
		}
		page, redirect := reportPage, ""
		if name == "link" {
			page, redirect = cmp.Or(fields["page"], pages[kind]), fields["redirect"]
		}
		if page == "" {
			return nil, fmt.Errorf("the link of a message of the kind %s leads to no page", kind)
		}
		links[name] = linkTo(look.LinkBase, page, token, redirect)
	}
	return links, nil
}

// pageAt is the address of a page under the base, which was checked when it was set and has no query.
func pageAt(base, page string) string { return strings.TrimRight(base, "/") + "/" + page }

// linkTo writes one link: the page under the base, the token, and where the page sends the person after. Whoever asked
// for the message checked redirect against the project's list.
func linkTo(base, page, token, redirect string) string {
	link := pageAt(base, page) + "?token=" + url.QueryEscape(token)
	if redirect != "" {
		link += "&redirect=" + url.QueryEscape(redirect)
	}
	return link
}

// shownLink is a link as a person may read it: its host and page, without the token. The text part of a mail holds
// the whole link, so this is only for the HTML, where the link itself carries it.
func shownLink(link string) string {
	if _, after, found := strings.Cut(link, "://"); found {
		link = after
	}
	if end := strings.IndexAny(link, "?#"); end >= 0 {
		link = link[:end]
	}
	return link
}
