// This test holds the list of the places that make or hold what a message leaves the server by. A new place is a new
// way for a message to go out past the limits, the list of addresses that take none and the words of the project.
package arch_test

import (
	"go/ast"
	"go/types"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// senderNames matches the transports and senders, their makers, and the places that hand on what was made.
var senderNames = regexp.MustCompile(`^(?:email\.(?:Transport|New\w*)|sms\.(?:Sender|New\w*)|` +
	`templatemsg\.(?:Sender|New\w*)|service\.NewProjectMailTransport)$|(?:^|\.)(?:senders\.(?:mailer|sms|templates)|` +
	`kept\.texts)$|\.ProjectSenders$`)

// sendingPlaces is every file that names one of them, with what it names.
var sendingPlaces = map[string]string{
	// The host hands in its own, and the server makes what the host did not.
	"identityserver/options.go":   "email.Transport sms.Sender templatemsg.Sender",
	"internal/app/app.go":         "email.Transport service.NewProjectMailTransport sms.Sender templatemsg.Sender",
	"internal/app/email.go":       "email.NewChain email.NewLogOnly email.NewSMTP email.Transport",
	"internal/app/sms.go":         "email.Transport sms.NewAzure sms.NewLogOnly sms.NewSNS sms.NewTwilio sms.Sender",
	"internal/app/templatemsg.go": "email.Transport templatemsg.NewWhatsAppCloud templatemsg.Sender",
	// What was made is handed on: the mail to the messages, the texts to the ways and the older service.
	"internal/app/host.go":                  "a.ProjectSenders senders.sms senders.templates",
	"internal/app/host_default_adoption.go": "senders.templates",
	"internal/app/make_message.go":          "kept.texts senders.mailer",
	"internal/app/make_ways.go":             "kept.texts",
	"internal/message/message.go":           "email.Transport",
	"internal/ways/texts.go":                "email.Transport sms.Sender templatemsg.Sender",
	"internal/ways/ways.go":                 "sms.Sender templatemsg.Sender",
	// The senders of the service, which also make those of a project's own account.
	"internal/service/auth.go": "sms.NewLogOnly sms.Sender " +
		"templatemsg.NewWhatsAppCloud templatemsg.Sender",
	"internal/service/auth_phone.go":             "a.ProjectSenders templatemsg.Sender",
	"internal/service/auth_phone_sms.go":         "sms.NewAzure sms.NewSNS sms.NewTwilio sms.Sender templatemsg.Sender",
	"internal/service/project_email_delivery.go": "email.NewSMTP email.Transport",
}

func TestNoMessageLeavesPastTheList(t *testing.T) {
	found := map[string][]string{}
	programSources(t, func(s source) {
		// The libraries declare these, the observability wraps them, and the examples are programs of their own.
		if strings.HasPrefix(s.path, "pkg/") || strings.HasPrefix(s.path, "examples/") || s.dir == "internal/observability" {
			return
		}
		ast.Inspect(s.syntax, func(n ast.Node) bool {
			selected, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			from := types.ExprString(selected.X)
			name := from + "." + selected.Sel.Name
			match := senderNames.FindString(name)
			if match == "" {
				return true
			}
			switch {
			case selected.Sel.Name == "ProjectSenders":
				name = "a.ProjectSenders"
			case strings.HasPrefix(match, ".") || strings.HasPrefix(match, "senders.") || strings.HasPrefix(match, "kept."):
				name = strings.TrimPrefix(match, ".")
			}
			if !slices.Contains(found[s.path], name) {
				found[s.path] = append(found[s.path], name)
			}
			return true
		})
	})
	places := map[string]string{}
	for path, names := range found {
		slices.Sort(names)
		places[path] = strings.Join(names, " ")
	}
	want := maps.Clone(sendingPlaces)
	for path, names := range want {
		sorted := strings.Fields(names)
		slices.Sort(sorted)
		want[path] = strings.Join(sorted, " ")
	}
	assert.Equal(t, want, places, "who makes or holds what messages leave by")
}
