package message

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// kindOf returns what is known of a kind. A kind that is not listed is a fault of whoever sends it.
func kindOf(name string) (identity.MessageKind, error) {
	kind, listed := identity.Kinds[name]
	if !listed {
		return identity.MessageKind{}, fmt.Errorf("sending a message of the unknown kind %q", name)
	}
	return kind, nil
}

// stopped says whether a project does not want a kind sent. Only a kind that may be stopped can be, whatever a
// project's settings name.
func stopped(name string, kind identity.MessageKind, look identity.ProjectLook) bool {
	return kind.MayStop && slices.Contains(look.Stopped, name)
}

// carriesSecret says whether a message of a kind holds a code or a link that opens something. Such a message is sent
// while somebody waits, and is never kept.
func carriesSecret(kind identity.MessageKind) bool {
	return slices.Contains(kind.Required, "code") || slices.Contains(kind.Required, "link")
}

// waitAfter is how long a message waits after the try of that number failed: firstWait, and twice as long after each
// further try, up to longestWait.
func waitAfter(tries int32) time.Duration {
	wait := firstWait
	for try := int32(1); try < tries && wait < longestWait; try++ {
		wait *= 2
	}
	return min(wait, longestWait)
}

// goes says whether a message may still go to an address of which something is known, and until when it may not.
//
// Mail that came back says that nobody reads the address. Codes and links wait until that is over, and news a project
// may stop is dropped; news of the ways in, and of what was done to a company, goes all the same, as it may be the
// only warning. Somebody who marked mail as unwanted still gets what they ask for and what they must know. They get no
// news a project may stop until they sign in again.
func goes(kind identity.MessageKind, bad *identity.Undeliverable, lastSignInMs, nowMs int64) (ok bool, untilMs int64) {
	if bad == nil {
		return true, 0
	}
	switch bad.Reason {
	case Bounced:
		mayWait := carriesSecret(kind) || kind.GoesTo == identity.ToTyped || kind.MayStop
		if mayWait && bad.UntilMs > nowMs {
			return false, bad.UntilMs
		}
	case Complained:
		if kind.MayStop && lastSignInMs <= bad.UpdatedAtMs {
			return false, 0
		}
	}
	return true, 0
}

// newsFields are the values of one piece of news for one of the people it goes to. The map of the caller is never
// changed, as each person gets their own, and a value that is empty is left out: the words leave out the line that
// would name it, and one that must be there is then missed by name.
//
// The name is the reader's own, also where they are an admin: whoever the news is about is in "who" or "account".
// News that must name an account names it by the address it goes to, so nobody is shown another address of it.
//
// It says which browser asked only to the person whose account it is and who asked themselves. Which browser an admin
// or the product's staff use is nobody's news.
func newsFields(kind identity.MessageKind, about identity.Told, r store.Recipient, tenant string, caller identity.Caller, at int64) map[string]string {
	fields := make(map[string]string, len(about.Fields)+4)
	maps.Copy(fields, about.Fields)

	fields["name"] = r.Name
	if fields["tenant"] == "" {
		fields["tenant"] = tenant
	}
	if slices.Contains(kind.Required, "account") {
		fields["account"] = r.Address
	}
	if fields["asked_at"] == "" {
		fields["asked_at"] = strconv.FormatInt(at, 10)
	}
	fields["asked_from"] = ""
	if caller.UserID != "" && caller.UserID == about.UserID && caller.UserID == r.UserID {
		fields["asked_from"] = browserOf(caller)
	}

	maps.DeleteFunc(fields, func(_, value string) bool { return value == "" })
	return fields
}

// nameIn finds the value in which news of a kind names an address, a number or a username of the account it is about, and
// is empty where it names none. "which" is that too, unless what changed is a thing its owner gave a name to.
func nameIn(name string, fields map[string]string) string {
	switch name {
	case "main_address_changed", "address_offered", "account_released", "account_release_asked":
		return "address"
	case "way_added", "way_removed":
		if what := fields["what"]; what != "passkey" && what != "app_password" {
			return "which"
		}
	}
	return ""
}

// hiddenName is an address, a number or a username as somebody reads it who may know that there is one, and not which.
func hiddenName(value string) string {
	switch {
	case strings.Contains(value, "@"):
		return identity.Hidden(identity.KindEmail, value)
	case strings.HasPrefix(value, "+"):
		return identity.Hidden(identity.KindPhone, value)
	default:
		return identity.Hidden(identity.KindUsername, value)
	}
}

// browserOf is which browser a caller says they use, as a message takes it: one line of at most userAgentBytes. A header may
// hold a tab, and a message with one is refused, which would end the change it tells of.
func browserOf(caller identity.Caller) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, cut(caller.UserAgent, userAgentBytes))
}

// cut shortens a text to at most that many bytes, without splitting a character. Bytes that are no text are taken out,
// and so is the zero byte, as a text column takes neither.
func cut(text string, most int) string {
	text = strings.ReplaceAll(strings.ToValidUTF8(text, ""), "\x00", "")
	if len(text) <= most {
		return text
	}
	return strings.ToValidUTF8(text[:most], "") // A character that was cut in two goes.
}
