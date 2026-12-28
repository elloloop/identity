package older

import (
	"errors"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// AtTheDoor turns what the gate refuses an older call with into words its app knows. The gate asks before any handler
// does, so nothing behind it can say these in the older words. A newer call, and an error that is no refusal, go back
// as they are.
//
// Two of its refusals have words of their own for older apps. In a recovery hold an app looks for the word its text
// begins with, and reads beside it when the hold ends. Where a step is missing the app has no page that offers it, so
// it is told to sign in again. Everything else says the same with the same code as it always did, or is something no
// such app can come to, and stays as the gate said it.
//
// The reason stays the gate's, for the log.
func AtTheDoor(call string, err error) error {
	var no *identity.Refusal
	if identity.Asks[call].Goes == "" || !errors.As(err, &no) {
		return err
	}
	if no.Reason == refusal.CallerInHold {
		old := *no
		old.Say = sayHold
		return &old
	}
	if len(no.Missing) > 0 {
		return inOldWords(call, err)
	}
	return err
}
