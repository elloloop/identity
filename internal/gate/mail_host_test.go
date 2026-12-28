package gate

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// The key of the product's mail service opens the six calls about a company's domains and addresses, and no other call
// there is, whatever header it is sent in. The key of one project opens nothing in another.
func TestTheMailServiceMakesItsSixCalls(t *testing.T) {
	t.Parallel()
	const kind = "mail_host"
	w := newCheckCalls(t)
	id, key := w.addKey(w.shop, t, kind, "active")
	_, ofConsole := w.addKey(w.console, t, kind, "active")
	everywhere := func(key string) Presented {
		sent := Presented{Keys: map[string]string{}, ClientID: "app-one", ClientSecret: key}
		for _, rule := range identity.Asks {
			for _, asked := range credentialsAsked(rule, identity.Named{}) {
				sent.Keys[checkHeader(asked)] = key
			}
		}
		return sent
	}
	its := []string{"CreateDomain", "FreeAddress", "KeepAddress", "ListTenantDomains", "RemoveDomain", "SetDomainMailboxes"}

	var opened []string
	for _, procedure := range w.procedures() {
		ctx, c := w.callOf(t, procedure)
		anybody := identity.Asks[procedure].Ask == identity.AskNothing
		c.Caller = checkFrom()

		c.Presented = Presented{Keys: map[string]string{kind: key}}
		admitted, err := w.Admit(ctx, c)
		switch {
		case err == nil && !anybody:
			opened = append(opened, procedure)
			assert.Equal(t, id, admitted.Caller.Credential, procedure)
			assert.False(t, admitted.Caller.Staff, "%s: it does not speak for the product's staff", procedure)
			assert.Empty(t, admitted.Caller.UserID, procedure)
		case err == nil:
			assert.Empty(t, admitted.Caller.Credential, "%s: anybody makes this call, and the key adds nothing", procedure)
		}

		if anybody {
			continue
		}
		if !slices.Contains(its, procedure) {
			c.Presented = everywhere(key)
			_, err = w.Admit(ctx, c)
			require.Error(t, err, "%s: in every header at once", procedure)
		}
		c.Presented = Presented{Keys: map[string]string{kind: ofConsole}}
		_, err = w.Admit(ctx, c)
		require.Error(t, err, "%s: with the key of another project", procedure)
	}
	assert.ElementsMatch(t, its, opened)
}
