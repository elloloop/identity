package docs_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The pages about accounts, for people and for what is not a person. Each test says what one page has to say, and fails while the page does not.

const (
	waysInPage         = "docs-site/src/pages/docs/users/ways-in.astro"
	attachedLoginsPage = "docs-site/src/pages/docs/users/attached-logins.astro"
	appPasswordsPage   = "docs-site/src/pages/docs/auth/app-passwords.astro"
	accountKindsPage   = "docs-site/src/pages/docs/users/account-addresses.astro"
	managementPage     = "docs-site/src/pages/docs/users/management.astro"
	mergingPage        = "docs-site/src/pages/docs/users/merging-accounts.astro"
	minorsPage         = "docs-site/src/pages/docs/users/managed-minors.astro"
	lookupPage         = "docs-site/src/pages/docs/users/directory-lookup.astro"
	nonHumanPage       = "docs-site/src/pages/docs/users/non-human-identities.astro"
	nonHumanSignInPage = "docs-site/src/pages/docs/auth/non-human-identities.astro"
)

// TestPageWaysIn keeps the page on a person's own names and ways complete.
func TestPageWaysIn(t *testing.T) {
	t.Parallel()
	holds(t, waysInPage, says{
		Calls: []string{
			"ListIdentifiers", "AddIdentifier", "UpdateIdentifier", "RemoveIdentifier", "StartProof", "FinishProof",
		},
		Sections: []string{"Names and ways", "Adding one", "The main one", "Removing one", "What a tenant controls"},
		Words:    []string{"proof_id", "under_tenant_id", "offered", "findable"},
	})
	page := mustReadPage(t, waysInPage)

	t.Run("each field of a name has its row", func(t *testing.T) {
		t.Parallel()
		assert.ElementsMatch(t, companyFields(t, "Identifier"), companyRowNames(pageSection(page, "Names and ways")))
	})

	t.Run("an address is added from the code to the call that adds it", func(t *testing.T) {
		t.Parallel()
		section := pageSection(page, "Adding one")
		assert.NotEmpty(t, signingSends(t, section, "StartProof"))
		assert.True(t, signingAnySends(signingSends(t, section, "FinishProof"), "code"))
		assert.True(t, signingAnySends(signingSends(t, section, "AddIdentifier"), "proofId"))
	})

	t.Run("no name says who somebody is", func(t *testing.T) {
		t.Parallel()
		assert.Contains(t, plainText(pageSection(page, "Names and ways")),
			"A name is something an account has, and never what the account is.")
	})
}

// TestPageAttachedLogins keeps the page on a phone or address attached to an account a tenant made.
func TestPageAttachedLogins(t *testing.T) {
	t.Parallel()
	holds(t, attachedLoginsPage, says{
		Calls: []string{
			"AddIdentifier", "RemoveAttachedLogin", "SetTenantRule", "StartProof", "FinishProof", "RemoveIdentifier",
		},
		Sections: []string{"Who may attach what", "Attaching one", "One phone, two accounts", "Taking one off"},
		Words:    []string{"pick", "attached_phones_allowed", "attached_addresses_allowed"},
	})
	section := pageSection(mustReadPage(t, attachedLoginsPage), "One phone, two accounts")

	t.Run("the person sees both accounts, their own and the tenant's", func(t *testing.T) {
		t.Parallel()
		var answers []string
		for _, block := range extractCodeBlocks(section, true) {
			if strings.Contains(block, `"pick"`) {
				answers = append(answers, block)
			}
		}
		require.Len(t, answers, 1)
		assert.Equal(t, 2, strings.Count(answers[0], `"userId"`))
		assert.Equal(t, 1, strings.Count(answers[0], `"tenantId"`), "only the tenant's says whose it is")
	})

	t.Run("the code goes first, and the account in a second call with the same proof", func(t *testing.T) {
		t.Parallel()
		sent := signingSends(t, section, "FinishProof")
		require.Len(t, sent, 2)
		assert.NotNil(t, sent[0]["code"])
		assert.Nil(t, sent[0]["pickUserId"])
		assert.NotNil(t, sent[1]["pickUserId"])
		assert.Equal(t, sent[0]["proofId"], sent[1]["proofId"])
	})
}

// TestPageAppPasswords keeps the page on passwords for mail and calendar apps complete.
func TestPageAppPasswords(t *testing.T) {
	t.Parallel()
	holds(t, appPasswordsPage, says{
		Calls: []string{
			"CreateAppPassword", "ListAppPasswords", "RevokeAppPassword", "CheckAppPassword", "SetTenantRule",
		},
		Sections: []string{"For a person", "For the service that checks them", "When one stops working"},
		Words:    []string{"app_passwords_allowed"},
	})
	page := mustReadPage(t, appPasswordsPage)

	t.Run("the person's half has an example of each call", func(t *testing.T) {
		t.Parallel()
		section := pageSection(page, "For a person")
		for _, call := range []string{"CreateAppPassword", "ListAppPasswords", "RevokeAppPassword"} {
			assert.NotEmpty(t, signingSends(t, section, call), call)
		}
	})

	t.Run("the service's half has one, and says that no refusal tells which it was", func(t *testing.T) {
		t.Parallel()
		section := pageSection(page, "For the service that checks them")
		sent := signingSends(t, section, "CheckAppPassword")
		assert.True(t, signingAnySends(sent, "address"))
		assert.True(t, signingAnySends(sent, "password"))
		assert.Contains(t, plainText(section), "all get the same empty answer")
	})
}

// TestPageAccountAddresses keeps the page on kinds of accounts and issued addresses to names that are identifiers.
func TestPageAccountAddresses(t *testing.T) {
	t.Parallel()
	holds(t, accountKindsPage, says{
		Calls: []string{"ListIdentifiers"},
		Sections: []string{
			"Which accounts a project has", "Turning on addresses", "How an address is formed", "Where it appears",
		},
	})
	section := plainText(pageSection(mustReadPage(t, accountKindsPage), "Where it appears"))
	assert.Contains(t, section, "Nothing is decided by it.")
	assert.Contains(t, section,
		"The same goes for email, phone_number and username of User: they are one name of each kind, for showing.")
}

// TestPageManagement keeps the page on looking after accounts to whom each call may reach.
func TestPageManagement(t *testing.T) {
	t.Parallel()
	holds(t, managementPage, says{
		Calls: []string{
			"UpdateProfile", "ExportMyData", "DeleteMyAccount", "ListUsers", "GetUser", "CreateUser", "UpdateUser",
			"DeactivateUser", "ReactivateUser", "DeleteUser", "ResetUserPassword", "SendProjectUserPasswordReset",
		},
		Sections: []string{"Self-service", "Admin RPCs", "Groups", "Status enum"},
	})
	page := mustReadPage(t, managementPage)
	assert.Contains(t, plainText(pageSection(page, "Admin RPCs")), "A reset goes to the person and to nobody else.")
	for _, field := range []string{"reset_token", "resetToken", "temporary_password", "temporaryPassword"} {
		assert.NotContains(t, page.text, field, "an admin is shown nothing that opens the account")
	}
}

// TestPageMerging keeps the page on merging to one that the person makes with two proofs.
func TestPageMerging(t *testing.T) {
	t.Parallel()
	holds(t, mergingPage, says{
		Calls: []string{"MergeAccounts", "StartProof", "FinishProof", "AddIdentifier"},
		Sections: []string{
			"What a merge does", "Who can merge", "What cannot be merged", "Two accounts for one mailbox",
		},
		Not: []string{"MergeUsers"},
	})
	section := pageSection(mustReadPage(t, mergingPage), "Who can merge")

	var uses []any
	for _, sent := range signingSends(t, section, "StartProof") {
		uses = append(uses, sent["use"])
	}
	assert.Equal(t, []any{"PROOF_USE_SESSION", "PROOF_USE_ONE_CALL"}, uses,
		"the account that stays is proved to the session, and the other one for the merge alone")

	finished := signingSends(t, section, "FinishProof")
	merged := signingSends(t, section, "MergeAccounts")
	require.Len(t, finished, 2)
	require.Len(t, merged, 1)
	assert.Equal(t, finished[1]["proofId"], merged[0]["proofId"], "the merge takes the proof of the other account")
}

// TestPageManagedMinors keeps the page on children's accounts to a child who signs in by a name.
func TestPageManagedMinors(t *testing.T) {
	t.Parallel()
	holds(t, minorsPage, says{
		Calls: []string{
			"CreateManagedChildAccount", "SetManagedChildPassword", "SetManagedChildUsername",
			"BeginPasskeyRegistration", "StartProof", "FinishProof", "SetTenantRule", "GetGuardians",
		},
		Sections: []string{
			"Guardian edges", "Creating a child account", "How a child signs in", "Project guardian policy",
			"Managing the account",
		},
	})
	page := mustReadPage(t, minorsPage)

	t.Run("a child signs in with a username, in their family's tenant", func(t *testing.T) {
		t.Parallel()
		sent := signingSends(t, pageSection(page, "How a child signs in"), "StartProof")
		require.Len(t, sent, 1)
		assert.Equal(t, "WAY_PASSWORD", sent[0]["way"])
		assert.NotEmpty(t, sent[0]["tenantId"])
		assert.NotEmpty(t, sent[0]["address"])
		assert.NotContains(t, sent[0]["address"], "@")
	})

	t.Run("the child's device adds a passkey with a ticket", func(t *testing.T) {
		t.Parallel()
		section := pageSection(page, "Creating a child account")
		assert.True(t, signingAnySends(signingSends(t, section, "BeginPasskeyRegistration"), "enrolmentToken"))
	})

	t.Run("a family may ask a child for less than its grown-ups", func(t *testing.T) {
		t.Parallel()
		sent := signingSends(t, pageSection(page, "How a child signs in"), "SetTenantRule")
		require.Len(t, sent, 1)
		rule, ok := sent[0]["rule"].(map[string]any)
		require.True(t, ok)
		assert.NotNil(t, rule["members"])
		assert.NotNil(t, rule["children"])
	})
}

// TestPageDirectoryLookup keeps the page on finding people for another service to what a tenant shows of its own.
func TestPageDirectoryLookup(t *testing.T) {
	t.Parallel()
	holds(t, lookupPage, says{
		Calls:    []string{"LookupUsers", "MatchTenantMemberPhones"},
		Sections: []string{"What the key can and cannot do", "Mint a key", "Look up users", "Revoke a key"},
		Words:    []string{"tenant_id"},
	})
	page := mustReadPage(t, lookupPage)
	for _, call := range []string{"LookupUsers", "MatchTenantMemberPhones"} {
		sent := signingSends(t, page.text, call)
		require.NotEmpty(t, sent, call)
		for _, body := range sent {
			assert.NotEmpty(t, body["tenantId"], "%s asks for the people of one tenant", call)
		}
	}
	assert.Contains(t, plainText(pageSection(page, "What the key can and cannot do")),
		"Somebody who is not there and somebody who may not be shown are answered alike")
}

// TestPageNonHumanAccounts keeps the page on non-human identities to who owns one and what a tenant may ask of it.
func TestPageNonHumanAccounts(t *testing.T) {
	t.Parallel()
	holds(t, nonHumanPage, says{
		Calls: []string{
			"CreateNonHumanIdentity", "ListNonHumanIdentities", "AddNonHumanIdentityKey",
			"AddNonHumanIdentityTenantMember", "TransferNonHumanIdentity", "SuspendNonHumanIdentities",
		},
		Sections: []string{
			"What a non-human identity is", "Owned by a person or by a tenant", "Managing non-human identities",
			"Transferring a non-human identity", "Audit",
		},
	})
	section := pageSection(mustReadPage(t, nonHumanPage), "Owned by a person or by a tenant")

	about := map[string][]string{}
	for _, row := range companyRows(section) {
		about[plainText(row[0])] = row[1:]
	}
	for _, what := range []string{
		"Who makes one", "Who looks after it and adds its keys", "When somebody leaves the tenant",
	} {
		require.Len(t, about[what], 2, "%s: a person's and a tenant's own", what)
		assert.NotEmpty(t, plainText(about[what][0]), what)
		assert.NotEmpty(t, plainText(about[what][1]), what)
	}
	require.Len(t, about["Owner"], 2)
	assert.Equal(t, []string{"owner_user_id"}, companyNames(about["Owner"][0]))
	assert.Equal(t, []string{"owner_tenant_id"}, companyNames(about["Owner"][1]))

	made := signingSends(t, section, "CreateNonHumanIdentity")
	require.Len(t, made, 2, "an example of each kind of owner")
	assert.Nil(t, made[0]["tenantId"])
	assert.NotNil(t, made[1]["tenantId"])
}

// TestPageNonHumanSignIn keeps the page on how a non-human identity signs in to what a tenant's door asks it.
func TestPageNonHumanSignIn(t *testing.T) {
	t.Parallel()
	holds(t, nonHumanSignInPage, says{
		Calls: []string{
			"SignInNonHumanIdentity", "RenewNonHumanIdentitySession", "RotateNonHumanIdentityKey", "SetTenantRule",
		},
		Sections: []string{
			"Its credentials are keys", "The signed assertion", "Sign-in and renewal", "Rotation", "What a tenant may ask",
			"Kill switches",
		},
		Words: []string{"non_human"},
	})
	page := mustReadPage(t, nonHumanSignInPage)

	t.Run("a rotated key keeps where it came from", func(t *testing.T) {
		t.Parallel()
		section := pageSection(page, "Rotation")
		assert.True(t, namesWord(section, "first_added_by"))
		assert.True(t, namesWord(section, "first_added_at"))
		text := plainText(section)
		assert.Contains(t, text, "every key that came from theirs opens nothing", "while they may not add one")
		assert.Contains(t, text, "When that person leaves the tenant, all of those keys are revoked for good.")
	})

	t.Run("each thing a tenant's rule asks has its row", func(t *testing.T) {
		t.Parallel()
		assert.ElementsMatch(t, companyFields(t, "NonHumanRule"),
			companyRowNames(pageSection(page, "What a tenant may ask")))
	})
}
