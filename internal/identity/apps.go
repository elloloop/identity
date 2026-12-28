package identity

import (
	"context"
	"encoding/json"
)

// AppSignInPath is the page where somebody signs in to another app, under the project's origin. What is beneath it
// belongs to it too.
const AppSignInPath = "/auth/oidc"

// App is another app that people open with their login: a dashboard, a wiki, a tool with no sign-in of its own. It is
// what this design keeps beside the app's registration as a client, which stays as it is.
//
// TenantID says whose it is. A company's app is opened by that company's door and by no other, and only that
// company's admins change it. A product's app, with no TenantID, is opened by a person's own space. So a way a
// company controls opens that company's apps and nothing of the product's.
//
// Kind is "oidc", "saml" or "gate". A gate stands in front of a tool that has no sign-in: it signs people in as an
// oidc app does, and asks CheckAppAccess before it lets a request through.
//
// ActsAt are the services an app may ask to act at for a person, as a list of ProgramReach. An app with none signs people
// in, and acts for nobody.
//
// LastAskedAtMs, LastRenewedAtMs, LastToldAtMs and TellingFailsSinceMs are what was seen of the app, so its owner
// reads how it learns that a session ended, and whether it does.
//
// Table: apps
type App struct {
	ProjectID           string          `db:"project_id"`
	ClientID            string          `db:"client_id"`
	TenantID            string          `db:"tenant_id"`
	Kind                string          `db:"kind"`
	LaunchURL           string          `db:"launch_url"`
	LogoURL             string          `db:"logo_url"`
	SignOutURL          string          `db:"sign_out_url"`
	TwoSteps            bool            `db:"two_steps"`
	FreshSeconds        int32           `db:"fresh_seconds"`
	SessionSeconds      int32           `db:"session_seconds"`
	SAML                json.RawMessage `db:"saml"`
	ActsAt              json.RawMessage `db:"acts_at"`
	LastAskedAtMs       int64           `db:"last_asked_at_ms"`
	LastRenewedAtMs     int64           `db:"last_renewed_at_ms"`
	LastToldAtMs        int64           `db:"last_told_at_ms"`
	TellingFailsSinceMs int64           `db:"telling_fails_since_ms"`
	UpdatedBy           string          `db:"updated_by"`
	UpdatedAtMs         int64           `db:"updated_at_ms"`
}

// AppAccess is one line of who may open an app, and as what. WhoKind is "everyone", "group", "role" or "person", and
// Who the group, the least role or the account. AppRole is the app's own word, such as "Editor": it means nothing
// here and is sent as it is. A line that names a person in a company's app is deleted when that person's place there
// is removed, so coming back later does not bring the app back.
//
// Table: app_access
type AppAccess struct {
	ProjectID string `db:"project_id"`
	ClientID  string `db:"client_id"`
	Position  int32  `db:"position"`
	WhoKind   string `db:"who_kind"`
	Who       string `db:"who"`
	AppRole   string `db:"app_role"`
}

// AppSession is one person inside one app, from one session of theirs.
//
// Tell is how the app is told that the session ended, copied when it began, so an app that was changed or removed since
// is still told. It is null for an app that is told nothing, and once the app took the word or a day has passed.
//
// Table: app_sessions
type AppSession struct {
	ID           string          `db:"id"`
	ProjectID    string          `db:"project_id"`
	ClientID     string          `db:"client_id"`
	UserID       string          `db:"user_id"`
	SID          string          `db:"sid"`
	TenantID     string          `db:"tenant_id"`
	AppRole      string          `db:"app_role"`
	BeganAtMs    int64           `db:"began_at_ms"`
	ExpiresAtMs  int64           `db:"expires_at_ms"`
	RenewedAtMs  int64           `db:"renewed_at_ms"`
	EndedAtMs    int64           `db:"ended_at_ms"`
	EndedWhy     string          `db:"ended_why"`
	Tell         json.RawMessage `db:"tell"`
	NextTellAtMs int64           `db:"next_tell_at_ms"`
	TellTries    int32           `db:"tell_tries"`
	ToldAtMs     int64           `db:"told_at_ms"`
}

// Opening is what Apps.Open says of one session and one app.
//
// Door is empty when the owner's door is open, and otherwise why it is not, in the words a refusal to enter the
// company uses: "more_proof_needed", "not_a_member", "address_gone", "ended" or "network". Missing are the steps
// that would open it, and the steps the app itself asks on top: two steps, or a fresher proof.
//
// Fits says a line of the app's list fits the person, and AppRole is that line's. MayOpen is true only when the door
// is open, nothing is missing and a line fits.
//
// Address is the one address the app is told: for a company's app the address the person belongs to that company
// by, and for a product's app their main one. The app is told nothing else of them: no other company, no other
// address, no phone. ExpiresAtMs is the app's session_seconds from now, and no later than the person's place in the
// company ends or its rule lets a visit last.
type Opening struct {
	MayOpen     bool
	Door        string
	Missing     Missing
	Fits        bool
	AppRole     string
	Address     string
	ExpiresAtMs int64
}

// Which names the app sessions a change ends: every live one that matches all the fields that are set. A session
// that ends names SID. A person who leaves a company, is paused or suspended there, or whose visits an admin ends,
// names TenantID and UserID. A company whose rule changed, or that was suspended, names TenantID. An account that was
// closed or merged away names UserID.
type Which struct {
	ProjectID string
	TenantID  string
	UserID    string
	SID       string
}

// Apps is how one login opens other apps, and how they close again.
//
// Whatever ends a person's right to be inside an app ends the app session in the same transaction, so there is no
// moment when the place is gone and the app session is not. A test lists every writer of sessions and their proofs,
// of a place in a company, of a company's rule and state, of a group's members, of a role and of an app, and fails
// for one that calls neither End nor Recheck.
type Apps interface {
	// End marks the sessions a change ends, inside the transaction of that change, and says how many. Where the app
	// names a place to be told at, each is due to be told at once.
	End(ctx context.Context, which Which, why string) (int, error)
	// Recheck runs Open again for every live app session of one person, inside the transaction of a change to their
	// groups or their role, and ends those that no longer open or would open with another role.
	Recheck(ctx context.Context, projectID, userID, why string) (int, error)
}

// TenantSAMLKey is the key that answers to the SAML apps of one company are signed with. No two companies share one.
//
// Table: tenant_saml_keys
type TenantSAMLKey struct {
	ProjectID string `db:"project_id"`
	TenantID  string `db:"tenant_id"`
	// SealedKey is the private key, sealed by the host's secret.
	SealedKey string `db:"sealed_key"`
	// Certificate is in DER, as is RetiringCertificate: the one before, published until RetiringUntilMs and signing
	// nothing.
	Certificate         []byte `db:"certificate"`
	RetiringCertificate []byte `db:"retiring_certificate"`
	RetiringUntilMs     int64  `db:"retiring_until_ms"`
	// MadeAtMs and MadeBy say when the key that signs now was made, and who made it.
	MadeAtMs int64  `db:"made_at_ms"`
	MadeBy   string `db:"made_by"`
}
