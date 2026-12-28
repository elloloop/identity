package identity

import "context"

// Start is a proof somebody asks to begin. Its first fields are the request's.
//
// UserID, Page, OwnNonce and OwnPage are never read from a request of StartProof: whoever serves the call sets them.
// UserID is the account whose way is asked for: the caller's, or the one an earlier step of the sign-in proved. It is
// empty when only the answer will say whose the proof is, and then a way that needs an account, such as a password, finds
// it by Address.
//
// Page is the older page of the product that the mail's link opens, "verify-email" or "auth/confirm-email-change", for
// the calls that stay from before this design. A link is made for one of these though no RedirectURI is named. It is
// empty for the page this design's own links open.
//
// OwnNonce is the nonce a phone's app made for its own sign-in at a provider, which the provider's answer must carry.
// Nil: this service makes one, and the app is told it (Asked.NativeNonce). A pointer to an empty text: the app said
// that it made none, so none is expected.
//
// OwnPage says that RedirectURI is a page of this server itself, which is on no project's list.
//
// Proto: identity.v1.StartProofRequest
type Start struct {
	Use             string
	Way             string
	Address         string
	IdentifierID    string
	Provider        string
	ConnectionID    string
	RedirectURI     string
	AfterProofID    string
	TenantID        string
	InvitationToken string
	Language        string
	UserID          string
	Page            string
	OwnNonce        *string
	OwnPage         bool
}

// Asked is a proof that was begun, and what its app does next. One field after Attempt is set, and none for a password
// or an authenticator, which are just answered.
//
// Proto: identity.v1.StartProofResponse
type Asked struct {
	Attempt            ProofAttempt
	Sent               *CodeSent
	PasskeyOptionsJSON string
	RedirectURL        string
	NativeNonce        string
}

// CodeSent says where a code went, and from whom it comes.
//
// Proto: identity.v1.CodeSent
type CodeSent struct {
	Shown         string
	Digits        int32
	SendAgainAtMs int64
	From          string
}

// Answer is what came back for a proof. One of Code, Password, PasskeyJSON, Redirect, IDToken and LinkSecret is set.
//
// Proto: identity.v1.FinishProofRequest
type Answer struct {
	Code        string
	Password    string
	PasskeyJSON string
	Redirect    *Redirect
	IDToken     string
	LinkSecret  string
}

// Redirect is what a provider's page, or a company's, sent back to the app.
//
// Proto: identity.v1.RedirectAnswer
type Redirect struct {
	Code          string
	State         string
	SAMLResponse  string
	AppleUserJSON string
}

// Name is one thing that names an account: an address, a number, a name somebody was given, or an account at a
// provider. Value is in the form sign-in compares. Source says which provider or connection a provider's account is
// at, and is empty otherwise. Address is what an address is mailed as, or the address a provider's account carries,
// which it shows and does not prove. It is empty for an address the project keeps only a digest of. Domain is an
// address's. KeyVersion is the version of the digest key that Value was made with, and 0 where Value is no digest: a
// name is looked up under each key that lives, and Value alone does not say which one it is of. Before is the digest
// under the key from before, while that one lives: a row that nobody wrote since the new key came is still kept by it,
// so a name that was proved finds its account under either.
type Name struct {
	Kind       string
	Value      string
	Source     string
	Address    string
	Domain     string
	KeyVersion int32
	Before     string
}

// Names says whether a value is this name's, under the newest key or the one from before.
func (n Name) Names(value string) bool {
	return value != "" && (value == n.Value || value == n.Before)
}

// Proven is what a right answer proved.
//
// Names are what it proved somebody holds: the address a code went to, the number, or the provider's account and,
// where the provider proves it too, the address it names. A way that proves the account itself, such as a password or
// a passkey, gives no name but UserID, and CredentialID says which one it was. TwoSteps says the one answer was two
// steps: a passkey that checked who held it, or a company's sign-in that says it asked for two.
//
// ByProvider and Attributes are what a provider or a company's sign-in said of the person, for an account that is
// made from it. ProviderRunsAccount says that the provider's account is itself one of the company on the address's
// domain, and not somebody's own that merely names the address.
//
// Spend uses up what the answer was made with, such as a recovery code, an authenticator's step or a passkey's
// counter. It runs in the transaction that finishes the proof, and a Refusal from it means that somebody else was
// first. Nil: nothing is used up.
type Proven struct {
	Way                 string
	Source              string
	Names               []Name
	UserID              string
	CredentialID        string
	CodeStep            int64
	TwoSteps            bool
	Profile             Profile
	ProviderRunsAccount bool
	Spend               func(ctx context.Context) error
}

// Profile is what an account shows of a person.
type Profile struct {
	Name       string
	GivenName  string
	FamilyName string
	PictureURL string
}
