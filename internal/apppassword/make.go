package apppassword

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"fmt"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/passwords"
)

// tellAdded is the message an account's own addresses get when something was added that opens a part of it.
const tellAdded = "way_added"

// Wanted is what somebody asks an app password for. IdentifierID empty is the address the project issued the account.
type Wanted struct {
	Name         string
	IdentifierID string
	Resource     string
}

// Create makes an app password for the caller and returns it with its secret, which is shown this once and kept only
// as a digest.
//
// A request that is sent again makes a second one, which the list shows, as the secret cannot be shown twice. Whoever
// got into the account and made one is seen: its own addresses are told.
func (s *Service) Create(ctx context.Context, w Wanted) (store.AppPasswordFor, string, error) {
	if !identity.ProjectOf(ctx).Ways.AppPasswords {
		return store.AppPasswordFor{}, "", turnedOff()
	}
	name, err := cleanName(w.Name)
	if err != nil {
		return store.AppPasswordFor{}, "", err
	}
	known, err := s.d.Resources.Registered(ctx, w.Resource)
	if err != nil {
		return store.AppPasswordFor{}, "", fmt.Errorf("reading the services of the project: %w", err)
	}
	if !known {
		return store.AppPasswordFor{}, "", identity.Refuse(connect.CodeInvalidArgument, refusal.AppPasswordResourceUnknown,
			"resource is none of this product's.")
	}
	secret, digest := newSecret()
	made := store.AppPasswordFor{AppPassword: identity.AppPassword{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: identity.CallerOf(ctx).UserID,
		IdentifierID: w.IdentifierID, Name: name, Resource: w.Resource, SecretSHA256: digest, CreatedAtMs: s.now(),
	}}
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		made.Address, err = s.add(ctx, made.AppPassword)
		return err
	})
	if err != nil {
		return store.AppPasswordFor{}, "", err
	}
	return made, secret, nil
}

// add keeps a new app password in a transaction, tells its owner, and returns the address it goes with. The account is
// held first, so that no address is taken away, no merge ends and no other app password is made beside this one.
func (s *Service) add(ctx context.Context, row identity.AppPassword) (string, error) {
	u, err := s.hold(ctx, row.UserID)
	if err != nil {
		return "", err
	}
	if u == nil || !identity.IsActiveStatus(u.Status) || u.MergedIntoUserID != "" {
		return "", identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountNotActive, "This account is not active.")
	}
	address, tenantID, err := s.addressFor(ctx, *u, row.IdentifierID)
	if err != nil {
		return "", err
	}
	live, err := s.d.Passwords.CountLive(ctx, u.ID)
	if err != nil {
		return "", fmt.Errorf("counting the app passwords of an account: %w", err)
	}
	if live >= mostLive {
		return "", identity.Refuse(connect.CodeResourceExhausted, refusal.AppPasswordTooMany,
			"End one you no longer use first.")
	}
	if err := s.d.Passwords.Insert(ctx, row); err != nil {
		return "", fmt.Errorf("keeping an app password: %w", err)
	}
	if err := s.audit(ctx, auditMade, tenantID, row); err != nil {
		return "", err
	}
	err = s.d.Teller.Tell(ctx, tellAdded, identity.Told{
		ProjectID: row.ProjectID, UserID: u.ID, EventID: row.ID, Fields: map[string]string{"what": "app_password"},
	})
	if err != nil {
		return "", fmt.Errorf("telling somebody of a new app password: %w", err)
	}
	return address, nil
}

// addressFor returns the address an app password would go with, and the company that controls it. It refuses one that
// is not the caller's to use for this. The caller holds the account.
//
// The address is empty where the project keeps only a digest of it: its domain is there still, and the list shows none.
func (s *Service) addressFor(ctx context.Context, u identity.User, identifierID string) (address, tenantID string, err error) {
	address, c, err := s.ownAddress(ctx, u, identifierID)
	if err != nil {
		return "", "", err
	}
	if c == nil {
		return address, "", nil // Without a company the project's switch alone counts.
	}
	// The rule is held, so that neither turning app passwords off nor suspending the company can pass beside this.
	rule, err := s.d.Rules.Hold(ctx, c.TenantID)
	if err != nil {
		return "", "", fmt.Errorf("holding the rule of a company: %w", err)
	}
	company, err := s.d.Tenants.ByID(ctx, c.TenantID)
	if err != nil {
		return "", "", fmt.Errorf("reading a company: %w", err)
	}
	place, err := s.d.Memberships.Get(ctx, identity.ProjectOf(ctx).ID, c.TenantID, u.ID)
	if err != nil {
		return "", "", fmt.Errorf("reading somebody's place in a company: %w", err)
	}
	// One that was suspended controls its addresses still, and is open to nobody.
	open := company != nil && company.Status == tenantClaimed && openPlace(place, s.now())
	if !rule.AppPasswordsAllowed || !open {
		return "", "", identity.Refuse(connect.CodeFailedPrecondition, refusal.AppPasswordNotAllowedThere,
			"The company this address belongs to does not allow app passwords.")
	}
	return address, c.TenantID, nil
}

// ownAddress returns the address of one of an account's identifiers, or the one the project issued the account where
// none is named, and the company that controls it, or nil. It refuses one that no mail program may sign in with.
func (s *Service) ownAddress(ctx context.Context, u identity.User, identifierID string) (string, *identity.Controller, error) {
	if identifierID == "" {
		if u.AccountAddress == "" {
			return "", nil, identity.Refuse(connect.CodeFailedPrecondition, refusal.AppPasswordNoIssuedAddress,
				"This account has no address of the product's. Name one of your own.")
		}
		c, err := s.controller(ctx, domainOf(u.AccountAddress))
		return u.AccountAddress, c, err
	}
	named, err := s.identifier(ctx, u.ID, identifierID)
	if err != nil {
		return "", nil, err
	}
	if named == nil || named.Kind != identity.KindEmail {
		return "", nil, identity.Refuse(connect.CodeNotFound, refusal.AppPasswordAddressNotYours, "No such address of yours.")
	}
	c, err := s.controller(ctx, named.Domain)
	if err != nil {
		return "", nil, err
	}
	var tenantID string
	if c != nil {
		tenantID = c.TenantID
	}
	if !named.Stands(tenantID) || named.Use != identity.ForSignIn {
		return "", nil, identity.Refuse(connect.CodeFailedPrecondition, refusal.AppPasswordAddressNotReady,
			"Prove this address first.")
	}
	return named.Address, c, nil
}

// openPlace says whether somebody is in a company now.
func openPlace(place *identity.TenantMembership, nowMs int64) bool {
	return place != nil && place.Status == identity.PlaceActive && (place.EndsAtMs == 0 || place.EndsAtMs > nowMs)
}

// turnedOff refuses everything but a look and an end, in a project without app passwords.
func turnedOff() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.AppPasswordsOff, "This product has no app passwords.")
}

// cleanName returns the name an app password is called by, without space around it.
func cleanName(name string) (string, error) {
	name = strings.TrimSpace(name)
	runes := utf8.RuneCountInString(name)
	if runes == 0 || runes > mostNameRunes || !utf8.ValidString(name) || strings.ContainsFunc(name, unicode.IsControl) {
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.AppPasswordNameInvalid,
			"Give it a name of 1 to 100 characters.")
	}
	return name, nil
}

// secretLetters writes a secret in letters and digits of which none is read as another in most fonts.
var secretLetters = base32.StdEncoding.WithPadding(base32.NoPadding)

// newSecret returns a new secret as it is shown, and the digest that is kept.
func newSecret() (secret string, digest []byte) {
	var chance [secretBytes]byte
	_, _ = rand.Read(chance[:]) // never fails: it ends the process when the system has no randomness
	secret = strings.ToLower(secretLetters.EncodeToString(chance[:]))
	return secret, digestOf(secret)
}

// typedAsMade takes out what people and apps put between the groups of an app password.
var typedAsMade = strings.NewReplacer(" ", "", "-", "")

// typed returns a password the way an app password is written, however it was typed. Apps show it in groups, and people
// copy it with the spaces. It is only for comparing with an app password: a password of an account is compared as it
// came.
func typed(password string) string { return strings.ToLower(typedAsMade.Replace(password)) }

// digestOf is the digest an app password is kept by. The secret has 160 bits of chance, so a slow hash would add only
// time to every check.
func digestOf(secret string) []byte {
	digest := sha256.Sum256([]byte(secret))
	return digest[:]
}

// looksMade says whether a password has the form of an app password: 32 characters of a to z and 2 to 7.
func looksMade(password string) bool {
	secret := typed(password)
	other := func(r rune) bool { return (r < 'a' || r > 'z') && (r < '2' || r > '7') }
	return len(secret) == secretLetters.EncodedLen(secretBytes) && !strings.ContainsFunc(secret, other)
}

// dummyHash returns a hash that no password fits, made once at the cost every other hash has.
var dummyHash = sync.OnceValue(func() string {
	var chance [32]byte
	_, _ = rand.Read(chance[:]) // never fails: it ends the process when the system has no randomness
	hash, err := passwords.Hash(base64.RawURLEncoding.EncodeToString(chance[:]))
	if err != nil {
		// A made-up text in its place would answer at once, and so tell every address nobody has.
		panic(fmt.Errorf("making the hash that no password fits: %w", err))
	}
	return hash
})
