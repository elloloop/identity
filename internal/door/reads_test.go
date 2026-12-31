package door

import (
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// holdingFullUser is an account with something in every field, so that a field nobody thought of is seen.
func holdingFullUser(t *testing.T) identity.User {
	t.Helper()
	var u identity.User
	fields := reflect.ValueOf(&u).Elem()
	for n := range fields.NumField() {
		field, name := fields.Field(n), fields.Type().Field(n).Name
		switch field.Kind() {
		case reflect.String:
			field.SetString(name)
		case reflect.Bool:
			field.SetBool(true)
		case reflect.Int, reflect.Int32, reflect.Int64:
			field.SetInt(7)
		case reflect.Pointer:
			field.Set(reflect.New(field.Type().Elem()))
		default:
			require.IsType(t, time.Time{}, field.Interface(), "a value for the field %s", name)
			field.Set(reflect.ValueOf(time.UnixMilli(holdingNow)))
		}
		require.False(t, field.IsZero(), "the field %s has a value", name)
	}
	return u
}

// The account is read with no company chosen.
func TestReads(t *testing.T) {
	t.Parallel()

	ownPasskey := func(v *identity.Visitor) { holdingHas(v, HeldPasskey, "key") }
	for _, c := range []struct {
		name   string
		change func(v *identity.Visitor)
		whole  bool
		// address is the one that is read where the account is not read whole.
		address string
		// unnamed says that what the holder is called and looks like is not read either.
		unnamed bool
	}{
		{name: "the own space open", whole: true, change: func(v *identity.Visitor) {
			ownPasskey(v)
			holdingProves(v, holdingProof(identity.WayPasskey, "key", holdingMinute))
		}},
		{name: "only a company's address", address: "alice@acme.example", change: func(v *identity.Visitor) {
			ownPasskey(v)
			holdingProves(v, holdingProof(identity.WayEmailCode, "work", holdingMinute))
		}},
		{name: "a company's connection", address: "a.jones@acme.example", change: func(v *identity.Visitor) {
			ownPasskey(v)
			holdingAdds(v, holdingAccountAt("sign-in", identity.KindCompany, "connection", "a.jones@acme.example"))
			holdingControls(v, "acme", "sign-in", holdingNow-holdingDay)
			holdingProves(v, holdingProof(identity.WayCompany, "sign-in", holdingMinute))
		}},
		{name: "two companies' addresses, the last one proved", address: "alice@beta.example", change: func(v *identity.Visitor) {
			ownPasskey(v)
			holdingBeta(v)
			holdingProves(v,
				holdingProof(identity.WayEmailCode, "work", 2*holdingMinute),
				holdingProof(identity.WayEmailCode, "beta", holdingMinute))
		}},
		{name: "a company's address of which only a digest is kept", unnamed: true, change: func(v *identity.Visitor) {
			ownPasskey(v)
			v.Identifiers[0].Value, v.Identifiers[0].Address, v.Identifiers[0].ValueKeyVersion = "digest", "", 1
			holdingProves(v, holdingProof(identity.WayEmailCode, "work", holdingMinute))
		}},
		{name: "a company's phone", change: func(v *identity.Visitor) {
			ownPasskey(v)
			holdingAdds(v, holdingPhone("phone", "+15550100"))
			holdingMarks(v, "acme", HeldIdentifier, "phone")
			holdingProves(v, holdingProof(identity.WayPhoneCode, "phone", holdingMinute))
		}},
		{name: "a company's passkey, which proves no address", change: func(v *identity.Visitor) {
			holdingHas(v, HeldPassword, "")
			holdingHas(v, HeldPasskey, "key")
			holdingMarks(v, "acme", HeldPasskey, "key")
			holdingProves(v, holdingProof(identity.WayPasskey, "key", holdingMinute))
		}},
		{name: "only a password, which opens the own space", whole: true, change: func(v *identity.Visitor) {
			holdingHas(v, HeldPassword, "")
			holdingProves(v, holdingProof(identity.WayPassword, "work", holdingMinute))
		}},
		{name: "an account a company made", whole: true, change: func(v *identity.Visitor) {
			holdingHas(v, HeldPassword, "")
			holdingMarks(v, "acme", HeldPassword, "")
			holdingProves(v, holdingProof(identity.WayPassword, "", holdingMinute))
		}},
		{name: "in a hold", whole: true, change: func(v *identity.Visitor) {
			home := holdingEmail("home", "alice@example.com")
			home.Use, home.HoldStartedAtMs = identity.ForRecovery, holdingNow-holdingMinute
			holdingAdds(v, home)
			holdingProves(v, holdingProof(identity.WayEmailCode, "home", holdingMinute))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			v := holdingAlice()
			v.Membership, v.Rule = identity.TenantMembership{}, identity.TenantRule{}
			c.change(&v)
			u := holdingFullUser(t)
			read := Reads(v, u)
			if c.whole {
				assert.Equal(t, u, read)
				return
			}
			called, picture := u.Name, u.AvatarURL
			if c.unnamed {
				called, picture = "", ""
			}
			assert.Equal(t, u.ID, read.ID)
			assert.Equal(t, called, read.Name)
			assert.Equal(t, picture, read.AvatarURL)
			assert.Equal(t, u.Kind, read.Kind)
			assert.Equal(t, u.Status, read.Status)
			assert.Equal(t, c.address, read.Email)
			assert.Equal(t, c.address != "", read.EmailVerified)

			told := map[string]bool{
				"ID": true, "Name": true, "AvatarURL": true, "Kind": true, "Status": true, "Email": true, "EmailVerified": true,
			}
			fields := reflect.ValueOf(read)
			for n := range fields.NumField() {
				if name := fields.Type().Field(n).Name; !told[name] {
					assert.True(t, fields.Field(n).IsZero(), "the field %s is told", name)
				}
			}
		})
	}
}

// A session that proved an account at a sign-in provider proved the address that account names only where the account
// holds it as its own: a provider vouches for no address by naming it.
func TestProvedAddressOfAProvidersAccount(t *testing.T) {
	t.Parallel()

	const named = "alice@example.com"
	for _, c := range []struct {
		name string
		held []identity.Identifier
		want string
	}{
		{name: "an address nobody proved"},
		{name: "an address they hold and proved", held: []identity.Identifier{holdingEmail("home", named)}, want: named},
		{name: "another address of theirs", held: []identity.Identifier{holdingEmail("home", "a.jones@example.com")}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			v := holdingAlice()
			holdingAdds(&v, holdingAccountAt("account", identity.KindProvider, "provider", named))
			holdingAdds(&v, c.held...)
			holdingProves(&v, holdingProof(identity.WayProvider, "account", holdingMinute))
			assert.Equal(t, c.want, provedAddress(v))
		})
	}
}
