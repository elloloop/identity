package service

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// controlNames are names that would reach a mail as lines of their own or as
// a header of the sender's choosing.
var controlNames = []string{
	"Ann\r\nBcc: victim@example.test",
	"Ann\nLee",
	"Ann\x00Lee",
	"Ann" + string(rune(0x2028)) + "Lee", // line separator
	"Ann" + string(rune(0x202e)) + "Lee", // right-to-left override
}

func TestNormalizeHumanName(t *testing.T) {
	t.Parallel()
	for _, blank := range []string{"", "  ", "\t "} {
		got, err := NormalizeHumanName("name", blank)
		require.NoError(t, err)
		assert.Empty(t, got, "a blank name stays blank for the caller to fill in")
	}
	got, err := NormalizeHumanName("name", "  Ann Lee ")
	require.NoError(t, err)
	assert.Equal(t, "Ann Lee", got)

	for _, bad := range controlNames {
		_, err := NormalizeHumanName("name", bad)
		require.ErrorIs(t, err, ErrInvalidArgument, "%q", bad)
	}
	_, err = NormalizeHumanName("name", strings.Repeat("a", accountNameMaxRunes+1))
	require.ErrorIs(t, err, ErrInvalidArgument)
}

// A name an identity provider asserted cannot be corrected by the person, so
// one with control characters is dropped and the account takes the address's
// own name.
func TestFallbackDisplayName_DropsAProviderNameWithControlCharacters(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "Ann Lee", fallbackDisplayName("ann@example.test", "Ann Lee"))
	for _, bad := range controlNames {
		assert.Equal(t, "ann", fallbackDisplayName("ann@example.test", bad), "%q", bad)
	}
}

func TestPasswordSignup_RefusesANameWithControlCharacters(t *testing.T) {
	t.Parallel()
	svc, _, _ := newAuthSvcWithMailer(t)
	for _, bad := range controlNames {
		_, err := svc.PasswordSignup(withProject("proj-1"), "alice@acme.com", "Str0ng!Pass1", bad, "", nil, "", EmailLinkParams{})
		require.ErrorIs(t, err, ErrInvalidArgument, "%q", bad)
	}
}

func TestProfileService_UpdateProfile_RefusesANameWithControlCharacters(t *testing.T) {
	t.Parallel()
	db := newFakeDB()
	db.addUser("user-1", "x@example.test", "X", "member", "active")
	svc := newTestProfileService(db)

	for _, bad := range controlNames {
		_, err := svc.UpdateProfile(context.Background(), "user-1", bad, "")
		require.ErrorIs(t, err, ErrInvalidArgument, "%q", bad)
	}
	user, err := svc.UpdateProfile(context.Background(), "user-1", " Ann Lee ", "")
	require.NoError(t, err)
	assert.Equal(t, "Ann Lee", user.Name)
}

func TestAdminService_NameWithControlCharactersIsRefused(t *testing.T) {
	t.Parallel()
	db := newFakeDB()
	db.addUser("admin-1", "admin@example.test", "Admin", "admin", "active")
	db.addUser("user-1", "x@example.test", "X", "member", "active")
	svc := newTestAdminService(db)
	ctx := context.Background()

	for _, bad := range controlNames {
		_, err := svc.InviteUser(ctx, "admin-1", SessionSignIn{}, "new@example.test", bad, "member", "", 0, true)
		require.ErrorIs(t, err, ErrInvalidArgument, "invite %q", bad)

		_, err = svc.UpdateUser(ctx, "admin-1", SessionSignIn{}, "user-1", bad, "", "")
		require.ErrorIs(t, err, ErrInvalidArgument, "update %q", bad)
	}
	updated, err := svc.UpdateUser(ctx, "admin-1", SessionSignIn{}, "user-1", "Ann Lee", "", "")
	require.NoError(t, err)
	assert.Equal(t, "Ann Lee", updated.Name)
}

func TestNormalizeNonHumanIdentityProfile_RefusesAControlCharacterInTheName(t *testing.T) {
	t.Parallel()
	for _, bad := range controlNames {
		_, _, err := normalizeNonHumanIdentityProfile(bad, "")
		require.ErrorIs(t, err, ErrInvalidArgument, "%q", bad)
	}
	name, _, err := normalizeNonHumanIdentityProfile(" Builder ", "")
	require.NoError(t, err)
	assert.Equal(t, "Builder", name)
	_, _, err = normalizeNonHumanIdentityProfile("  ", "")
	require.ErrorIs(t, err, ErrInvalidArgument)
}
