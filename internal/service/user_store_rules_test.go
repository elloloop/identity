package service

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestUserListFilterMatches(t *testing.T) {
	person := &User{Email: "Person@example.test", ExternalID: "directory-person"}
	nonHumanIdentity := &User{Kind: UserKindNonHuman, OwnerUserID: "owner", PendingOwnerUserID: "recipient"}
	for _, tc := range []struct {
		name   string
		filter UserListFilter
		user   *User
		want   bool
	}{
		{"missing", UserListFilter{}, nil, false},
		{"person default", UserListFilter{}, person, true},
		{"anonymous default", UserListFilter{}, &User{IsAnonymous: true}, false},
		{"anonymous included", UserListFilter{IncludeAnonymous: true}, &User{IsAnonymous: true}, true},
		{"non-human identity default", UserListFilter{}, nonHumanIdentity, false},
		{"non-human identity included", UserListFilter{IncludeNonHumanIdentities: true}, nonHumanIdentity, true},
		{"email folded", UserListFilter{Email: "PERSON@EXAMPLE.TEST"}, person, true},
		{"email mismatch", UserListFilter{Email: "other@example.test"}, person, false},
		{"external exact", UserListFilter{ExternalID: "directory-person"}, person, true},
		{"external case sensitive", UserListFilter{ExternalID: "DIRECTORY-PERSON"}, person, false},
		{"owner still excludes non-human identity", UserListFilter{OwnerUserID: "owner"}, nonHumanIdentity, false},
		{"owner", UserListFilter{IncludeNonHumanIdentities: true, OwnerUserID: "owner"}, nonHumanIdentity, true},
		{"different owner", UserListFilter{IncludeNonHumanIdentities: true, OwnerUserID: "other"}, nonHumanIdentity, false},
		{"pending", UserListFilter{IncludeNonHumanIdentities: true, PendingOwnerUserID: "recipient"}, nonHumanIdentity, true},
		{"different pending", UserListFilter{IncludeNonHumanIdentities: true, PendingOwnerUserID: "other"}, nonHumanIdentity, false},
		{"combined predicates", UserListFilter{IncludeNonHumanIdentities: true, OwnerUserID: "owner", PendingOwnerUserID: "other"}, nonHumanIdentity, false},
		{"pagination ignored", UserListFilter{Offset: 99, Limit: 1}, person, true},
	} {
		t.Run(tc.name, func(t *testing.T) { require.Equal(t, tc.want, tc.filter.Matches(tc.user)) })
	}
}

func TestUserAgentOwnershipRules(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		user                 *User
		owner, next, pending string
		want                 bool
	}{
		{"missing", nil, "owner", "next", "", false},
		{"person", &User{OwnerUserID: "owner"}, "owner", "next", "", false},
		{"stale owner", &User{Kind: UserKindNonHuman, OwnerUserID: "owner"}, "stale", "next", "", false},
		{"empty expected", &User{Kind: UserKindNonHuman, OwnerUserID: "owner"}, "", "next", "", false},
		{"empty next", &User{Kind: UserKindNonHuman, OwnerUserID: "owner"}, "owner", "", "", false},
		{"offer", &User{Kind: UserKindNonHuman, OwnerUserID: "owner"}, "owner", "owner", "recipient", true},
		{"reassign", &User{Kind: UserKindNonHuman, OwnerUserID: "owner", PendingOwnerUserID: "recipient"}, "owner", "next", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var before User
			if tc.user != nil {
				before = *tc.user
			}
			require.Equal(t, tc.want, tc.user.SetNonHumanIdentityOwnership(tc.owner, tc.next, tc.pending, 1234))
			if tc.want {
				require.Equal(t, tc.next, tc.user.OwnerUserID)
				require.Equal(t, tc.pending, tc.user.PendingOwnerUserID)
				require.Equal(t, time.UnixMilli(1234), tc.user.UpdatedAt)
			} else if tc.user != nil {
				require.Equal(t, before, *tc.user)
			}
		})
	}
}

func TestUserAgentTransferRules(t *testing.T) {
	for _, tc := range []struct {
		name         string
		user         *User
		pending      string
		accept, want bool
	}{
		{"missing", nil, "recipient", true, false},
		{"person", &User{PendingOwnerUserID: "recipient"}, "recipient", true, false},
		{"no offer", &User{Kind: UserKindNonHuman, OwnerUserID: "owner"}, "", true, false},
		{"stale offer", &User{Kind: UserKindNonHuman, OwnerUserID: "owner", PendingOwnerUserID: "recipient"}, "stale", true, false},
		{"accept", &User{Kind: UserKindNonHuman, OwnerUserID: "owner", PendingOwnerUserID: "recipient"}, "recipient", true, true},
		{"decline", &User{Kind: UserKindNonHuman, OwnerUserID: "owner", PendingOwnerUserID: "recipient"}, "recipient", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var before User
			if tc.user != nil {
				before = *tc.user
			}
			require.Equal(t, tc.want, tc.user.SettleNonHumanIdentityTransfer(tc.pending, tc.accept, 1234))
			if tc.want {
				owner := "owner"
				if tc.accept {
					owner = "recipient"
				}
				require.Equal(t, owner, tc.user.OwnerUserID)
				require.Empty(t, tc.user.PendingOwnerUserID)
				require.Equal(t, time.UnixMilli(1234), tc.user.UpdatedAt)
				require.False(t, tc.user.SettleNonHumanIdentityTransfer(tc.pending, tc.accept, 5678))
				require.Equal(t, time.UnixMilli(1234), tc.user.UpdatedAt)
			} else if tc.user != nil {
				require.Equal(t, before, *tc.user)
			}
		})
	}
}

func TestAccountMergeApplyToNonHumanIdentity(t *testing.T) {
	m := AccountMerge{SurvivorID: "survivor", OtherID: "retired"}
	m.ApplyToNonHumanIdentity(nil)
	for _, tc := range []struct{ owner, pending, wantOwner, wantPending string }{
		{"retired", "", "survivor", ""},
		{"retired", "survivor", "survivor", ""},
		{"retired", "retired", "survivor", ""},
		{"third", "retired", "third", "survivor"},
		{"survivor", "retired", "survivor", ""},
		{"third", "survivor", "third", "survivor"},
		{"retired", "fourth", "survivor", "fourth"},
		{"third", "fourth", "third", "fourth"},
	} {
		u := &User{Kind: UserKindNonHuman, OwnerUserID: tc.owner, PendingOwnerUserID: tc.pending}
		m.ApplyToNonHumanIdentity(u)
		require.Equal(t, tc.wantOwner, u.OwnerUserID)
		require.Equal(t, tc.wantPending, u.PendingOwnerUserID)
	}
}
