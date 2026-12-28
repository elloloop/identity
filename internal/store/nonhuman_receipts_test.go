package store_test

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// receiptOf is the receipt of a caller's request that made an identity of that caller's.
func receiptOf(ctx context.Context, callerID, requestID string) store.NonHumanReceipt {
	return store.NonHumanReceipt{
		ProjectID: identity.ProjectOf(ctx).ID, CallerID: callerID, RequestID: requestID,
		Fingerprint: "digest", IdentityID: "made-by-" + callerID + "-" + requestID, OwnerID: callerID,
	}
}

func receiptKept(ctx context.Context, t *testing.T, receipts *store.NonHumanReceipts, rows ...store.NonHumanReceipt) {
	t.Helper()
	for _, row := range rows {
		first, err := receipts.Insert(ctx, row)
		require.NoError(t, err)
		require.True(t, first)
	}
}

// receiptRead is a receipt that has to be there.
func receiptRead(ctx context.Context, t *testing.T, receipts *store.NonHumanReceipts, callerID, requestID string) store.NonHumanReceipt {
	t.Helper()
	found, err := receipts.Get(ctx, identity.ProjectOf(ctx).ID, callerID, requestID)
	require.NoError(t, err)
	require.NotNil(t, found)
	return *found
}

func TestNonHumanReceiptsGet(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	receipts := store.NewNonHumanReceipts(db)
	alices, bobs, ended := receiptOf(ctx, "alice", "one"), receiptOf(ctx, "bob", "one"), receiptOf(ctx, "carol", "one")
	ended.Invalidated = true
	receiptKept(ctx, t, receipts, alices, bobs, ended)

	for name, c := range map[string]struct {
		callerID, requestID string
		want                *store.NonHumanReceipt
	}{
		"there":                                {"alice", "one", &alices},
		"another caller with the same request": {"bob", "one", &bobs},
		"one that was ended":                   {"carol", "one", &ended},
		"another request":                      {"alice", "two", nil},
		"a caller who asked for nothing":       {"dave", "one", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			found, err := receipts.Get(ctx, identity.ProjectOf(ctx).ID, c.callerID, c.requestID)
			require.NoError(t, err)
			assert.Equal(t, c.want, found)
		})
	}

	t.Run("another project", func(t *testing.T) {
		t.Parallel()
		elsewhere := storetest.Project(t, db)
		found, err := receipts.Get(elsewhere, identity.ProjectOf(elsewhere).ID, "alice", "one")
		require.NoError(t, err)
		assert.Nil(t, found)
	})
}

func TestNonHumanReceiptsInsert(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	receipts := store.NewNonHumanReceipts(db)

	t.Run("every column", func(t *testing.T) {
		t.Parallel()
		row := store.NonHumanReceipt{
			ProjectID: identity.ProjectOf(ctx).ID, CallerID: "console:staff", RequestID: "every", Fingerprint: "a digest",
			IdentityID: "reports", OwnerID: "alice", Invalidated: true,
		}
		receiptKept(ctx, t, receipts, row)
		assert.Equal(t, row, receiptRead(ctx, t, receipts, "console:staff", "every"))
	})

	t.Run("a company's own has no owner", func(t *testing.T) {
		t.Parallel()
		row := receiptOf(ctx, "bob", "company")
		row.OwnerID = ""
		receiptKept(ctx, t, receipts, row)
		assert.Equal(t, row, receiptRead(ctx, t, receipts, "bob", "company"))
	})

	t.Run("the same request again", func(t *testing.T) {
		t.Parallel()
		row := receiptOf(ctx, "alice", "again")
		receiptKept(ctx, t, receipts, row)
		second := row
		second.IdentityID, second.Fingerprint = "another", "another digest"
		first, err := receipts.Insert(ctx, second)
		require.NoError(t, err)
		assert.False(t, first)
		assert.Equal(t, row, receiptRead(ctx, t, receipts, "alice", "again"), "the first stays as it was")
	})

	t.Run("two at once", func(t *testing.T) {
		t.Parallel()
		var (
			wg    sync.WaitGroup
			first [2]bool
			errs  [2]error
			rows  = [2]store.NonHumanReceipt{receiptOf(ctx, "alice", "race"), receiptOf(ctx, "alice", "race")}
			start = make(chan struct{})
		)
		rows[0].IdentityID, rows[1].IdentityID = "left", "right"
		for i := range rows {
			wg.Go(func() {
				<-start
				first[i], errs[i] = receipts.Insert(ctx, rows[i])
			})
		}
		close(start)
		wg.Wait()
		require.NoError(t, errs[0])
		require.NoError(t, errs[1])
		require.NotEqual(t, first[0], first[1], "one of the two is the first")
		want := rows[0]
		if first[1] {
			want = rows[1]
		}
		assert.Equal(t, want, receiptRead(ctx, t, receipts, "alice", "race"))
	})
}

func TestNonHumanReceiptsEndCaller(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	receipts := store.NewNonHumanReceipts(db)
	projectID := identity.ProjectOf(ctx).ID
	receiptKept(ctx, t, receipts,
		receiptOf(ctx, "console:one", "a"), receiptOf(ctx, "console:one", "b"), receiptOf(ctx, "console:two", "a"))

	// The second time there is nothing left to end, and somebody who never asked for anything has nothing.
	for _, callerID := range []string{"console:one", "console:one", "console:none"} {
		require.NoError(t, receipts.EndCaller(ctx, projectID, callerID))
	}
	assert.True(t, receiptRead(ctx, t, receipts, "console:one", "a").Invalidated)
	assert.True(t, receiptRead(ctx, t, receipts, "console:one", "b").Invalidated)
	assert.False(t, receiptRead(ctx, t, receipts, "console:two", "a").Invalidated, "another caller's still answers")
}
