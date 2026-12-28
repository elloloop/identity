package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/elloloop/identity/internal/identity"
)

// mostTries is how often a transaction is begun that keeps meeting others.
const mostTries = 3

// Change runs do in a transaction, as InTx does. A change first reads whom it is about, and then locks them. What it
// found may have changed by then, of which do says so with the refusal meanwhile. Then all of it is undone, and it
// begins again with what is there now, as it does where the database ended it. Only where that goes on is meanwhile
// returned, which asks the caller to try again.
func (db *DB) Change(ctx context.Context, meanwhile error, do func(ctx context.Context) error) error {
	err := db.again(ctx, meanwhile, do)
	if meets(ctx, err, meanwhile) {
		return meanwhile
	}
	return err
}

// again runs do in a transaction, and again each time that meets another one.
func (db *DB) again(ctx context.Context, meanwhile error, do func(ctx context.Context) error) error {
	for tries := 1; ; tries++ {
		err := db.once(ctx, do)
		if tries == mostTries || !meets(ctx, err, meanwhile) {
			return err
		}
	}
}

// meets says whether err means that a transaction met another one, and that it may begin again. Where the database ended
// it, only the outermost one can: a savepoint leaves what the others hold where it was.
func meets(ctx context.Context, err, meanwhile error) bool {
	return refusedAlike(err, meanwhile) || collided(err) && transactionOf(ctx) == nil
}

// refusedAlike says whether two errors are refusals with one reason.
func refusedAlike(err, other error) bool {
	var one, two *identity.Refusal
	return errors.As(err, &one) && errors.As(other, &two) && one.Reason == two.Reason
}

// collided says whether err ended one of two transactions that met: each waited for what the other held, or one read
// what the other wrote.
func collided(err error) bool {
	var said *pgconn.PgError
	return errors.As(err, &said) && (said.Code == "40001" || said.Code == "40P01")
}
