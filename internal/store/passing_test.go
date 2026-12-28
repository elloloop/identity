package store_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/store"
)

func TestPassing(t *testing.T) {
	t.Parallel()
	said := func(code string) error { return fmt.Errorf("reading an account: %w", &pgconn.PgError{Code: code}) }
	for name, c := range map[string]struct {
		err  error
		want bool
	}{
		"no error":                                 {},
		"a fault of ours":                          {err: errors.New("no such kind")},
		"a row that is there already":              {err: said("23505")},
		"a statement it cannot read":               {err: said("42601")},
		"a statement that was given up":            {err: said("57014")},
		"nothing found":                            {err: fmt.Errorf("reading an account: %w", pgx.ErrNoRows)},
		"the caller left":                          {err: context.Canceled},
		"its disk is full":                         {err: said("53100"), want: true},
		"it has no connection left":                {err: said("53300"), want: true},
		"it is stopped":                            {err: said("57P01"), want: true},
		"it starts":                                {err: said("57P03"), want: true},
		"its connection broke":                     {err: said("08006"), want: true},
		"its connection closed before the commit":  {err: fmt.Errorf("store: commit: %w", pgconn.ErrConnClosed), want: true},
		"its disk has a fault":                     {err: said("58030"), want: true},
		"it takes no writes":                       {err: said("25006"), want: true},
		"two at once":                              {err: said("40001"), want: true},
		"two that waited for each other":           {err: said("40P01"), want: true},
		"a row that somebody holds":                {err: said("55P03"), want: true},
		"the answer ends in the middle":            {err: fmt.Errorf("reading: %w", io.ErrUnexpectedEOF), want: true},
		"the connection was closed on this side":   {err: fmt.Errorf("reading: %w", net.ErrClosed), want: true},
		"the connection was closed on the other's": {err: fmt.Errorf("reading: %w", &net.OpError{Op: "read", Err: io.EOF}), want: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, store.Passing(c.err))
		})
	}

	t.Run("nobody is at its address", func(t *testing.T) {
		t.Parallel()
		var config net.ListenConfig
		port, err := config.Listen(t.Context(), "tcp", "127.0.0.1:0")
		require.NoError(t, err)
		require.NoError(t, port.Close())
		ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
		defer stop()
		_, err = pgx.Connect(ctx, "postgres://nobody@"+port.Addr().String()+"/none?sslmode=disable")
		require.Error(t, err)
		assert.True(t, store.Passing(fmt.Errorf("reading an account: %w", err)))
	})
}
