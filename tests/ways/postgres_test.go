//go:build e2e || load

package ways

import (
	"bufio"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// worldSpeaker is a server that says its name to whoever comes, and then each line it is told, until that is "leave".
// It returns its address, as that of a database is written, and what ends it.
func worldSpeaker(t *testing.T, name string) (string, func()) {
	t.Helper()
	var config net.ListenConfig
	listener, err := config.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	end := func() { _ = listener.Close() }
	t.Cleanup(end)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_, _ = io.WriteString(conn, name+"\n")
				told := bufio.NewScanner(conn)
				for told.Scan() && told.Text() != "leave" {
					_, _ = io.WriteString(conn, told.Text()+"\n")
				}
			}()
		}
	}()
	return "postgres://somebody@" + listener.Addr().String() + "/ways", end
}

// worldKnocks goes to a door, and returns the connection and what reads it by lines.
func worldKnocks(t *testing.T, d *door) (net.Conn, *bufio.Reader) {
	t.Helper()
	var dialer net.Dialer
	conn, err := dialer.DialContext(t.Context(), "tcp", d.address())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(time.Minute)))
	return conn, bufio.NewReader(conn)
}

func TestADoorLeadsToWhoeverIsBehindIt(t *testing.T) {
	t.Parallel()
	d := newDoor(t)
	address := d.address()
	sentAway := func(why string) {
		t.Helper()
		_, reads := worldKnocks(t, d)
		_, err := reads.ReadString('\n')
		require.Error(t, err, why)
	}
	greeted := func(by string) {
		t.Helper()
		conn, reads := worldKnocks(t, d)
		for _, line := range []string{by, "select one", "select two"} {
			if line != by {
				_, err := io.WriteString(conn, line+"\n")
				require.NoError(t, err)
			}
			said, err := reads.ReadString('\n')
			require.NoError(t, err)
			assert.Equal(t, line+"\n", said)
		}
		_, err := io.WriteString(conn, "leave\n")
		require.NoError(t, err)
		_, err = reads.ReadString('\n')
		require.ErrorIs(t, err, io.EOF, "a connection ends when the server ends it")
	}

	sentAway("nobody was ever behind it")

	first, endFirst := worldSpeaker(t, "first")
	require.NoError(t, d.leadTo(first))
	greeted("first")

	endFirst()
	sentAway("the server behind it is stopped")

	second, _ := worldSpeaker(t, "second")
	require.NoError(t, d.leadTo(second))
	greeted("second")

	require.Error(t, d.leadTo("postgres://%zz/ways"))
	greeted("second")
	assert.Equal(t, address, d.address(), "whoever knows the door finds each server by it")
}

func TestADatabaseThatNeverAnswersIsGivenUp(t *testing.T) {
	t.Parallel()
	address, end := worldSpeaker(t, "nobody")
	end()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorContains(t, untilItAnswers(ctx, address), "wait for the database server")
}
