package store

import (
	"errors"
	"io"
	"net"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

// Passing says whether err is the database's own trouble, which passes by itself: it is gone or starts, it has no room,
// it takes no writes while another takes over, or it ended one of two statements that waited for each other. A
// connection that closed under a transaction is the same: nobody can say whether its commit still arrived. The same
// call may do its work a moment later, so whoever made it is told to try again. Any other fault comes back each time.
func Passing(err error) bool {
	var said *pgconn.PgError
	if errors.As(err, &said) {
		return passingCode(said.Code)
	}
	var unreached *pgconn.ConnectError
	var broken *net.OpError
	return errors.As(err, &unreached) || errors.As(err, &broken) || errors.Is(err, pgconn.ErrConnClosed) ||
		errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) || pgconn.SafeToRetry(err)
}

// passingCode says it of a code of the database. Its first two characters are the class.
func passingCode(code string) bool {
	switch code {
	case "25006", // It takes no writes.
		"40001", "40P01", // Two at once, of which one was ended.
		"55P03": // Somebody else holds the row for too long.
		return true
	}
	for _, class := range []string{
		"08",  // The connection broke.
		"53",  // No room: on its disk, in its memory, or for one more connection.
		"57P", // It stops, crashed, or starts.
		"58",  // The machine under it has a fault.
	} {
		if strings.HasPrefix(code, class) {
			return true
		}
	}
	return false
}
