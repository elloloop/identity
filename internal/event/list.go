package event

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"strconv"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

const (
	// auditPage is how many lines a page has when nobody says, and mostAuditPage how many it has at most.
	auditPage     = 50
	mostAuditPage = 500
)

// AuditAsked says which lines of a project's audit list to show. An empty field is not asked about.
type AuditAsked struct {
	ActorID, TargetID, Type string
	// FromMs and ToMs are both inside.
	FromMs, ToMs int64
	Limit        int
	Cursor       string
}

// AuditPage is one page of a project's audit list, the newest line first, and where the next page starts.
type AuditPage struct {
	Lines []identity.AuditEvent
	Next  string
}

// ListAudit shows the audit list of the project of the context to its admins. A type nobody writes finds nothing and is
// no error, as lines an older version wrote stay readable.
func (s *Service) ListAudit(ctx context.Context, a AuditAsked) (AuditPage, error) {
	atMs, id, err := startAfter(a.Cursor)
	if err != nil {
		return AuditPage{}, err
	}
	limit := a.Limit
	if limit <= 0 {
		limit = auditPage
	}
	limit = min(limit, mostAuditPage)
	lines, err := s.audits.Page(ctx, store.ProjectAuditFilter{
		ActorID: a.ActorID, TargetID: a.TargetID, Type: a.Type, FromMs: a.FromMs, ToMs: a.ToMs,
		BeforeMs: atMs, BeforeID: id, Limit: limit + 1,
	})
	if err != nil {
		return AuditPage{}, fmt.Errorf("read the audit list: %w", err)
	}
	if len(lines) <= limit {
		return AuditPage{Lines: lines}, nil
	}
	return AuditPage{Lines: lines[:limit], Next: cursorAfter(lines[limit-1])}, nil
}

// cursorAfter says where a page ended: at the time and id of its last line. It names no more than the page showed.
func cursorAfter(line identity.AuditEvent) string {
	place := strconv.FormatInt(line.OccurredAtMs, 10) + "." + line.ID
	return base64.RawURLEncoding.EncodeToString(append(binary.BigEndian.AppendUint32(nil, checkOf(place)), place...))
}

// checkLen is how many bytes the check in front of a place has.
const checkLen = 4

// checkOf tells a place in this list from a cursor that was cut short, that another list gave, or that somebody made
// up. It keeps nobody from anything: a cursor gives no right, and a wrong one would only start a page elsewhere.
func checkOf(place string) uint32 {
	return crc32.ChecksumIEEE([]byte("the audit list of a project|" + place))
}

// startAfter reads a cursor. An empty one starts at the newest line.
func startAfter(cursor string) (atMs int64, id string, err error) {
	if cursor == "" {
		return 0, "", nil
	}
	refused := identity.Refuse(connect.CodeInvalidArgument, refusal.AuditCursorInvalid, "cursor: not one this list gave")
	read, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || len(read) <= checkLen {
		return 0, "", refused
	}
	place := string(read[checkLen:])
	if binary.BigEndian.Uint32(read) != checkOf(place) {
		return 0, "", refused
	}
	at, id, _ := strings.Cut(place, ".")
	atMs, err = strconv.ParseInt(at, 10, 64)
	if err != nil || id == "" {
		return 0, "", refused
	}
	return atMs, id, nil
}
