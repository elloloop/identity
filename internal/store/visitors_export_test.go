package store

import (
	"reflect"

	"github.com/elloloop/identity/internal/identity"
)

// VisitorRow is one row of the statement all reads of a visitor share.
type VisitorRow = visitorRow

func VisitorQuery(from string) string { return visitorQuery(from) }

func VisitingOf(r VisitorRow) (Visiting, error) { return r.visiting() }

func FromRows[T any](raw []byte) ([]T, error) { return fromRows[T](raw) }

// VisitorColumns are the columns each part of the row is read by.
func VisitorColumns() map[string][]string {
	return map[string][]string{
		"account":      columnNames(reflect.TypeFor[VisitedAccount]()),
		"tenant":       columnNames(reflect.TypeFor[VisitedTenant]()),
		"session":      columnNames(reflect.TypeFor[SessionRow]()),
		"membership":   columnNames(reflect.TypeFor[identity.TenantMembership]()),
		"rule":         columnNames(reflect.TypeFor[identity.TenantRule]()),
		"identifiers":  columnNames(reflect.TypeFor[visitedIdentifier]()),
		"credentials":  columnNames(reflect.TypeFor[visitedCredential]()),
		"under_tenant": columnNames(reflect.TypeFor[identity.CredentialUnderTenant]()),
		"attached":     columnNames(reflect.TypeFor[visitedAttached]()),
		"proofs":       columnNames(reflect.TypeFor[identity.SessionProof]()),
		"visit":        columnNames(reflect.TypeFor[identity.TenantVisit]()),
	}
}
