// Package graph defines the in-process value types exchanged between
// identity's services and the relational repository drivers.
//
// Historically these types were imported from an external graph-store
// SDK whose gRPC backend identity once spoke to. That backend has been
// retired — Postgres is the primary datastore and the memory/postgres
// drivers implement the graph-shaped service.DB interface relationally.
// The handful of plain data structures the interface still trades in
// (nodes, edges, mutation operations, commit results) now live here,
// free of any transport or gRPC dependency.
//
// On-disk and on-the-wire, node/operation payloads are keyed by proto
// field id rendered as a decimal string ("1", "2", …), never by field
// name. Drivers and the service layer agree on those ids via the
// constants in internal/service and internal/repo/postgres.
package graph

import (
	"errors"
	"fmt"
)

// ── Node / Edge ─────────────────────────────────────────────────────

// Node represents a graph node. Payload is keyed by proto field id
// (decimal string), never by field name.
type Node struct {
	TenantID  string         `json:"tenant_id"`
	NodeID    string         `json:"node_id"`
	TypeID    int            `json:"type_id"`
	Payload   map[string]any `json:"payload"`
	CreatedAt int64          `json:"created_at"`
	UpdatedAt int64          `json:"updated_at"`
}

// Edge represents a graph edge between two nodes.
type Edge struct {
	TenantID   string         `json:"tenant_id"`
	EdgeTypeID int            `json:"edge_type_id"`
	FromNodeID string         `json:"from_node_id"`
	ToNodeID   string         `json:"to_node_id"`
	Props      map[string]any `json:"props,omitempty"`
	CreatedAt  int64          `json:"created_at"`
}

// ── Operations ──────────────────────────────────────────────────────

// OperationType enumerates the kinds of mutation in an atomic batch.
type OperationType int

const (
	OpCreateNode OperationType = iota
	OpUpdateNode
	OpDeleteNode
	OpCreateEdge
	OpDeleteEdge
)

// Operation is a single mutation applied atomically with its batch.
// Data, Patch and Expect are keyed by proto field id (decimal string).
//
// Expect, on an OpUpdateNode, is the values the stored node must hold when
// the patch is applied, checked in the same write: a node that holds others
// (or is gone) fails the batch with ErrPreconditionFailed and nothing in it is
// applied. It is how a caller that read a node, decided from what it read and
// writes after, keeps a concurrent writer's change from being overwritten. A
// field the node's type does not store is an error, never an unconditional
// write.
type Operation struct {
	Type       OperationType  `json:"type"`
	TypeID     int            `json:"type_id,omitempty"`
	NodeID     string         `json:"node_id,omitempty"`
	Alias      string         `json:"alias,omitempty"`
	Data       map[string]any `json:"data,omitempty"`
	Patch      map[string]any `json:"patch,omitempty"`
	Expect     map[string]any `json:"expect,omitempty"`
	EdgeTypeID int            `json:"edge_type_id,omitempty"`
	FromNodeID string         `json:"from_node_id,omitempty"`
	ToNodeID   string         `json:"to_node_id,omitempty"`
}

// ErrPreconditionFailed is returned by ExecuteAtomic when an operation's
// Expect does not hold: the node changed since the caller read it. Nothing
// in the batch was applied.
var ErrPreconditionFailed = errors.New("graph: the node no longer holds the expected values")

// CheckExpectations is ErrPreconditionFailed when an update among ops expects
// values its node does not hold, or a node that is gone, as read by node. It
// is for the stores that keep nodes as payload maps, run before any of the
// batch is applied; the SQL driver states the same condition in its UPDATE.
func CheckExpectations(ops []Operation, node func(typeID int, id string) *Node) error {
	for _, op := range ops {
		if op.Type != OpUpdateNode || len(op.Expect) == 0 {
			continue
		}
		if n := node(op.TypeID, op.NodeID); n == nil || !op.expectationHolds(n.Payload) {
			return ErrPreconditionFailed
		}
	}
	return nil
}

// expectationHolds reports whether payload holds every value in o.Expect. A
// field the payload does not carry holds its type's zero value, as a stored
// column does.
func (o Operation) expectationHolds(payload map[string]any) bool {
	for field, want := range o.Expect {
		got, ok := payload[field]
		if !ok {
			got = zeroOf(want)
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			return false
		}
	}
	return true
}

// zeroOf is the zero value of want's type.
func zeroOf(want any) any {
	switch want.(type) {
	case string:
		return ""
	case bool:
		return false
	case int, int32, int64, float64:
		return 0
	}
	return nil
}

// ── Commit result ───────────────────────────────────────────────────

// CommitResult is the outcome of applying an atomic batch.
type CommitResult struct {
	Success        bool     `json:"success"`
	CreatedNodeIDs []string `json:"created_node_ids,omitempty"`
	Applied        bool     `json:"applied"`
	Error          string   `json:"error,omitempty"`
}
