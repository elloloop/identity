// Package events is what a subscriber of the lifecycle webhooks receives: the
// payload of each event as it stands on the wire, and the delivery of one,
// signed so that the subscriber can tell who sent it (VerifySignature).
//
// The server writes an event in the transaction of the change it tells of and
// delivers it at least once, with retries, under the id the event has for good.
//
// The package knows neither a database nor the service, so a subscriber can
// import it for the types and the signature.
package events

import (
	"time"
)

// EventType enumerates the user-lifecycle events the service emits. The
// string values are stable wire identifiers: they appear in the webhook
// payload's "type" field and are matched against a subscription's event
// filter, so they must never be renumbered or repurposed (append only).
type EventType string

const (
	// EventUserCreated is emitted after a new user account is persisted.
	EventUserCreated EventType = "user.created"
	// EventUserUpdated is emitted after a user's mutable profile fields
	// (name, email, status transitions other than deactivation) change.
	EventUserUpdated EventType = "user.updated"
	// EventUserDeactivated is emitted after a user is deactivated (status
	// set to a non-active value, or the account deleted). This is the
	// deprovisioning signal outbound SCIM connectors act on.
	EventUserDeactivated EventType = "user.deactivated"
	// EventUserDeleted is emitted after a user account is permanently
	// purged/hard-deleted; distinct from the reversible user.deactivated.
	// A purge fires both — deactivated as the deprovision signal legacy
	// subscribers already act on, deleted as the permanent-erasure signal a
	// consumer uses to tear down data that must not survive a reversible
	// deactivation.
	EventUserDeleted EventType = "user.deleted"
	// EventUserMerged is emitted for the account a merge retired. Its user
	// carries merged_into_user_id: the surviving account. The retired
	// account's data is kept, not erased, so a consumer moves what it holds
	// under the retired id to the survivor.
	EventUserMerged EventType = "user.merged"
)

// Valid reports whether t is one of the known event types. An event of an
// unknown type is refused when it is written, so a typo cannot silently
// produce one that nobody is told of.
func (t EventType) Valid() bool {
	switch t {
	case EventUserCreated, EventUserUpdated, EventUserDeactivated, EventUserDeleted, EventUserMerged:
		return true
	default:
		return false
	}
}

// User is the subset of a user record carried in a lifecycle event. It is
// deliberately small and free of secrets (no password hash, no tokens):
// downstream SaaS provisioning needs identity and status, nothing more.
type User struct {
	ID            string `json:"id"`
	Email         string `json:"email"`
	Name          string `json:"name,omitempty"`
	Status        string `json:"status,omitempty"`
	EmailVerified bool   `json:"email_verified"`
	// MergedIntoUserID is set on user.merged: the account this one was
	// merged into.
	MergedIntoUserID string `json:"merged_into_user_id,omitempty"`
	// Kind is "non_human" for a non-human identity (a non-human account a
	// human owns) and empty for a human, so payloads about people are
	// unchanged.
	Kind string `json:"kind,omitempty"`
	// OwnerUserID is set with Kind "non_human": the human who owns the
	// non-human identity.
	OwnerUserID string `json:"owner_user_id,omitempty"`
	// PendingOwnerUserID is set with Kind "non_human" while a transfer of the
	// non-human identity awaits that human's answer; the non-human identity is
	// still OwnerUserID's.
	PendingOwnerUserID string `json:"pending_owner_user_id,omitempty"`
}

// Event is the payload of a user's lifecycle event, as subscribers receive it.
// ID names the event for good: it is delivered at least once, and a subscriber
// that has already processed an ID can safely ignore a redelivery.
type Event struct {
	ID         string    `json:"id"`
	Type       EventType `json:"type"`
	ProjectID  string    `json:"project_id"`
	TenantID   string    `json:"tenant_id,omitempty"`
	OccurredAt time.Time `json:"occurred_at"`
	User       User      `json:"user"`
}
