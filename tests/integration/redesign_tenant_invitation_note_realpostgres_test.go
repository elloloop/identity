//go:build integration && realpostgres

package integration

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

// TestRedesign_TenantInvitation_NoteReachesTheEmailAndThePage drives an
// invitation note through the whole stack against a real Postgres: it is
// stored, mailed escaped, listed to the tenant's admins and read by whoever
// holds the token; a note that is not one line of plain text, or is too long,
// is refused and nothing is stored or sent for it.
func TestRedesign_TenantInvitation_NoteReachesTheEmailAndThePage(t *testing.T) {
	h := startRedesignHarness(t)
	ctx := context.Background()
	owner := signupOwner(t, h, "invitation-note-owner")
	const note = `Welcome <b>aboard</b> & see you at the stand-up`
	invitee := fmt.Sprintf("note-%d@example-corp.com", time.Now().UnixNano())

	created, err := owner.client.CreateTenantInvitation(ctx, connect.NewRequest(&identitypb.CreateTenantInvitationRequest{
		TenantId: owner.tenantID, Email: invitee, Role: service.RoleMember, Note: note,
	}))
	if err != nil {
		t.Fatalf("CreateTenantInvitation: %v", err)
	}
	if got := created.Msg.GetInvitation().GetNote(); got != note {
		t.Fatalf("created note = %q, want %q", got, note)
	}

	token := extractMailedToken(t, h, invitee)
	if got := readInvitation(t, h, token).GetNote(); got != note {
		t.Fatalf("page note = %q, want %q", got, note)
	}
	listed, err := owner.client.ListTenantInvitations(ctx, connect.NewRequest(&identitypb.ListTenantInvitationsRequest{TenantId: owner.tenantID}))
	if err != nil {
		t.Fatalf("ListTenantInvitations: %v", err)
	}
	var found bool
	for _, inv := range listed.Msg.GetInvitations() {
		if inv.GetEmail() == invitee {
			found = true
			if inv.GetNote() != note {
				t.Fatalf("listed note = %q, want %q", inv.GetNote(), note)
			}
		}
	}
	if !found {
		t.Fatalf("invitation to %s not listed", invitee)
	}

	var html string
	for _, msg := range h.Mailer.Sent() {
		if msg.To == invitee {
			html = msg.HTML
		}
	}
	if !strings.Contains(html, "Welcome &lt;b&gt;aboard&lt;/b&gt; &amp; see you") || strings.Contains(html, "<b>aboard</b>") {
		t.Fatalf("html part does not carry the note escaped:\n%s", html)
	}

	for name, refused := range map[string]string{"line break": "one\ntwo", "bidi override": "exe\u202etxt", "too long": strings.Repeat("x", 281)} {
		before := len(h.Mailer.Sent())
		_, err := owner.client.CreateTenantInvitation(ctx, connect.NewRequest(&identitypb.CreateTenantInvitationRequest{
			TenantId: owner.tenantID, Email: fmt.Sprintf("refused-%d@example-corp.com", time.Now().UnixNano()), Note: refused,
		}))
		if connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("%s: err = %v, want InvalidArgument", name, err)
		}
		if after := len(h.Mailer.Sent()); after != before {
			t.Fatalf("%s: a refused note sent %d email(s)", name, after-before)
		}
	}
}
