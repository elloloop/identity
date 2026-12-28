//go:build e2e

package ways

import (
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
)

// raceAcme is a company on acme.example, with an owner who may change everything there.
func raceAcme(w *World) *Company {
	w.T.Helper()
	return w.Company("Acme", w.Person("alice@acme.example"), "acme.example")
}

// raceBob is a member of a company with an address on its domain.
func raceBob(c *Company) *Device {
	c.w.T.Helper()
	return attackMember(c, "bob@acme.example", identity.RoleMember)
}

// raceEve is a member of a company who has an address of their own, and none of the company's.
func raceEve(c *Company) *Device {
	c.w.T.Helper()
	return attackMember(c, "eve@example.net", identity.RoleMember)
}

// raceInvites asks for a place for somebody who has none.
func raceInvites(c *Company, address string) *pb.CreateTenantInvitationRequest {
	return &pb.CreateTenantInvitationRequest{
		TenantId: c.ID, Email: address, Role: identity.RoleMember, ClientRequestId: randomHex(16),
	}
}

// raceDomain adds a domain to a company, and publishes the record that shows whose it is. It returns the id.
func raceDomain(c *Company, name string) string {
	c.w.T.Helper()
	added := Do(c.w, c.Admin().CreateDomain, &pb.CreateDomainRequest{
		TenantId: c.ID, Domain: name, VerificationMethod: byRecord,
	})
	c.w.DNS.Publish(added.GetDnsTxtName(), added.GetDnsTxtValue())
	return added.GetDomain().GetId()
}

// raceOfMember is a call about a member of a company, made by its owner.
func raceOfMember(req func(c *Company, bob *Device) proto.Message) func(w *World) raceSend {
	return func(w *World) raceSend {
		c := raceAcme(w)
		return raceIn(c, req(c, raceBob(c)))
	}
}

// raceOfApp is a call about an app that a company added.
func raceOfApp(req func(c *Company, a *App) proto.Message) func(w *World) raceSend {
	return func(w *World) raceSend {
		c := raceAcme(w)
		return raceIn(c, req(c, c.Admin().AddApp("Wiki", pb.AppKind_APP_KIND_OIDC)))
	}
}

// raceDoorCalls are the calls about who is in a company, and how they came in.
func raceDoorCalls() map[string]raceCall {
	return map[string]raceCall{
		"CreateTenantInvitation": {
			again: racePromised, differs: []string{"raw_token", "email_send_status"},
			ready: func(w *World) raceSend {
				c := raceAcme(w)
				return raceIn(c, raceInvites(c, "bob@acme.example"))
			},
			other: func(m proto.Message) { m.(*pb.CreateTenantInvitationRequest).Email = "carol@acme.example" },
		},
		"CreateTenantInvitations": {again: racePromised, differs: []string{
			"results.made.raw_token", "results.made.email_send_status",
		}, ready: func(w *World) raceSend {
			c := raceAcme(w)
			return raceIn(c, &pb.CreateTenantInvitationsRequest{TenantId: c.ID, Invitations: []*pb.CreateTenantInvitationRequest{
				raceInvites(c, "bob@acme.example"), raceInvites(c, "carol@acme.example"),
			}})
		}},
		"RevokeTenantInvitation": {again: racePromised, ready: func(w *World) raceSend {
			c := raceAcme(w)
			invited := c.Admin().Invite("bob@acme.example")
			return raceIn(c, &pb.RevokeTenantInvitationRequest{TenantId: c.ID, InvitationId: invited.ID})
		}},
		"AcceptTenantInvitation": {
			again: racePromised, differs: []string{"access_token", "expires_in"}, adds: []string{"session_proofs", "tenant_visits"},
			ready: func(w *World) raceSend {
				c := raceAcme(w)
				eve := w.Person("eve@example.net")
				d := eve.SignUp()
				w.Pass(time.Minute)
				invited := c.Admin().Invite("eve@example.net")
				return raceFrom(d, &pb.AcceptTenantInvitationRequest{
					Token: invited.Token, ProofId: d.Shown(eve.Code("eve@example.net")),
				})
			},
		},
		"SignUpWithTenantInvitation": {needs: attackedMayMakeAccounts(), differs: raceTokens, adds: raceSessions,
			ready: func(w *World) raceSend {
				made := kindsMakes(raceAcme(w), "carol")
				return raceAs(made.Device("Laptop").Client, kindsSetUp(made.token, "", racePassword(w)))
			}},
		"ReportInvitation": {again: racePromised, ready: func(w *World) raceSend {
			c := raceAcme(w)
			invited := c.Admin().Invite("eve@example.net")
			return raceAs(w.Product.Client, &pb.ReportInvitationRequest{Token: invited.Token})
		}},
		"JoinTenantByDomain": {again: racePromised, ready: func(w *World) raceSend {
			c := raceAcme(w)
			return raceFrom(w.Person("bob@acme.example").SignUp(), &pb.JoinTenantByDomainRequest{TenantId: c.ID})
		}},
		"RemoveTenantMember": {
			again: racePromised, differs: []string{"addresses_taken_back", "sessions_ended"},
			ready: raceOfMember(func(c *Company, bob *Device) proto.Message {
				bob.Enter(c)
				return &pb.RemoveTenantMemberRequest{TenantId: c.ID, UserId: bob.Person.ID}
			}),
		},
		"SuspendTenantMember": {again: racePromised, ready: raceOfMember(func(c *Company, bob *Device) proto.Message {
			return &pb.SuspendTenantMemberRequest{TenantId: c.ID, UserId: bob.Person.ID}
		})},
		"RestoreTenantMember": {again: racePromised, ready: raceOfMember(func(c *Company, bob *Device) proto.Message {
			Do(c.w, c.Admin().SuspendTenantMember, &pb.SuspendTenantMemberRequest{TenantId: c.ID, UserId: bob.Person.ID})
			return &pb.RestoreTenantMemberRequest{TenantId: c.ID, UserId: bob.Person.ID}
		})},
		"SetTenantMemberRole": {again: racePromised, ready: raceOfMember(func(c *Company, bob *Device) proto.Message {
			return &pb.SetTenantMemberRoleRequest{TenantId: c.ID, UserId: bob.Person.ID, Role: identity.RoleAdmin}
		})},
		"SetMembershipEnd": {ready: raceOfMember(func(c *Company, bob *Device) proto.Message {
			return &pb.SetMembershipEndRequest{
				TenantId: c.ID, UserId: bob.Person.ID, EndsAt: timestamppb.New(c.w.Clock.Now().Add(30 * Day)),
			}
		})},
		"EndTenantVisits": {
			differs: []string{"visits_ended"},
			ready: raceOfMember(func(c *Company, bob *Device) proto.Message {
				bob.Enter(c)
				return &pb.EndTenantVisitsRequest{TenantId: c.ID, UserId: bob.Person.ID}
			}),
		},
		"TransferTenantOwnership": {ready: raceOfMember(func(c *Company, bob *Device) proto.Message {
			return &pb.TransferTenantOwnershipRequest{TenantId: c.ID, UserId: bob.Person.ID}
		})},
		// One link a minute goes to one address, and a day later the same words ask for another.
		"ResetManagedAccount": {told: connect.CodeResourceExhausted, tomorrow: true, needs: attackedMayMakeAccounts(), ready: func(w *World) raceSend {
			c := raceAcme(w)
			made := kindsMakes(c, "carol")
			kindsSetsUp(made.Device("Laptop"), kindsSetUp(made.token, "", racePassword(w)))
			w.Pass(time.Minute)
			return raceIn(c, &pb.ResetManagedAccountRequest{
				TenantId: c.ID, UserId: made.Person.ID, DeliveryAddress: "alice@acme.example",
			})
		}},
		"AddNonHumanIdentityTenantMember": {ready: func(w *World) raceSend {
			c := raceAcme(w)
			own := c.Founder.AddNonHuman("Import")
			return raceIn(c, &pb.AddNonHumanIdentityTenantMemberRequest{TenantId: c.ID, NonHumanIdentityId: own.ID})
		}},
		"CreateTenant": {
			again: racePromised, differs: []string{"access_token"},
			ready: func(w *World) raceSend {
				alice := w.Person("alice@example.net").SignUp()
				alice.MakePasskey("Laptop")
				return raceFrom(alice, &pb.CreateTenantRequest{
					Name: "Acme", IdentifierId: alice.Has("alice@example.net").GetId(), ClientRequestId: randomHex(16),
				})
			},
			other: func(m proto.Message) { m.(*pb.CreateTenantRequest).Name = "Beta" },
		},
		"SetMembershipAddress": {ready: func(w *World) raceSend {
			c := raceAcme(w)
			d := kindsJoins(c, w.Person("eve@example.net", "eve@example.com"))
			w.Pass(time.Minute)
			d.Add(d.Person.Code("eve@example.com"))
			return raceFrom(d, kindsMoveTo(d, c, "eve@example.com"))
		}},
	}
}

// raceOfficeCalls are the calls about what a company has: its domains and addresses, its rule, its own sign-in, its
// directory, its look and its apps.
func raceOfficeCalls() map[string]raceCall {
	return map[string]raceCall{
		"CreateDomain": {adds: []string{"domain_attempts"}, ready: func(w *World) raceSend {
			c := raceAcme(w)
			return raceIn(c, &pb.CreateDomainRequest{TenantId: c.ID, Domain: "acme-mail.example", VerificationMethod: byRecord})
		}},
		"VerifyDomain": {again: racePromised, adds: []string{"domain_attempts"}, ready: func(w *World) raceSend {
			c := raceAcme(w)
			return raceIn(c, &pb.VerifyDomainRequest{TenantId: c.ID, DomainId: raceDomain(c, "acme-mail.example")})
		}},
		"SetDomainJoin": {again: racePromised, ready: func(w *World) raceSend {
			c := raceAcme(w)
			return raceIn(c, &pb.SetDomainJoinRequest{
				TenantId: c.ID, DomainId: connectionDomain(c.Admin(), "acme.example"), AllowJoin: false,
			})
		}},
		"SetDomainAlias": {again: racePromised, differs: []string{"joined"}, ready: func(w *World) raceSend {
			c := raceAcme(w)
			return raceIn(c, &pb.SetDomainAliasRequest{
				TenantId: c.ID, DomainId: c.Admin().Verify("acme-mail.example").GetId(),
				AliasOfDomainId: connectionDomain(c.Admin(), "acme.example"),
			})
		}},
		"RemoveDomain": {again: racePromised, differs: []string{"addresses_taken_back"}, ready: func(w *World) raceSend {
			c := raceAcme(w)
			return raceIn(c, &pb.RemoveDomainRequest{TenantId: c.ID, DomainId: c.Admin().Verify("acme-mail.example").GetId()})
		}},
		"TakeBackAddress": {
			again: racePromised,
			ready: raceOfMember(func(c *Company, bob *Device) proto.Message {
				bob.Enter(c)
				return &pb.TakeBackAddressRequest{TenantId: c.ID, Address: "bob@acme.example", ClientRequestId: randomHex(16)}
			}),
			other: func(m proto.Message) { m.(*pb.TakeBackAddressRequest).Address = "carol@acme.example" },
		},
		"KeepAddress": {again: racePromised, ready: func(w *World) raceSend {
			c := raceAcme(w)
			return raceIn(c, &pb.KeepAddressRequest{TenantId: c.ID, Address: "support@acme.example", Note: "The help desk reads it."})
		}},
		"FreeAddress": {ready: attackFrees},
		"SetDomainMailboxes": {again: racePromised, ready: func(w *World) raceSend {
			c := raceAcme(w)
			return raceIn(c, &pb.SetDomainMailboxesRequest{
				TenantId: c.ID, DomainId: connectionDomain(c.Admin(), "acme.example"), MailboxesHere: true,
			})
		}},
		"GiveAddress": {again: racePromised, ready: func(w *World) raceSend {
			c := raceAcme(w)
			eve := raceEve(c)
			return raceIn(c, &pb.GiveAddressRequest{TenantId: c.ID, UserId: eve.Person.ID, Address: "eve@acme.example"})
		}},
		"ReleaseAccount": {again: racePromised, differs: []string{"sessions_ended"}, ready: func(w *World) raceSend {
			c := raceAcme(w)
			bob := w.Person("bob@acme.example", "bob@example.net")
			d := kindsJoins(c, bob)
			w.Pass(time.Minute)
			own := d.Add(bob.Code("bob@example.net")).GetId()
			w.Pass(time.Minute)
			attackedAsksRelease(d, bob.Code("bob@example.net"), own)
			return raceIn(c, &pb.ReleaseAccountRequest{TenantId: c.ID, UserId: bob.ID, IdentifierId: own})
		}},
		"SetTenantRule": {again: racePromised, ready: func(w *World) raceSend {
			c := raceAcme(w)
			admin := c.Admin()
			longer := func(r *pb.TenantRule) { r.PasswordMinLength = 16 }
			return raceIn(c, admin.changing(admin.rule(), []Change{longer}))
		}},
		"RemoveAttachedLogin": {again: racePromised, needs: attackedMayMakeAccounts(), ready: func(w *World) raceSend {
			c := raceAcme(w)
			c.Admin().SetRule(func(r *pb.TenantRule) { r.AttachedPhonesAllowed = true })
			made := kindsMakes(c, "carol")
			d := made.Device("Laptop")
			kindsSetsUp(d, kindsSetUp(made.token, "", racePassword(w)))
			made.NowReads("+15550123456")
			attached := d.Add(made.Code("+15550123456"))
			return raceIn(c, &pb.RemoveAttachedLoginRequest{
				TenantId: c.ID, UserId: made.Person.ID, AttachedLoginId: attached.GetId(),
			})
		}},
		"SetSignInConnection": {
			again: racePromised,
			ready: func(w *World) raceSend {
				c := raceAcme(w)
				saving := connectionSaving(c.signIn(false), connectionDomain(c.Admin(), "acme.example"))
				saving.ClientRequestId = randomHex(16)
				return raceIn(c, saving)
			},
			other: func(m proto.Message) { m.(*pb.SetSignInConnectionRequest).Connection.Name = "Another sign-in" },
		},
		"RemoveSignInConnection": {ready: func(w *World) raceSend {
			c := raceAcme(w)
			admin := c.Admin()
			draft := Do(w, admin.SetSignInConnection, connectionSaving(c.signIn(false), connectionDomain(admin, "acme.example")))
			return raceIn(c, &pb.RemoveSignInConnectionRequest{TenantId: c.ID, ConnectionId: draft.GetConnection().GetId()})
		}},
		"RotateDirectoryToken": {again: raceAnew, ready: func(w *World) raceSend {
			c := raceAcme(w)
			return raceIn(c, &pb.RotateDirectoryTokenRequest{TenantId: c.ID})
		}},
		"RevokeDirectoryToken": {ready: func(w *World) raceSend {
			c := raceAcme(w)
			c.Admin().ConnectDirectory(Okta)
			return raceIn(c, &pb.RevokeDirectoryTokenRequest{TenantId: c.ID})
		}},
		"SetDirectory": {ready: func(w *World) raceSend {
			c := raceAcme(w)
			c.Admin().ConnectDirectory(Okta)
			return raceIn(c, &pb.SetDirectoryRequest{TenantId: c.ID, HoldAbove: proto.Int32(30)})
		}},
		"SetTenantLook": {ready: func(w *World) raceSend {
			c := raceAcme(w)
			return raceIn(c, &pb.SetTenantLookRequest{TenantId: c.ID, Look: &pb.TenantLook{Help: "Ask Dana", Language: "de"}})
		}},
		"SetTenantApp": {
			again: racePromised, differs: []string{"client_secret"},
			ready: func(w *World) raceSend {
				c := raceAcme(w)
				_, settings := c.Admin().newApp("Wiki", pb.AppKind_APP_KIND_OIDC)
				return raceIn(c, &pb.SetTenantAppRequest{
					TenantId: c.ID, Type: pb.OIDCClientType_OIDC_CLIENT_TYPE_CONFIDENTIAL, Settings: settings,
					ClientRequestId: randomHex(16),
				})
			},
			other: func(m proto.Message) { m.(*pb.SetTenantAppRequest).Settings.Name = "Board" },
		},
		"RemoveTenantApp": {again: racePromised, ready: raceOfApp(func(c *Company, a *App) proto.Message {
			return &pb.RemoveTenantAppRequest{TenantId: c.ID, ClientId: a.Client.GetClientId(), Reason: "Nobody uses it."}
		})},
	}
}
