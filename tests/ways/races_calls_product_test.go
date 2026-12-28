//go:build e2e

package ways

import (
	"maps"
	"net/http"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
)

// raceManaged is a call about something of a product that its owner makes on the console, and that the staff have a
// call of their own for, with the same fields.
type raceManaged struct {
	raceCall
	// staffs is the name of the staff's.
	staffs string
	req    func(w *World, p *Product) proto.Message
}

// raceWebClient asks for an app that signs its people in here.
func raceWebClient(p *Product) *pb.CreateProjectOIDCClientRequest {
	p.w.T.Helper()
	_, settings := p.newApp(nil, "Wiki", pb.AppKind_APP_KIND_OIDC, nil)
	return &pb.CreateProjectOIDCClientRequest{
		ProjectId: p.ID, Type: pb.OIDCClientType_OIDC_CLIENT_TYPE_CONFIDENTIAL, Settings: settings,
	}
}

// raceListens asks to be told when somebody joins a company.
func raceListens(p *Product) *pb.CreateProjectWebhookSubscriptionRequest {
	p.w.T.Helper()
	hears := p.w.Outside.Serve("hooks-"+randomHex(4)+".acme.example", http.NotFoundHandler())
	return &pb.CreateProjectWebhookSubscriptionRequest{
		ProjectId: p.ID, Url: hears.URL + "/in", EventTypes: []string{"member.joined"},
	}
}

// raceServes adds a service that takes the product's tokens.
func raceServes(p *Product) *pb.RegisterProjectResourceServerRequest {
	return &pb.RegisterProjectResourceServerRequest{
		ProjectId: p.ID, Resource: "https://files.harbour.example/" + randomHex(4), Settings: &pb.ResourceServerSettings{Name: "Files"},
	}
}

// raceManagedCalls are those calls, by the name of the owner's.
func raceManagedCalls() map[string]raceManaged {
	secrets := []string{"client_secret"}
	return map[string]raceManaged{
		"CreateProjectOIDCClient": {
			raceCall: raceCall{again: raceAnew}, staffs: "AdminCreateOIDCClient",
			req: func(_ *World, p *Product) proto.Message { return raceWebClient(p) },
		},
		"UpdateProjectOIDCClient": {staffs: "AdminUpdateOIDCClient", req: func(w *World, p *Product) proto.Message {
			asks := raceWebClient(p)
			made := Do(w, p.signedInOwner().CreateProjectOIDCClient, asks)
			w.secret("the secret of an app", made.GetClientSecret())
			asks.Settings.Name = "Notes"
			return &pb.UpdateProjectOIDCClientRequest{
				ProjectId: p.ID, ClientId: made.GetClient().GetClientId(), ExpectedRevision: made.GetClient().GetRevision(),
				Settings: asks.GetSettings(),
			}
		}},
		"RotateProjectOIDCClientSecret": {
			raceCall: raceCall{differs: secrets}, staffs: "AdminRotateOIDCClientSecret",
			req: func(w *World, p *Product) proto.Message {
				made := Do(w, p.signedInOwner().CreateProjectOIDCClient, raceWebClient(p))
				w.secret("the secret of an app", made.GetClientSecret())
				return &pb.RotateProjectOIDCClientSecretRequest{
					ProjectId: p.ID, ClientId: made.GetClient().GetClientId(), ExpectedRevision: made.GetClient().GetRevision(),
				}
			},
		},
		"CreateProjectWebhookSubscription": {
			raceCall: raceCall{again: raceAnew}, staffs: "AdminCreateWebhookSubscription",
			req: func(_ *World, p *Product) proto.Message { return raceListens(p) },
		},
		"DeleteProjectWebhookSubscription": {staffs: "AdminDeleteWebhookSubscription", req: func(w *World, p *Product) proto.Message {
			made := Do(w, p.signedInOwner().CreateProjectWebhookSubscription, raceListens(p))
			w.secret("the secret a listener checks with", made.GetSigningSecret())
			return &pb.DeleteProjectWebhookSubscriptionRequest{
				ProjectId: p.ID, SubscriptionId: made.GetSubscription().GetSubscriptionId(),
			}
		}},
		"RotateProjectWebhookSubscriptionSecret": {
			raceCall: raceCall{again: raceAnew}, staffs: "AdminRotateWebhookSubscriptionSecret",
			req: func(w *World, p *Product) proto.Message {
				made := Do(w, p.signedInOwner().CreateProjectWebhookSubscription, raceListens(p))
				w.secret("the secret a listener checks with", made.GetSigningSecret())
				return &pb.RotateProjectWebhookSubscriptionSecretRequest{
					ProjectId: p.ID, SubscriptionId: made.GetSubscription().GetSubscriptionId(),
				}
			},
		},
		"RegisterProjectResourceServer": {
			raceCall: raceCall{differs: []string{"secret"}}, staffs: "AdminRegisterResourceServer",
			req: func(_ *World, p *Product) proto.Message { return raceServes(p) },
		},
		"UpdateProjectResourceServer": {staffs: "AdminUpdateResourceServer", req: func(w *World, p *Product) proto.Message {
			made := Do(w, p.signedInOwner().RegisterProjectResourceServer, raceServes(p))
			w.secret("the secret of a resource server", made.GetSecret())
			return &pb.UpdateProjectResourceServerRequest{
				ProjectId: p.ID, ResourceServerId: made.GetResourceServer().GetResourceServerId(),
				ExpectedRevision: made.GetResourceServer().GetRevision(), Settings: &pb.ResourceServerSettings{Name: "Documents"},
			}
		}},
		"DeleteProjectResourceServer": {staffs: "AdminDeleteResourceServer", req: func(w *World, p *Product) proto.Message {
			made := Do(w, p.signedInOwner().RegisterProjectResourceServer, raceServes(p))
			w.secret("the secret of a resource server", made.GetSecret())
			return &pb.DeleteProjectResourceServerRequest{
				ProjectId: p.ID, ResourceServerId: made.GetResourceServer().GetResourceServerId(),
			}
		}},
		"RotateProjectResourceServerSecret": {
			raceCall: raceCall{again: raceAnew}, staffs: "AdminRotateResourceServerSecret",
			req: func(w *World, p *Product) proto.Message {
				made := Do(w, p.signedInOwner().RegisterProjectResourceServer, raceServes(p))
				w.secret("the secret of a resource server", made.GetSecret())
				return &pb.RotateProjectResourceServerSecretRequest{
					ProjectId: p.ID, ResourceServerId: made.GetResourceServer().GetResourceServerId(),
				}
			},
		},
		"SetProjectSecret": {staffs: "AdminSetProjectSecret", req: func(w *World, p *Product) proto.Message {
			raceConsoleSets(w, Setting{"console.owner_editable_settings", []string{"email_delivery"}})
			// A password is taken once it is said which server it is for, and for whom there.
			p.SetSetting("email_delivery.smtp.host", "smtp.acme.example")
			p.SetSetting("email_delivery.smtp.port", 587)
			p.SetSetting("email_delivery.smtp.username", "postman")
			value := randomHex(16)
			w.secret("a secret of a product's own", value)
			return &pb.SetProjectSecretRequest{ProjectId: p.ID, Name: "email_delivery.smtp.password", Value: value}
		}},
		"RotateProjectSCIMToken": {
			raceCall: raceCall{again: raceAnew}, staffs: "AdminRotateProjectSCIMToken",
			req: func(_ *World, p *Product) proto.Message { return &pb.RotateProjectSCIMTokenRequest{ProjectId: p.ID} },
		},
		"RevokeProjectSCIMToken": {staffs: "AdminRevokeProjectSCIMToken", req: func(w *World, p *Product) proto.Message {
			made := Do(w, p.signedInOwner().RotateProjectSCIMToken, &pb.RotateProjectSCIMTokenRequest{ProjectId: p.ID})
			w.secret("the token of a product's directory", made.GetToken())
			return &pb.RevokeProjectSCIMTokenRequest{ProjectId: p.ID}
		}},
	}
}

// raceSameFor is a request with the same fields under the name of another call.
func raceSameFor(w *World, call string, req proto.Message) proto.Message {
	w.T.Helper()
	written, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(req)
	if err != nil {
		w.T.Fatalf("writing the request of %s: %v", call, err)
	}
	other := raceEmpty(w, call).Interface()
	if err := protojson.Unmarshal(written, other); err != nil {
		w.T.Fatalf("%s does not take what the owner's own call takes: %v", call, err)
	}
	return other
}

// raceProductCalls are the calls that change a product.
func raceProductCalls() map[string]raceCall {
	calls := map[string]raceCall{}
	for name, managed := range raceManagedCalls() {
		byOwner, byStaff := managed.raceCall, managed.raceCall
		byOwner.ready = func(w *World) raceSend { return raceOnConsole(w, managed.req(w, w.Product)) }
		byStaff.ready = func(w *World) raceSend {
			return raceByStaff(w, raceSameFor(w, managed.staffs, managed.req(w, w.Product)))
		}
		calls[name], calls[managed.staffs] = byOwner, byStaff
	}
	maps.Copy(calls, raceConsoleCalls())
	maps.Copy(calls, raceUserCalls())
	maps.Copy(calls, raceStaffCalls())
	maps.Copy(calls, raceStaffCompanyCalls())
	return calls
}

// raceHost adds an address to a product, and publishes the record that shows whose it is.
func raceHost(p *Product, hostname string) {
	p.w.T.Helper()
	added := Do(p.w, p.signedInOwner().AddProjectAuthDomain, &pb.AddProjectAuthDomainRequest{ProjectId: p.ID, Hostname: hostname})
	p.w.DNS.Publish(added.GetTxtName(), added.GetTxtValue())
}

// raceOfHuman is a call on the console about somebody who uses the product.
func raceOfHuman(req func(p *Product, dana *Person) proto.Message) func(w *World) raceSend {
	return func(w *World) raceSend {
		dana := raceDana(w).Person
		return raceOnConsole(w, req(w.Product, dana))
	}
}

// raceConsoleCalls are the calls that only the owner of a product makes, on the console.
func raceConsoleCalls() map[string]raceCall {
	return map[string]raceCall{
		"AddProjectAuthDomain": {ready: func(w *World) raceSend {
			return raceOnConsole(w, &pb.AddProjectAuthDomainRequest{ProjectId: w.Product.ID, Hostname: "login.harbour.example"})
		}},
		"VerifyProjectAuthDomain": {ready: func(w *World) raceSend {
			raceHost(w.Product, "login.harbour.example")
			return raceOnConsole(w, &pb.VerifyProjectAuthDomainRequest{ProjectId: w.Product.ID, Hostname: "login.harbour.example"})
		}},
		"SetPrimaryAuthDomain": {ready: func(w *World) raceSend {
			const hostname = "login.harbour.example"
			raceHost(w.Product, hostname)
			Do(w, w.Product.signedInOwner().VerifyProjectAuthDomain, &pb.VerifyProjectAuthDomainRequest{
				ProjectId: w.Product.ID, Hostname: hostname,
			})
			return raceOnConsole(w, &pb.SetPrimaryAuthDomainRequest{ProjectId: w.Product.ID, Hostname: hostname})
		}},
		"UpdateProjectSettings": {ready: func(w *World) raceSend {
			now := Do(w, w.Product.signedInOwner().GetProjectSettings, &pb.GetProjectSettingsRequest{ProjectId: w.Product.ID})
			tree, err := withValues(now.GetSettingsJson(), Setting{"ways.merge_accounts", true})
			if err != nil {
				w.T.Fatalf("changing a setting: %v", err)
			}
			return raceOnConsole(w, &pb.UpdateProjectSettingsRequest{
				ProjectId: w.Product.ID, SettingsJson: w.asJSON(tree), ExpectedVersion: now.GetVersion(),
			})
		}},
		"CreateProject": {again: raceAnew, ready: func(w *World) raceSend {
			raceConsoleSets(w, Setting{"console.self_service_projects", true})
			return raceOnConsole(w, &pb.CreateProjectRequest{Name: "Meadow"})
		}},
		"SetMessageWords": {ready: func(w *World) raceSend {
			return raceOnConsole(w, &pb.SetMessageWordsRequest{ProjectId: w.Product.ID, Words: &pb.MessageWords{
				Kind: "sign_in_code", Language: "de", Subject: "Ihr Code", Body: "Ihr Code ist {code}.",
			}})
		}},
		"SendTestMessage": {again: raceAnew, ready: func(w *World) raceSend {
			owner := w.Product.signedInOwner()
			return raceOnConsole(w, &pb.SendTestMessageRequest{
				ProjectId: w.Product.ID, Kind: "invitation", Language: "en",
				IdentifierId: owner.Has(owner.Person.Names[0]).GetId(),
			})
		}},
		"InviteProjectUser": {again: raceAnew, ready: func(w *World) raceSend {
			return raceOnConsole(w, &pb.InviteProjectUserRequest{
				ProjectId: w.Product.ID, Email: "dana@example.net", Name: "Dana", Role: identity.RoleMember,
			})
		}},
		"DeactivateProjectUser": {ready: raceOfHuman(func(p *Product, dana *Person) proto.Message {
			return &pb.DeactivateProjectUserRequest{ProjectId: p.ID, UserId: dana.ID, Reason: "They asked for it."}
		})},
		"ReactivateProjectUser": {ready: raceOfHuman(func(p *Product, dana *Person) proto.Message {
			Do(p.w, p.signedInOwner().DeactivateProjectUser, &pb.DeactivateProjectUserRequest{ProjectId: p.ID, UserId: dana.ID})
			return &pb.ReactivateProjectUserRequest{ProjectId: p.ID, UserId: dana.ID}
		})},
		"DeleteProjectUser": {ready: raceOfHuman(func(p *Product, dana *Person) proto.Message {
			raceConsoleSets(p.w, Setting{"console.owner_user_actions", []string{"delete"}})
			return &pb.DeleteProjectUserRequest{ProjectId: p.ID, UserId: dana.ID}
		})},
		"SendProjectUserPasswordReset": {again: raceAnew, ready: raceOfHuman(func(p *Product, dana *Person) proto.Message {
			return &pb.SendProjectUserPasswordResetRequest{ProjectId: p.ID, UserId: dana.ID}
		})},
		"SetProjectUserRole": {ready: raceOfHuman(func(p *Product, dana *Person) proto.Message {
			return &pb.SetProjectUserRoleRequest{ProjectId: p.ID, UserId: dana.ID, Role: identity.RoleAdmin}
		})},
	}
}

// raceByAdmin is a call that somebody makes who has a role in the product, inside the product itself. Dana uses it.
func raceByAdmin(req func(admin, dana *Device) proto.Message) func(w *World) raceSend {
	return func(w *World) raceSend {
		admin, dana := w.Product.Staff(identity.RoleAdmin), raceDana(w)
		return raceFrom(admin, req(admin, dana))
	}
}

// raceGroup is a group of the product's people.
func raceGroup(admin *Device) string {
	admin.w.T.Helper()
	return Do(admin.w, admin.CreateGroup, &pb.CreateGroupRequest{Name: "Crew"}).GetGroup().GetId()
}

// raceUserCalls are the calls about the people of a product and their groups.
func raceUserCalls() map[string]raceCall {
	return map[string]raceCall{
		// It invites whoever has the address, as InviteUser does: they are sent a new link each time.
		"CreateUser": {again: raceAnew, ready: raceByAdmin(func(_, _ *Device) proto.Message {
			return &pb.CreateUserRequest{Email: "erin@example.net", Name: "Erin", Role: identity.RoleMember}
		})},
		"UpdateUser": {ready: raceByAdmin(func(_, dana *Device) proto.Message {
			return &pb.UpdateUserRequest{UserId: dana.Person.ID, Name: "Dana Doe", Role: identity.RoleMember}
		})},
		"DeleteUser": {ready: raceByAdmin(func(_, dana *Device) proto.Message {
			return &pb.DeleteUserRequest{UserId: dana.Person.ID}
		})},
		"InviteUser": {again: raceAnew, ready: raceByAdmin(func(_, _ *Device) proto.Message {
			return &pb.InviteUserRequest{Email: "erin@example.net", Name: "Erin", Role: identity.RoleMember}
		})},
		"DeactivateUser": {ready: raceByAdmin(func(_, dana *Device) proto.Message {
			return &pb.DeactivateUserRequest{UserId: dana.Person.ID, Reason: "They asked for it."}
		})},
		"ReactivateUser": {ready: raceByAdmin(func(admin, dana *Device) proto.Message {
			Do(admin.w, admin.DeactivateUser, &pb.DeactivateUserRequest{UserId: dana.Person.ID})
			return &pb.ReactivateUserRequest{UserId: dana.Person.ID}
		})},
		"ResetUserPassword": {again: raceAnew, ready: raceByAdmin(func(_, dana *Device) proto.Message {
			return &pb.ResetUserPasswordRequest{UserId: dana.Person.ID}
		})},
		"SetUserQuota": {ready: raceByAdmin(func(_, dana *Device) proto.Message {
			return &pb.SetUserQuotaRequest{UserId: dana.Person.ID, QuotaBytes: 1 << 30}
		})},
		"CreateGroup": {ready: raceByAdmin(func(_, _ *Device) proto.Message { return &pb.CreateGroupRequest{Name: "Crew"} })},
		"UpdateGroup": {ready: raceByAdmin(func(admin, _ *Device) proto.Message {
			return &pb.UpdateGroupRequest{GroupId: raceGroup(admin), Name: "Shore crew", Description: "Who stays on land."}
		})},
		"DeleteGroup": {ready: raceByAdmin(func(admin, _ *Device) proto.Message {
			return &pb.DeleteGroupRequest{GroupId: raceGroup(admin)}
		})},
		"AddGroupMember": {ready: raceByAdmin(func(admin, dana *Device) proto.Message {
			return &pb.AddGroupMemberRequest{GroupId: raceGroup(admin), UserId: dana.Person.ID}
		})},
		"RemoveGroupMember": {ready: raceByAdmin(func(admin, dana *Device) proto.Message {
			group := raceGroup(admin)
			Do(admin.w, admin.AddGroupMember, &pb.AddGroupMemberRequest{GroupId: group, UserId: dana.Person.ID})
			return &pb.RemoveGroupMemberRequest{GroupId: group, UserId: dana.Person.ID}
		})},
		"ResolveHelpRequest": {ready: raceByAdmin(func(admin, dana *Device) proto.Message {
			w := admin.w
			Do(w, w.Product.RequestAdminHelp, &pb.RequestAdminHelpRequest{Email: dana.Person.Names[0], Reason: "I lost my phone."})
			w.Settle() // It is written down a moment later, as the answer comes at once whoever asked.
			asked := Do(w, admin.ListHelpRequests, &pb.ListHelpRequestsRequest{}).GetRequests()
			if len(asked) != 1 {
				w.T.Fatalf("one person asked for help, and %d are listed", len(asked))
			}
			return &pb.ResolveHelpRequestRequest{RequestId: asked[0].GetId(), ResolutionNotes: "Called them back."}
		})},
		"ReportDelivery": {again: racePromised, ready: func(w *World) raceSend {
			letter := signInLetter(w, raceDana(w).Person.Names[0])
			return raceAs(w.Post.reporter(w.Product), &pb.ReportDeliveryRequest{
				ProjectId: w.Product.ID, MessageId: letter.ID, Outcome: pb.DeliveryOutcome_DELIVERY_OUTCOME_BOUNCED,
			})
		}},
	}
}
