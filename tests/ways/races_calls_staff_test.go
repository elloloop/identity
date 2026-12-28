//go:build e2e

package ways

import (
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
)

// raceOfStaff is a call that only the host's staff make, about a product.
func raceOfStaff(req func(w *World, project string) proto.Message) func(w *World) raceSend {
	return func(w *World) raceSend { return raceByStaff(w, req(w, w.Product.ID)) }
}

// raceProviderSet is a sign-in provider that a product has a client of its own at.
func raceProviderSet(w *World, project string) *pb.AdminSetProjectOAuthProviderRequest {
	secret := randomHex(16)
	w.secret("the secret of a product's client", secret)
	return &pb.AdminSetProjectOAuthProviderRequest{ProjectId: project, Config: &pb.ProjectOAuthProviderConfig{
		Provider: "google", ClientId: "harbour.apps.example", ClientSecret: secret,
	}}
}

// raceProviderHost is the client a product has at that provider for one address it is called back at.
func raceProviderHost(w *World, project string) *pb.AdminSetProjectOAuthHostClientRequest {
	w.T.Helper()
	Do(w, w.Staffed().AdminSetProjectOAuthProvider, raceProviderSet(w, project))
	secret := randomHex(16)
	w.secret("the secret of a product's client", secret)
	return &pb.AdminSetProjectOAuthHostClientRequest{ProjectId: project, Client: &pb.ProjectOAuthHostClient{
		Provider: "google", CallbackHost: "auth.harbour.example", ClientId: "auth.harbour.example", ClientSecret: secret,
	}}
}

// raceHelper is a non-human identity of the staff's project.
func raceHelper(w *World) string {
	w.T.Helper()
	made := Do(w, w.Staffed().CreateNonHumanIdentity, &pb.CreateNonHumanIdentityRequest{Name: "Upkeep", ClientRequestId: randomHex(16)})
	return made.GetNonHumanIdentity().GetId()
}

// raceStaffCalls are the calls that only the host's staff make.
func raceStaffCalls() map[string]raceCall {
	return map[string]raceCall{
		"AdminCreateProject": {ready: raceOfStaff(func(_ *World, _ string) proto.Message {
			return &pb.AdminCreateProjectRequest{Name: "Meadow", StorageScopeId: "meadow"}
		})},
		"AdminCreateProjectCredential": {again: raceAnew, ready: raceOfStaff(func(_ *World, project string) proto.Message {
			return &pb.AdminCreateProjectCredentialRequest{ProjectId: project, Kind: "publishable"}
		})},
		"AdminRevokeProjectCredential": {again: racePromised, ready: raceOfStaff(func(w *World, project string) proto.Message {
			made := w.Product.credential("directory_reader")
			return &pb.AdminRevokeProjectCredentialRequest{ProjectId: project, CredentialId: made.GetCredentialId()}
		})},
		"AdminAddProjectAuthDomain": {ready: raceOfStaff(func(_ *World, project string) proto.Message {
			return &pb.AdminAddProjectAuthDomainRequest{ProjectId: project, Hostname: "login.harbour.example"}
		})},
		"AdminClaimNativeProduct": {again: racePromised, ready: raceOfStaff(func(_ *World, project string) proto.Message {
			return &pb.AdminClaimNativeProductRequest{ProjectId: project, Product: "files"}
		})},
		"AdminReleaseNativeProduct": {ready: raceOfStaff(func(w *World, project string) proto.Message {
			Do(w, w.Staffed().AdminClaimNativeProduct, &pb.AdminClaimNativeProductRequest{ProjectId: project, Product: "files"})
			return &pb.AdminReleaseNativeProductRequest{ProjectId: project, Product: "files"}
		})},
		// The certificate of the key before is still published when the second comes, and no longer a day later.
		"AdminRotateProjectSAMLKey": {tomorrow: true, ready: raceOfStaff(func(w *World, project string) proto.Message {
			rotate := &pb.AdminRotateProjectSAMLKeyRequest{ProjectId: project}
			Do(w, w.Staffed().AdminRotateProjectSAMLKey, rotate) // The first key takes nobody's place, and nothing runs after it.
			return rotate
		})},
		"UpsertProjectConfig": {ready: raceOfStaff(func(w *World, project string) proto.Message {
			now := Do(w, w.Staffed().GetProjectConfig, &pb.GetProjectConfigRequest{ProjectId: project})
			tree, err := withValues(now.GetConfigJson(), Setting{"ways.merge_accounts", true})
			if err != nil {
				w.T.Fatalf("changing a setting: %v", err)
			}
			version := now.GetVersion()
			return &pb.UpsertProjectConfigRequest{ProjectId: project, ConfigJson: w.asJSON(tree), ExpectedVersion: &version}
		})},
		"AdminAppointProjectOwner": {ready: raceOfStaff(func(w *World, project string) proto.Message {
			olga := w.hosting().consoles().Person("olga@owners.example").SignUp()
			return &pb.AdminAppointProjectOwnerRequest{ProjectId: project, Method: "existing_account", UserId: olga.Person.ID}
		})},
		"AdminRemoveProjectMember": {ready: raceOfStaff(func(w *World, project string) proto.Message {
			return &pb.AdminRemoveProjectMemberRequest{ProjectId: project, UserId: w.Product.Staff(identity.RoleOwner).Person.ID}
		})},
		"AdminGrantPlatformAdmin": {
			again: racePromised, differs: []string{"granted"},
			ready: raceOfStaff(func(w *World, _ string) proto.Message {
				return &pb.AdminGrantPlatformAdminRequest{UserId: raceHelper(w)}
			}),
		},
		"AdminRevokePlatformAdmin": {differs: []string{"revoked"}, ready: raceOfStaff(func(w *World, _ string) proto.Message {
			helper := raceHelper(w)
			Do(w, w.Staffed().AdminGrantPlatformAdmin, &pb.AdminGrantPlatformAdminRequest{UserId: helper})
			return &pb.AdminRevokePlatformAdminRequest{UserId: helper}
		})},
		"AdminSetProjectOAuthProvider": {ready: raceOfStaff(func(w *World, project string) proto.Message {
			return raceProviderSet(w, project)
		})},
		"AdminDeleteProjectOAuthProvider": {ready: raceOfStaff(func(w *World, project string) proto.Message {
			Do(w, w.Staffed().AdminSetProjectOAuthProvider, raceProviderSet(w, project))
			return &pb.AdminDeleteProjectOAuthProviderRequest{ProjectId: project, Provider: "google"}
		})},
		"AdminSetProjectOAuthHostClient": {ready: raceOfStaff(func(w *World, project string) proto.Message {
			return raceProviderHost(w, project)
		})},
		"AdminDeleteProjectOAuthHostClient": {ready: raceOfStaff(func(w *World, project string) proto.Message {
			Do(w, w.Staffed().AdminSetProjectOAuthHostClient, raceProviderHost(w, project))
			return &pb.AdminDeleteProjectOAuthHostClientRequest{
				ProjectId: project, Provider: "google", CallbackHost: "auth.harbour.example",
			}
		})},
		"AdminSetProjectAssurance": {ready: raceOfStaff(func(_ *World, project string) proto.Message {
			return &pb.AdminSetProjectAssuranceRequest{ProjectId: project, Config: &pb.ProjectAssuranceConfig{
				IosTeamId: "TEAM123456", IosBundleId: "com.example.app",
			}}
		})},
	}
}

// raceOfCompany is a call that the host's staff make about a company.
func raceOfCompany(req func(c *Company) proto.Message) func(w *World) raceSend {
	return func(w *World) raceSend { return raceByStaff(w, req(raceAcme(w))) }
}

// raceStaffCompanyCalls are the calls about a company that the staff make for it.
func raceStaffCompanyCalls() map[string]raceCall {
	const why = "Their owner wrote to us."
	return map[string]raceCall{
		"AdminCreateTenant": {
			again: racePromised,
			ready: raceOfStaff(func(_ *World, project string) proto.Message {
				return &pb.AdminCreateTenantRequest{ProjectId: project, Name: "Beta", ClientRequestId: randomHex(16)}
			}),
			other: func(m proto.Message) { m.(*pb.AdminCreateTenantRequest).Name = "Gamma" },
		},
		"AdminAddTenantAdmin": {again: racePromised, ready: raceOfCompany(func(c *Company) proto.Message {
			return &pb.AdminAddTenantAdminRequest{
				ProjectId: c.w.Product.ID, TenantId: c.ID, UserId: raceDana(c.w).Person.ID, Role: identity.RoleAdmin, Reason: why,
			}
		})},
		"AdminAddTenantMember": {again: racePromised, ready: raceOfCompany(func(c *Company) proto.Message {
			return &pb.AdminAddTenantMemberRequest{
				ProjectId: c.w.Product.ID, TenantId: c.ID, UserId: raceDana(c.w).Person.ID, Reason: why,
			}
		})},
		"AdminSuspendTenant": {again: racePromised, ready: raceOfCompany(func(c *Company) proto.Message {
			return &pb.AdminSuspendTenantRequest{ProjectId: c.w.Product.ID, TenantId: c.ID, Reason: why}
		})},
		"AdminRestoreTenant": {again: racePromised, ready: raceOfCompany(func(c *Company) proto.Message {
			w := c.w
			Do(w, w.Staffed().AdminSuspendTenant, &pb.AdminSuspendTenantRequest{ProjectId: w.Product.ID, TenantId: c.ID, Reason: why})
			return &pb.AdminRestoreTenantRequest{ProjectId: w.Product.ID, TenantId: c.ID, Reason: why}
		})},
		"AdminRecoverTenantOwnership": {again: racePromised, ready: raceOfCompany(func(c *Company) proto.Message {
			w := c.w
			Do(w, w.Product.Staff(identity.RoleAdmin).DeactivateUser, &pb.DeactivateUserRequest{UserId: c.Founder.Person.ID, Reason: why})
			return &pb.AdminRecoverTenantOwnershipRequest{
				ProjectId: w.Product.ID, TenantId: c.ID, UserId: raceDana(w).Person.ID, Reason: why,
			}
		})},
	}
}
