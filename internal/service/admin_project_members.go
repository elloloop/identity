package service

import "context"

// WithProjectConsole wires the console whose members the project-member admin
// RPCs appoint, list and remove, and returns the service for chaining. With
// none, the console is not served and those RPCs answer ErrUnimplemented.
func (s *ControlPlaneAdminService) WithProjectConsole(console *ProjectConsoleService) *ControlPlaneAdminService {
	s.console = console
	return s
}

// authorizeProjectMembers admits an operator call on a project's console
// members, as authorize admits any operator call, on a server that serves the
// console. It returns the call's context bound to whoever made it, so the
// records it writes name a platform admin as their actor.
func (s *ControlPlaneAdminService) authorizeProjectMembers(ctx context.Context, caller OperatorCredentials, access operatorAccess) (context.Context, error) {
	op, err := s.authorize(ctx, caller, access)
	if err != nil {
		return nil, err
	}
	if s.console == nil {
		return nil, ErrUnimplemented
	}
	return op.bind(ctx), nil
}

// AdminAppointProjectOwner makes someone the owner of a project they did not
// create, by one of the methods the developer project's console settings
// list (console.owner_admission): an existing developer account at once, an
// invitation mailed to an address, or a claim the first developer account to
// prove an address redeems. A method not listed is ErrOwnerAdmissionDisabled.
func (s *ControlPlaneAdminService) AdminAppointProjectOwner(ctx context.Context, caller OperatorCredentials, req OwnerAppointment) (*OwnerAppointmentResult, error) {
	ctx, err := s.authorizeProjectMembers(ctx, caller, operatorWrite)
	if err != nil {
		return nil, err
	}
	return s.console.appointOwner(ctx, req)
}

// AdminListProjectMembers returns a project's console members and the
// appointments still waiting on a person: invitations not yet accepted,
// expired ones included, and claims nobody has redeemed.
func (s *ControlPlaneAdminService) AdminListProjectMembers(ctx context.Context, caller OperatorCredentials, projectID string) ([]*ProjectMemberAccount, []*OwnerAdmission, error) {
	ctx, err := s.authorizeProjectMembers(ctx, caller, operatorRead)
	if err != nil {
		return nil, nil, err
	}
	return s.console.listMembers(ctx, projectID)
}

// AdminRemoveProjectMember ends a console account's membership of a project
// (userID), or withdraws an appointment still waiting on a person
// (admissionID); exactly one is named. A withdrawn invitation's link stops
// working.
func (s *ControlPlaneAdminService) AdminRemoveProjectMember(ctx context.Context, caller OperatorCredentials, projectID, userID, admissionID string) error {
	ctx, err := s.authorizeProjectMembers(ctx, caller, operatorWrite)
	if err != nil {
		return err
	}
	return s.console.removeMember(ctx, projectID, userID, admissionID)
}
