package connect

import (
	"fmt"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/tenant"
)

// The numbers a rule has in the contract, and the word this service keeps for each. UNSPECIFIED has none.
var (
	ruleWays = map[identitypb.Way]string{
		identitypb.Way_WAY_EMAIL_CODE:    identity.WayEmailCode,
		identitypb.Way_WAY_PHONE_CODE:    identity.WayPhoneCode,
		identitypb.Way_WAY_PASSWORD:      identity.WayPassword,
		identitypb.Way_WAY_PASSKEY:       identity.WayPasskey,
		identitypb.Way_WAY_PROVIDER:      identity.WayProvider,
		identitypb.Way_WAY_COMPANY:       identity.WayCompany,
		identitypb.Way_WAY_AUTHENTICATOR: identity.WayAuthenticator,
		identitypb.Way_WAY_RECOVERY_CODE: identity.WayRecoveryCode,
	}
	ruleAddresses = map[identitypb.AddressRule]string{
		identitypb.AddressRule_ADDRESS_RULE_ANY:                    identity.AddressAny,
		identitypb.AddressRule_ADDRESS_RULE_THE_ONE_THEY_BELONG_BY: identity.AddressTheOneTheyBelong,
		identitypb.AddressRule_ADDRESS_RULE_ON_OUR_DOMAINS:         identity.AddressOnOurDomains,
	}
	ruleElsewhere = map[identitypb.GuestsElsewhere]string{
		identitypb.GuestsElsewhere_GUESTS_ELSEWHERE_ANYWHERE: identity.GuestsElsewhereAnywhere,
		identitypb.GuestsElsewhere_GUESTS_ELSEWHERE_NAMED:    identity.GuestsElsewhereNamed,
		identitypb.GuestsElsewhere_GUESTS_ELSEWHERE_NOWHERE:  identity.GuestsElsewhereNowhere,
	}
	ruleMayAdd = map[identitypb.NonHumanAdd]string{
		identitypb.NonHumanAdd_NON_HUMAN_ADD_NOBODY:            identity.NonHumanAddNobody,
		identitypb.NonHumanAdd_NON_HUMAN_ADD_OWNERS_AND_ADMINS: identity.NonHumanAddOwnersAdmins,
		identitypb.NonHumanAdd_NON_HUMAN_ADD_MEMBERS:           identity.NonHumanAddMembers,
	}
	rulePrograms = map[identitypb.ProgramsAllowed]string{
		identitypb.ProgramsAllowed_PROGRAMS_ALLOWED_ANY:    identity.ProgramsAny,
		identitypb.ProgramsAllowed_PROGRAMS_ALLOWED_KNOWN:  identity.ProgramsKnown,
		identitypb.ProgramsAllowed_PROGRAMS_ALLOWED_LISTED: identity.ProgramsListed,
		identitypb.ProgramsAllowed_PROGRAMS_ALLOWED_NOBODY: identity.ProgramsNobody,
	}
)

// noAccountIn are the types of audit lines whose target is no account: it is the company itself, a domain, a
// connection, an app, a group, a program, a service, an invitation, a project or a call. A staff_change has whatever
// was changed, and the line of the change itself, right beside it, says whose account it was.
var noAccountIn = map[string]bool{
	"address_kept":            true,
	"app_changed":             true,
	"app_closed":              true,
	"app_opened":              true,
	"app_refused":             true,
	"call_refused":            true,
	"connection_changed":      true,
	"directory_changed":       true,
	"domain_changed":          true,
	"domain_join_set":         true,
	"group_changed":           true,
	"invitation_reported":     true,
	"look_changed":            true,
	"operator_call":           true,
	"program_decided":         true,
	"program_service_changed": true,
	"rule_changed":            true,
	"rule_tried":              true,
	"staff_change":            true,
	"tenant_created":          true,
	"tenant_restored":         true,
	"tenant_suspended":        true,
	"words_changed":           true,
}

// ofAnApp are the types of audit lines whose target is an app, by its client id.
var ofAnApp = map[string]bool{"app_changed": true, "app_closed": true, "app_opened": true, "app_refused": true}

// numberOf is the number the contract has for a word, and 0, which is UNSPECIFIED, for a word it has none for.
func numberOf[N ~int32](words map[N]string, word string) N {
	for number, kept := range words {
		if kept == word {
			return number
		}
	}
	return 0
}

// ruleUnknown refuses a number in a rule that this service has no word for, by the name of its field.
func ruleUnknown(field string) error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.RuleInvalid, field+" has a value this service does not know")
}

// ruleSavingOf reads what somebody wants a company's rule to be. What the server alone knows of a rule is not read
// from it: its version, when it changed and who changed it. Who comes in past the rule is not read from it either, but
// from the request's own list.
func ruleSavingOf(m *identitypb.SetTenantRuleRequest) (tenant.Saving, error) {
	sent := m.GetRule()
	if sent == nil || sent.GetTenantId() != m.GetTenantId() {
		return tenant.Saving{}, identity.Refuse(connect.CodeInvalidArgument, refusal.TenantRequestInvalid,
			"rule must be the whole rule of the tenant that tenant_id names")
	}
	doors, err := ruleDoorsIn(sent)
	if err != nil {
		return tenant.Saving{}, err
	}
	addressWays, err := waysIn("address_ways", sent.GetAddressWays())
	if err != nil {
		return tenant.Saving{}, err
	}
	// A rule is saved whole, so one that does not say this is refused rather than taken as anywhere.
	elsewhere, known := ruleElsewhere[sent.GetGuestsElsewhere()]
	if !known {
		return tenant.Saving{}, ruleUnknown("guests_elsewhere")
	}
	rule, err := tenant.WithDoors(identity.TenantRule{
		TenantID:                 sent.GetTenantId(),
		GuestsAllowed:            sent.GetGuestsAllowed(),
		GuestsElsewhere:          elsewhere,
		GuestsElsewhereTenantIDs: sent.GetGuestsElsewhereTenantIds(),
		GuestsEndAfterDays:       sent.GetGuestsEndAfterDays(),
		AppPasswordsAllowed:      sent.GetAppPasswordsAllowed(),
		PasswordMinLength:        sent.GetPasswordMinLength(),
		AddressWays:              addressWays,
		AddressProviders:         sent.GetAddressProviders(),
		AttachedPhonesAllowed:    sent.GetAttachedPhonesAllowed(),
		AttachedAddressesAllowed: sent.GetAttachedAddressesAllowed(),
	}, doors)
	if err != nil {
		return tenant.Saving{}, err
	}
	return tenant.Saving{
		TenantID:           m.GetTenantId(),
		Rule:               rule,
		ExpectedVersion:    m.GetExpectedVersion(),
		TryOnly:            m.GetTryOnly(),
		UnlessShutOut:      m.GetUnlessShutOut(),
		BreakGlass:         m.GetBreakGlassUserIds(),
		SetBreakGlass:      m.GetSetBreakGlassUserIds(),
		AdminsMayChange:    m.GetAdminsMayChange(),
		SetAdminsMayChange: m.GetSetAdminsMayChange(),
	}, nil
}

// ruleDoorsIn reads the parts of a rule: its doors, and what it says of non-human identities, of programs and of groups.
// A door left out asks nothing for members and guests. For ours and children it means that there is none, and an empty
// one is a door of its own.
func ruleDoorsIn(sent *identitypb.TenantRule) (doors tenant.Doors, err error) {
	if doors.Members, err = doorIn("members", sent.GetMembers()); err != nil {
		return tenant.Doors{}, err
	}
	if doors.Guests, err = doorIn("guests", sent.GetGuests()); err != nil {
		return tenant.Doors{}, err
	}
	if sent.GetOurs() != nil {
		ours, err := doorIn("ours", sent.GetOurs())
		if err != nil {
			return tenant.Doors{}, err
		}
		doors.Ours = &ours
	}
	if sent.GetChildren() != nil {
		children, err := doorIn("children", sent.GetChildren())
		if err != nil {
			return tenant.Doors{}, err
		}
		doors.Children = &children
	}
	if doors.NonHuman, err = nonHumanIn(sent.GetNonHuman()); err != nil {
		return tenant.Doors{}, err
	}
	if doors.Programs, err = ruleProgramsIn(sent.GetPrograms()); err != nil {
		return tenant.Doors{}, err
	}
	if doors.Groups, err = ruleGroupsIn(sent.GetGroups()); err != nil {
		return tenant.Doors{}, err
	}
	return doors, nil
}

// ruleProto is a company's rule as its admins see it. One that cannot be read is an error, and never a rule that looks
// open.
func ruleProto(rule identity.TenantRule) (*identitypb.TenantRule, error) {
	doors, err := tenant.ReadDoors(rule)
	if err != nil {
		return nil, err
	}
	elsewhere := numberOf(ruleElsewhere, rule.GuestsElsewhere)
	if elsewhere == identitypb.GuestsElsewhere_GUESTS_ELSEWHERE_UNSPECIFIED {
		return nil, fmt.Errorf("reading guests_elsewhere of the rule of company %s: %q is none of its words", rule.TenantID, rule.GuestsElsewhere)
	}
	m := &identitypb.TenantRule{
		TenantId:                 rule.TenantID,
		Members:                  doorOut(doors.Members),
		Guests:                   doorOut(doors.Guests),
		GuestsAllowed:            rule.GuestsAllowed,
		GuestsElsewhere:          elsewhere,
		GuestsElsewhereTenantIds: rule.GuestsElsewhereTenantIDs,
		GuestsEndAfterDays:       rule.GuestsEndAfterDays,
		AppPasswordsAllowed:      rule.AppPasswordsAllowed,
		PasswordMinLength:        rule.PasswordMinLength,
		AddressWays:              waysOut(rule.AddressWays),
		AddressProviders:         rule.AddressProviders,
		NonHuman:                 nonHumanOut(doors.NonHuman),
		BreakGlassUserIds:        rule.BreakGlassUserIDs,
		AttachedPhonesAllowed:    rule.AttachedPhonesAllowed,
		AttachedAddressesAllowed: rule.AttachedAddressesAllowed,
		Version:                  rule.Version,
		UpdatedAt:                msToTimestamp(rule.UpdatedAtMs),
		UpdatedBy:                rule.UpdatedBy,
		Groups:                   ruleGroupsOut(doors.Groups),
	}
	if doors.Ours != nil {
		m.Ours = doorOut(*doors.Ours)
	}
	if doors.Children != nil {
		m.Children = doorOut(*doors.Children)
	}
	if doors.Programs != nil {
		if m.Programs, err = ruleProgramsOut(rule); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// doorIn reads one door of a rule. part is the door's name, for the refusal of a number nobody knows. Whether the
// values make sense together is the Service's to say.
func doorIn(part string, m *identitypb.DoorRule) (identity.DoorRule, error) {
	if m == nil {
		return identity.DoorRule{}, nil
	}
	ways, err := waysIn(part+".ways", m.GetWays())
	if err != nil {
		return identity.DoorRule{}, err
	}
	address := identity.AddressAny
	if m.GetAddress() != identitypb.AddressRule_ADDRESS_RULE_UNSPECIFIED {
		var known bool
		if address, known = ruleAddresses[m.GetAddress()]; !known {
			return identity.DoorRule{}, ruleUnknown(part + ".address")
		}
	}
	return identity.DoorRule{
		Ways:                   ways,
		Providers:              m.GetProviders(),
		Address:                address,
		TwoSteps:               m.GetTwoSteps(),
		AgainAfterSeconds:      m.GetAgainAfterSeconds(),
		IdleSeconds:            m.GetIdleSeconds(),
		VerifiedPhone:          m.GetVerifiedPhone(),
		PhoneCallingCodes:      m.GetPhoneCallingCodes(),
		OwnWayToo:              m.GetOwnWayToo(),
		TakesOtherTenantsSteps: m.GetTakesOtherTenantsSteps(),
		TakesStepsOfTenantIDs:  m.GetTakesStepsOfTenantIds(),
		Networks:               m.GetNetworks(),
	}, nil
}

// doorOut writes one door of a rule. A door with no word for the address takes any, and says so.
func doorOut(d identity.DoorRule) *identitypb.DoorRule {
	address := identitypb.AddressRule_ADDRESS_RULE_ANY
	if d.Address != "" {
		address = numberOf(ruleAddresses, d.Address)
	}
	return &identitypb.DoorRule{
		Ways:                   waysOut(d.Ways),
		Providers:              d.Providers,
		Address:                address,
		TwoSteps:               d.TwoSteps,
		AgainAfterSeconds:      d.AgainAfterSeconds,
		IdleSeconds:            d.IdleSeconds,
		VerifiedPhone:          d.VerifiedPhone,
		PhoneCallingCodes:      d.PhoneCallingCodes,
		OwnWayToo:              d.OwnWayToo,
		TakesOtherTenantsSteps: d.TakesOtherTenantsSteps,
		TakesStepsOfTenantIds:  d.TakesStepsOfTenantIDs,
		Networks:               d.Networks,
	}
}

// nonHumanIn reads what a rule asks of non-human identities. One that does not say who may add them means the owners
// and the admins.
func nonHumanIn(m *identitypb.NonHumanRule) (identity.NonHumanRule, error) {
	mayAdd := identity.NonHumanAddOwnersAdmins
	if m.GetMayAdd() != identitypb.NonHumanAdd_NON_HUMAN_ADD_UNSPECIFIED {
		var known bool
		if mayAdd, known = ruleMayAdd[m.GetMayAdd()]; !known {
			return identity.NonHumanRule{}, ruleUnknown("non_human.may_add")
		}
	}
	return identity.NonHumanRule{
		MayAdd:             mayAdd,
		MaxKeyAgeSeconds:   m.GetMaxKeyAgeSeconds(),
		Networks:           m.GetNetworks(),
		OwnerWithinSeconds: m.GetOwnerWithinSeconds(),
	}, nil
}

// nonHumanOut writes what a rule asks of non-human identities.
func nonHumanOut(n identity.NonHumanRule) *identitypb.NonHumanRule {
	mayAdd := identitypb.NonHumanAdd_NON_HUMAN_ADD_OWNERS_AND_ADMINS
	if n.MayAdd != "" {
		mayAdd = numberOf(ruleMayAdd, n.MayAdd)
	}
	return &identitypb.NonHumanRule{
		MayAdd:             mayAdd,
		MaxKeyAgeSeconds:   n.MaxKeyAgeSeconds,
		Networks:           n.Networks,
		OwnerWithinSeconds: n.OwnerWithinSeconds,
	}
}

// ruleProgramsIn reads what a rule says of programs that act for the company's people. Left out, the company says
// nothing, and what its project says holds. Sent, it is the whole of it, and has to say which programs are allowed.
func ruleProgramsIn(m *identitypb.ProgramRule) (*identity.ProgramRule, error) {
	if m == nil {
		return nil, nil //nolint:nilnil // A company that says nothing is an answer.
	}
	allowed, known := rulePrograms[m.GetAllowed()]
	if !known {
		return nil, ruleUnknown("programs.allowed")
	}
	return &identity.ProgramRule{
		Allowed:             allowed,
		ChangesAllowed:      m.GetChangesAllowed(),
		LongestSeconds:      m.GetLongestSeconds(),
		TokensByHandAllowed: m.GetTokensByHandAllowed(),
		CodesAllowed:        m.GetCodesAllowed(),
		AnyNetwork:          m.GetAnyNetwork(),
		NonHumanAllowed:     m.GetNonHumanAllowed(),
		GuestsAllowed:       m.GetGuestsAllowed(),
		GroupIDs:            m.GetGroupIds(),
	}, nil
}

// ruleProgramsOut writes what a rule says of programs. What the project says for a company that says nothing is not in
// it.
func ruleProgramsOut(rule identity.TenantRule) (*identitypb.ProgramRule, error) {
	says, err := door.Programs(rule, identity.ProjectWays{})
	if err != nil {
		return nil, fmt.Errorf("reading programs of the rule of company %s: %w", rule.TenantID, err)
	}
	return &identitypb.ProgramRule{
		Allowed:             numberOf(rulePrograms, says.Allowed),
		ChangesAllowed:      says.ChangesAllowed,
		LongestSeconds:      says.LongestSeconds,
		TokensByHandAllowed: says.TokensByHandAllowed,
		CodesAllowed:        says.CodesAllowed,
		AnyNetwork:          says.AnyNetwork,
		NonHumanAllowed:     says.NonHumanAllowed,
		GuestsAllowed:       says.GuestsAllowed,
		GroupIds:            says.GroupIDs,
	}, nil
}

// ruleGroupsIn reads the rules of a company's groups, in the order they are asked in. Such a rule holds in place of the
// company's others, so a group without one is refused: it would let its people past them.
func ruleGroupsIn(sent []*identitypb.GroupRule) ([]identity.GroupRule, error) {
	rules := make([]identity.GroupRule, len(sent))
	for i, m := range sent {
		part := door.GroupPart(i)
		if m.GetRule() == nil {
			return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.RuleInvalid, part+" must be there, as every group's is")
		}
		rule, err := doorIn(part, m.GetRule())
		if err != nil {
			return nil, err
		}
		rules[i] = identity.GroupRule{GroupID: m.GetGroupId(), Rule: rule}
	}
	return rules, nil
}

// ruleGroupsOut writes the rules of a company's groups, in the order they are asked in.
func ruleGroupsOut(rules []identity.GroupRule) []*identitypb.GroupRule {
	groups := make([]*identitypb.GroupRule, len(rules))
	for i, group := range rules {
		groups[i] = &identitypb.GroupRule{GroupId: group.GroupID, Rule: doorOut(group.Rule)}
	}
	return groups
}

// wayWord is a way in of the contract as this service keeps it. It is false for a number nobody knows, and for none.
func wayWord(w identitypb.Way) (string, bool) {
	word, known := ruleWays[w]
	return word, known
}

// wayNumber is a way in as the contract has it. A word the contract has no way for is UNSPECIFIED.
func wayNumber(word string) identitypb.Way {
	return numberOf(ruleWays, word)
}

// waysIn reads the ways of one field of a rule. No ways are nil and never an empty list, as a door whose list is empty
// takes nothing.
func waysIn(field string, sent []identitypb.Way) ([]string, error) {
	var words []string
	for _, way := range sent {
		word, known := wayWord(way)
		if !known {
			return nil, ruleUnknown(field)
		}
		words = append(words, word)
	}
	return words, nil
}

// waysOut writes ways in, in the order they are kept in.
func waysOut(words []string) []identitypb.Way {
	ways := make([]identitypb.Way, len(words))
	for i, word := range words {
		ways[i] = wayNumber(word)
	}
	return ways
}

// shutOutProto is the answer to a rule that was tried or saved: the rule, and how many it shuts out. It counts them
// and names nobody.
func shutOutProto(s tenant.Saved) (*identitypb.SetTenantRuleResponse, error) {
	rule, err := ruleProto(s.Rule)
	if err != nil {
		return nil, err
	}
	return &identitypb.SetTenantRuleResponse{
		Rule:                   rule,
		MembersWithoutAWay:     intToProtoInt32(s.ShutOut.Members),
		GuestsWithoutAWay:      intToProtoInt32(s.ShutOut.Guests),
		OthersWithoutAWay:      intToProtoInt32(s.ShutOut.Others),
		OtherTenants:           intToProtoInt32(s.ShutOut.Tenants),
		AddressesUsedElsewhere: intToProtoInt32(s.ShutOut.Used),
		AttachedRemoved:        intToProtoInt32(s.ShutOut.Attached),
		NonHumanWithoutAWay:    intToProtoInt32(s.ShutOut.NonHumans),
		Saved:                  s.Saved,
	}, nil
}

// tenantProto is a company as the product's staff see it.
func tenantProto(t identity.Tenant) *identitypb.Tenant {
	return &identitypb.Tenant{
		Id:            t.ID,
		Name:          t.Name,
		PrimaryDomain: t.PrimaryDomain,
		Status:        t.Status,
		CreatedBy:     t.CreatedBy,
		CreatedAt:     msToTimestamp(t.CreatedAtMs),
		UpdatedAt:     msToTimestamp(t.UpdatedAtMs),
	}
}

// tenantDomainProto is a domain as its company sees it.
func tenantDomainProto(d identity.Domain) *identitypb.Domain {
	return &identitypb.Domain{
		Id:                 d.ID,
		TenantId:           d.TenantID,
		Domain:             d.Domain,
		VerificationMethod: d.VerificationMethod,
		Status:             d.Status,
		VerifiedAt:         msToTimestamp(d.VerifiedAtMs),
		CreatedAt:          msToTimestamp(d.CreatedAtMs),
		UpdatedAt:          msToTimestamp(d.UpdatedAtMs),
		AllowJoin:          d.AllowJoin,
		AliasOfDomainId:    d.AliasOfDomainID,
		MailboxesHere:      d.MailboxesHere,
		MailboxesSaidBy:    d.MailboxesSaidBy,
	}
}

// tenantAddressProto is an address on a company's domain as its admins see it. Somebody who holds one, and neither
// belongs to the company, nor has an account it made, nor asked it to let one go, is no more to it than the address, so
// their id is not said. Nor is it said that another company made an account. A non-human identity whose address the
// company gave is the company's own.
//
// One that the company keeps for nobody is nobody's account.
func tenantAddressProto(a tenant.Address) *identitypb.TenantAddress {
	if a.Kept {
		return &identitypb.TenantAddress{
			Address: a.Address, Since: msToTimestamp(a.AddedAtMs), Also: a.Also, Kept: true, Note: a.Note,
		}
	}
	own := a.MadeByTenant || a.Use == identity.ForName
	m := &identitypb.TenantAddress{
		Address:     a.Address,
		IsMember:    a.Member,
		AccountKind: identitypb.AccountKind_ACCOUNT_KIND_PERSONAL,
		Since:       msToTimestamp(a.AddedAtMs),
		Also:        a.Also,
		FromBefore:  a.FromBefore,
		Offered:     a.State == identity.IdentifierOffered,
		Unproved:    a.ProvedAtMs == 0,
	}
	if own {
		m.AccountKind = identitypb.AccountKind_ACCOUNT_KIND_MANAGED
	}
	if a.Member || own || len(a.Asks) > 0 {
		m.UserId = a.UserID
	}
	for _, ask := range a.Asks {
		m.ReleaseAsks = append(m.ReleaseAsks, &identitypb.ReleaseAsk{
			IdentifierId: ask.IdentifierID,
			Address:      ask.Address,
			AskedAt:      msToTimestamp(ask.AskedAtMs),
		})
	}
	for _, login := range a.Attached {
		m.Attached = append(m.Attached, attachedLoginProto(login))
	}
	return m
}

// tenantAuditProto is one line of a company's audit list. The id of anything but an account is not shown as somebody's.
func tenantAuditProto(l tenant.AuditLine) *identitypb.TenantAuditEvent {
	m := &identitypb.TenantAuditEvent{
		Id:           l.ID,
		Type:         l.EventType,
		ActorUserId:  l.Actor,
		ActorAddress: l.ActorAddress,
		TargetUserId: l.Target,
		Success:      l.Success,
		Reason:       l.Reason,
		IpAddress:    l.IPAddress,
		At:           msToTimestamp(l.OccurredAtMs),
		GivenReason:  l.GivenReason,
		AppName:      l.AppName,
		AppRole:      l.AppRole,
	}
	for _, changed := range l.Changes {
		m.Changes = append(m.Changes, &identitypb.AuditChange{
			Field: changed.Field, Was: string(changed.Was), Now: string(changed.Now),
		})
	}
	if ofAnApp[l.EventType] {
		m.AppClientId = l.Target
	}
	if noAccountIn[l.EventType] {
		m.TargetUserId = ""
	}
	return m
}

// storedGroupProto is a group of a project.
func storedGroupProto(g store.Group) *identitypb.Group {
	return &identitypb.Group{
		Id:          g.ID,
		Name:        g.Name,
		Description: g.Description,
		CreatedAt:   msToTimestamp(g.CreatedAtMs),
		UpdatedAt:   msToTimestamp(g.UpdatedAtMs),
	}
}
