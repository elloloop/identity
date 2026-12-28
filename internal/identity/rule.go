package identity

// DoorRule is what a company asks of a session before it may enter, as TenantRule keeps it in Members, Guests, Ours
// and Children. Ways are the words of this package. Empty lists take whatever the project allows.
//
// Address is "any": the address somebody belongs by, or any other of theirs that no other company controls. Or it is
// "the_one_they_belong_by", or "on_our_domains": the one they belong by, which must be on a domain of the company's.
//
// Proto: identity.v1.DoorRule
type DoorRule struct {
	Ways                   []string `json:"ways,omitempty"`
	Providers              []string `json:"providers,omitempty"`
	Address                string   `json:"address,omitempty"`
	TwoSteps               bool     `json:"two_steps,omitempty"`
	AgainAfterSeconds      int64    `json:"again_after_seconds,omitempty"`
	IdleSeconds            int64    `json:"idle_seconds,omitempty"`
	VerifiedPhone          bool     `json:"verified_phone,omitempty"`
	PhoneCallingCodes      []string `json:"phone_calling_codes,omitempty"`
	OwnWayToo              bool     `json:"own_way_too,omitempty"`
	TakesOtherTenantsSteps bool     `json:"takes_other_tenants_steps,omitempty"`
	TakesStepsOfTenantIDs  []string `json:"takes_steps_of_tenant_ids,omitempty"`
	Networks               []string `json:"networks,omitempty"`
}

// The words of DoorRule.Address, of TenantRule.GuestsElsewhere and of NonHumanRule.MayAdd.
const (
	AddressAny              = "any"
	AddressTheOneTheyBelong = "the_one_they_belong_by"
	AddressOnOurDomains     = "on_our_domains"
	GuestsElsewhereAnywhere = "anywhere"
	GuestsElsewhereNamed    = "named"
	GuestsElsewhereNowhere  = "nowhere"
	NonHumanAddNobody       = "nobody"
	NonHumanAddOwnersAdmins = "owners_and_admins"
	NonHumanAddMembers      = "members"
)

// NonHumanRule is what a company asks of non-human identities, as TenantRule keeps it in NonHuman. MayAdd is
// "nobody", "owners_and_admins" or "members": who may bring in one of their own.
//
// Proto: identity.v1.NonHumanRule
type NonHumanRule struct {
	MayAdd             string   `json:"may_add,omitempty"`
	MaxKeyAgeSeconds   int64    `json:"max_key_age_seconds,omitempty"`
	Networks           []string `json:"networks,omitempty"`
	OwnerWithinSeconds int64    `json:"owner_within_seconds,omitempty"`
}

// GroupRule is the rule for whoever is in one of a company's groups. TenantRule keeps a list of them in Groups, and the
// first whose group somebody is in holds for them.
//
// Proto: identity.v1.GroupRule
type GroupRule struct {
	GroupID string   `json:"group_id"`
	Rule    DoorRule `json:"rule"`
}
