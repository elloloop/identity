package connect

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/grant"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// programMadeByHand is how a program is known that a person made a token for.
const programMadeByHand = "person"

// programsKnownBy are the ways a program makes itself known.
var programsKnownBy = map[identitypb.ProgramKnownBy]string{
	identitypb.ProgramKnownBy_PROGRAM_KNOWN_BY_ADDRESS:      identity.ProgramByAddress,
	identitypb.ProgramKnownBy_PROGRAM_KNOWN_BY_REGISTRATION: identity.ProgramByRegistration,
	identitypb.ProgramKnownBy_PROGRAM_KNOWN_BY_APP:          identity.ProgramByApp,
	identitypb.ProgramKnownBy_PROGRAM_KNOWN_BY_PERSON:       programMadeByHand,
}

// programWords are the words on a program. Where nothing was said there is none.
var programWords = map[identitypb.ProgramWord]string{
	identitypb.ProgramWord_PROGRAM_WORD_ALLOWED: identity.ProgramAllowed,
	identitypb.ProgramWord_PROGRAM_WORD_REFUSED: identity.ProgramRefused,
	identitypb.ProgramWord_PROGRAM_WORD_VOUCHED: identity.ProgramVouched,
}

// programPlaces are where a service takes programs. The contract says that nothing sent means in both.
var programPlaces = map[identitypb.ProgramPlaces]string{
	identitypb.ProgramPlaces_PROGRAM_PLACES_UNSPECIFIED: identity.PlacesBoth,
	identitypb.ProgramPlaces_PROGRAM_PLACES_OWN_SPACE:   identity.PlacesOwnSpace,
	identitypb.ProgramPlaces_PROGRAM_PLACES_TENANTS:     identity.PlacesTenants,
}

// programStates say whether a program may act in a place.
var programStates = map[grant.State]identitypb.ProgramPlaceState{
	grant.Open:       identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_OPEN,
	grant.MoreProof:  identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_MORE_PROOF,
	grant.AskAdmin:   identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_ASK_ADMIN,
	grant.AskedAdmin: identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_ASKED,
	grant.Refused:    identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_REFUSED,
}

// programOut is a program as the contract writes it.
//
// How it is known is how much of its name is proved, so a way that the contract has no word for is an error. Only a
// program that is gone is known in no way: it is shown by its id, or by the name the staff gave it, and never by a name of
// its own.
func programOut(p grant.ShownProgram) (*identitypb.Program, error) {
	knownBy := numberOf(programsKnownBy, p.KnownBy)
	if programsKnownBy[knownBy] != p.KnownBy {
		return nil, fmt.Errorf("a program is known by %q, and the contract has no word for it", p.KnownBy)
	}
	return &identitypb.Program{
		ClientId: p.ClientID,
		Name:     p.Name,
		KnownBy:  knownBy,
		Host:     p.Host,
		Vouched:  p.Vouched,
		LogoUrl:  p.LogoURL,
		TenantId: p.TenantID,
	}, nil
}

// programServiceOut is a service with its scopes in plain words.
func programServiceOut(s grant.ShownService) *identitypb.ProgramService {
	scopes := make([]*identitypb.ProgramScope, len(s.Scopes))
	for i, scope := range s.Scopes {
		scopes[i] = &identitypb.ProgramScope{Scope: scope.Scope, Label: scope.Label, Changes: scope.Changes}
	}
	return &identitypb.ProgramService{Resource: s.Resource, Name: s.Name, Scopes: scopes}
}

// programActorOut is a non-human identity a program may act as.
func programActorOut(a grant.Actor) *identitypb.ProgramActor {
	return &identitypb.ProgramActor{UserId: a.UserID, Name: a.Name}
}

// programTenants is how the companies with these ids are shown. They are read once for all, and an empty id, which is a
// person's own space, is no company.
func (c programCalls) programTenants(ctx context.Context, tenantIDs []string) (map[string]identity.ShownTenant, error) {
	ids := slices.Compact(slices.Sorted(slices.Values(tenantIDs)))
	if len(ids) > 0 && ids[0] == "" {
		ids = ids[1:]
	}
	if len(ids) == 0 {
		return map[string]identity.ShownTenant{}, nil
	}
	shown, err := c.looks.Shown(ctx, ids...)
	if err != nil {
		return nil, fmt.Errorf("reading the companies where programs act: %w", err)
	}
	return shown, nil
}

// programTenantOut is the company of a place, and nil for a person's own space. One that is gone is its id.
func programTenantOut(tenantID string, shown map[string]identity.ShownTenant) *identitypb.TenantLook {
	if tenantID == "" {
		return nil
	}
	company := shown[tenantID]
	company.TenantID = tenantID
	return tenantLookOut(company)
}

// placeOut is one place where a program may act, for the page. A state that the contract has no word for is said as
// refused, as that opens nothing.
func placeOut(p grant.ShownPlace, shown map[string]identity.ShownTenant, steps []*identitypb.ProofStep) *identitypb.ProgramPlace {
	state, ok := programStates[p.State]
	if !ok {
		state = identitypb.ProgramPlaceState_PROGRAM_PLACE_STATE_REFUSED
	}
	actors := make([]*identitypb.ProgramActor, len(p.Actors))
	for i, a := range p.Actors {
		actors[i] = programActorOut(a)
	}
	return &identitypb.ProgramPlace{
		Tenant:         programTenantOut(p.TenantID, shown),
		State:          state,
		Steps:          steps,
		Scopes:         p.Scopes,
		LongestSeconds: p.LongestSeconds,
		Actors:         actors,
	}
}

// askingOut is a request as the page is shown it. Somebody it is not for is told neither the program, nor its service, nor
// where the answer goes.
func askingOut(a grant.Asking, places []*identitypb.ProgramPlace, look *identitypb.Look) (*identitypb.GetAskingProgramResponse, error) {
	asking := &identitypb.GetAskingProgramResponse{
		RequestId: a.RequestID,
		Revision:  a.Revision,
		Places:    places,
		ByCode:    a.ByCode,
		AskedFrom: a.AskedFrom,
		AskedAt:   optionalTimestamp(a.AskedAtMs),
		ExpiresAt: optionalTimestamp(a.ExpiresAtMs),
		Look:      look,
	}
	if a.Program == nil {
		return asking, nil
	}
	program, err := programOut(*a.Program)
	if err != nil {
		return nil, err
	}
	asking.Program, asking.Service = program, programServiceOut(a.Service)
	asking.AnswerHost, asking.ThisComputer = a.AnswerHost, a.ThisComputer
	return asking, nil
}

// grantsOut is a list of grants, with the companies they are in, which are read once for all.
func (c programCalls) grantsOut(ctx context.Context, grants []grant.ShownGrant) ([]*identitypb.ProgramGrant, error) {
	tenantIDs := make([]string, len(grants))
	for i, g := range grants {
		tenantIDs[i] = g.Grant.TenantID
	}
	shown, err := c.programTenants(ctx, tenantIDs)
	if err != nil {
		return nil, err
	}
	list := make([]*identitypb.ProgramGrant, len(grants))
	for i, g := range grants {
		if list[i], err = grantOut(g, shown); err != nil {
			return nil, err
		}
	}
	return list, nil
}

// grantOut is one grant. shown has its company, where it is in one.
func grantOut(g grant.ShownGrant, shown map[string]identity.ShownTenant) (*identitypb.ProgramGrant, error) {
	program, err := programOut(g.Program)
	if err != nil {
		return nil, err
	}
	given := &identitypb.ProgramGrant{
		GrantId:    g.Grant.ID,
		Program:    program,
		Service:    programServiceOut(g.Service),
		Tenant:     programTenantOut(g.Grant.TenantID, shown),
		MadeAt:     optionalTimestamp(g.Grant.MadeAtMs),
		MadeFrom:   g.Grant.MadeFrom,
		LastUsedAt: optionalTimestamp(g.Grant.LastUsedAtMs),
		EndsAt:     optionalTimestamp(g.Grant.EndsAtMs),
		UserId:     g.Grant.UserID,
	}
	if g.ActsAs != nil {
		given.ActsAs = programActorOut(*g.ActsAs)
	}
	return given, nil
}

// grantEndMs is when somebody wants a grant to end, in milliseconds, and 0 where they named no end. An end in 1970 or
// before is one that was named, and is refused as over.
func grantEndMs(at *timestamppb.Timestamp) int64 {
	if at == nil {
		return 0
	}
	return max(at.AsTime().UnixMilli(), 1)
}

// tenantProgramOut is a program as a company sees it. Where the company said nothing of it, its revision is 0.
func tenantProgramOut(p grant.CompanyProgram) (*identitypb.TenantProgram, error) {
	program, err := programOut(p.Program)
	if err != nil {
		return nil, err
	}
	wishes := make([]*identitypb.ProgramWish, len(p.Asks))
	for i, ask := range p.Asks {
		wishes[i] = &identitypb.ProgramWish{UserId: ask.UserID, Note: ask.Note, AskedAt: optionalTimestamp(ask.AskedAtMs)}
	}
	seen := &identitypb.TenantProgram{
		Program:    program,
		Reach:      reachProto(p.Reach),
		People:     intToProtoInt32(p.People),
		LastUsedAt: optionalTimestamp(p.LastUsedAtMs),
		Wishes:     wishes,
		Waiting:    intToProtoInt32(p.Waiting),
	}
	if p.Said == nil {
		return seen, nil
	}
	if seen.Word, err = programWordOut(p.Said.Word); err != nil {
		return nil, err
	}
	seen.Note, seen.Revision = p.Said.Note, p.Said.Revision
	seen.SetBy, seen.SetAt = p.Said.SetBy, optionalTimestamp(p.Said.SetAtMs)
	return seen, nil
}

// projectProgramOut is a program as the staff of a project see it. Where they said nothing of it, its revision is 0.
func projectProgramOut(p grant.ProjectProgram) (*identitypb.ProjectProgram, error) {
	program, err := programOut(p.Program)
	if err != nil {
		return nil, err
	}
	seen := &identitypb.ProjectProgram{
		Program:     program,
		People:      intToProtoInt32(p.People),
		Tenants:     intToProtoInt32(p.Tenants),
		FirstSeenAt: optionalTimestamp(p.FirstSeenAtMs),
		LastUsedAt:  optionalTimestamp(p.LastUsedAtMs),
		CallsItself: p.CallsItself,
	}
	if p.Said == nil {
		return seen, nil
	}
	if seen.Word, err = programWordOut(p.Said.Word); err != nil {
		return nil, err
	}
	seen.Note, seen.Revision = p.Said.Note, p.Said.Revision
	seen.SetBy, seen.SetAt = p.Said.SetBy, optionalTimestamp(p.Said.SetAtMs)
	return seen, nil
}

// programWordOut is a word on a program as the contract says it. One it has no word for is an error: whoever reads that
// nothing was said would take a refused program for one that the rule lets in.
func programWordOut(word string) (identitypb.ProgramWord, error) {
	number := numberOf(programWords, word)
	if number == identitypb.ProgramWord_PROGRAM_WORD_UNSPECIFIED {
		return number, fmt.Errorf("the word on a program is %q, and the contract has none for it", word)
	}
	return number, nil
}

// programWordIn reads a word on a program, which has to be among may, the ones the caller has. Unspecified takes back what
// was said, and is empty.
func programWordIn(word identitypb.ProgramWord, may ...string) (string, error) {
	if word == identitypb.ProgramWord_PROGRAM_WORD_UNSPECIFIED {
		return "", nil
	}
	said, ok := programWords[word]
	if !ok || !slices.Contains(may, said) {
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.ProgramWordInvalid,
			"word must be "+strings.Join(may, " or ")+", or left out to take back what was said")
	}
	return said, nil
}

// whichOf reads which grants a call names. Not every message can name a person, or all there are. That exactly one thing is
// named is the Service's to check.
func whichOf(req programsNamed) grant.Which {
	which := grant.Which{GrantID: req.GetGrantId(), ClientID: req.GetClientId()}
	if person, ok := req.(interface{ GetUserId() string }); ok {
		which.UserID = person.GetUserId()
	}
	if all, ok := req.(interface{ GetAll() bool }); ok {
		which.All = all.GetAll()
	}
	return which
}

// programsNamed is what the messages that end grants have in common.
type programsNamed interface {
	GetGrantId() string
	GetClientId() string
}

// settingsIn reads what a service says of itself, and nil where nothing was sent. What is good is the Service's to check.
func settingsIn(settings *identitypb.ResourceServerSettings) (*grant.ServiceSettings, error) {
	if settings == nil {
		return nil, nil //nolint:nilnil // That nothing was sent is an answer: a service may say it later.
	}
	places, ok := programPlaces[settings.GetPlaces()]
	if !ok {
		return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.ServiceInvalid,
			"settings.places must be the own space or tenants, or left out for both")
	}
	scopes := make([]identity.ServiceScope, len(settings.GetScopes()))
	for i, scope := range settings.GetScopes() {
		scopes[i] = identity.ServiceScope{
			Scope: scope.GetScope(), Labels: scope.GetLabels(), Changes: scope.GetChanges(), ByDefault: scope.GetByDefault(),
		}
	}
	return &grant.ServiceSettings{Name: settings.GetName(), Scopes: scopes, Places: places, NonHuman: settings.GetNonHuman()}, nil
}

// serverOut is a service as the owners of a project see it. Its secret and the digest of that are no part of it.
//
// What cannot be read is an error. An owner who is shown fewer scopes than there are, and saves what is shown, would take
// the others away from every program.
func serverOut(row identity.ResourceServer) (*identitypb.ResourceServer, error) {
	places := numberOf(programPlaces, row.Places)
	if programPlaces[places] != row.Places {
		return nil, fmt.Errorf("a service takes programs in %q, and the contract has no word for it", row.Places)
	}
	var kept []identity.ServiceScope
	// A service that was only just registered without settings may have none written yet.
	if len(row.Scopes) > 0 {
		if err := json.Unmarshal(row.Scopes, &kept); err != nil {
			return nil, fmt.Errorf("reading the scopes of a service: %w", err)
		}
	}
	scopes := make([]*identitypb.ResourceServerScope, len(kept))
	for i, scope := range kept {
		scopes[i] = &identitypb.ResourceServerScope{
			Scope: scope.Scope, Labels: scope.Labels, Changes: scope.Changes, ByDefault: scope.ByDefault,
		}
	}
	return &identitypb.ResourceServer{
		ResourceServerId: row.ID,
		Resource:         row.Resource,
		CreatedAtMs:      row.CreatedAtMs,
		SecretSetAtMs:    row.SecretSetAtMs,
		Settings:         &identitypb.ResourceServerSettings{Name: row.Name, Scopes: scopes, Places: places, NonHuman: row.NonHuman},
		Revision:         row.Revision,
	}, nil
}
