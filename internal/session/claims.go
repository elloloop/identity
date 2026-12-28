package session

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/jwt"
)

// Token claims are made here and nowhere else for a person's session, from what was read a moment ago. What a token of
// today says keeps its name and its meaning; pkg/jwt/token.go says which claims are written, and only when they say
// something.

// allDuties are the parts of an admin's work in a company. An admin with every one of them is told as one without a
// list, as is an admin nobody gave a list.
var allDuties = []string{identity.DutyPeople, identity.DutyDomains, identity.DutySecurity, identity.DutyNonHuman}

// claimsAt are the claims of a token for one door that a session came in by, or for none.
//
// Child and IsMinor say only that they have to be asked, of an account with a guardian and of one whose date of birth is
// known: sign asks those who know, as neither follows from what is read at a door.
func claimsAt(v store.Visiting, set Settings, pastRule bool) jwt.Claims {
	issuer, audience := scope(set, v.Session.ProjectID)
	claims := jwt.Claims{
		Sub:       v.Account.ID,
		Kind:      identity.UserKindHuman,
		Anonymous: v.Account.IsAnonymous,
		Managed:   v.Account.ManagedByTenantID != "",
		IsMinor:   v.Account.DateOfBirthMs != nil,
		Tenant:    set.DefaultTenantID,
		Project:   v.Session.ProjectID,
		SID:       v.Session.SID,
		Issuer:    issuer,
		Audience:  audience,
	}
	inHold := door.InHold(v.Visitor)
	if inHold {
		// Whoever ends what that address began reads it on every token of the session.
		claims.RecoveryEmailID = lastProof(v).IdentifierID
	}
	proofs, ownOpen := door.CountedOwn(v.Visitor), len(door.New().OwnSpace(v.Visitor)) == 0
	switch {
	case v.Tenant.ID != "":
		claims.Name, claims.AvatarURL, claims.Child = v.Account.Name, v.Account.AvatarURL, v.Account.HasGuardian
		claims.Email = belongsBy(v)
		claims.Tenant, claims.TenantRole = v.Tenant.ID, v.Membership.Role
		claims.TenantDuties = dutiesOf(v.Membership.Role, v.Membership.Duties)
		claims.BreakGlass = pastRule
		claims.Opens = jwt.OpensTenants
		if ownOpen {
			claims.Opens, claims.Role = jwt.OpensAccount, roleSaid(v.Account.Role)
		}
		if !pastRule { // Past the rule it is the person's own two steps that count.
			proofs = door.Counted(v.Visitor)
		}
	case ownOpen:
		claims.Name, claims.AvatarURL, claims.Child = v.Account.Name, v.Account.AvatarURL, v.Account.HasGuardian
		claims.Email = mainAddress(v)
		claims.Opens, claims.Role = jwt.OpensAccount, roleSaid(v.Account.Role)
	default:
		// It says who only by Sub, and beside that what this session itself proved.
		claims.Purpose = jwt.PurposePickTenant
		claims.Email = door.Reads(v.Visitor, identity.User{}).Email
		proofs = stillStand(v)
	}
	if !v.Project.AddressInTokens {
		claims.Email = ""
	}
	claims.EmailVerified = claims.Email != ""
	claims.AMR, claims.AuthTime = amrOf(proofs, inHold), authTimeOf(proofs)
	return claims
}

// roleSaid is the role of an account in the product as a token says it: that of its admins, and of nobody else.
//
// It is said only where the person's own space is open. A product may let its admins in by this claim alone, and
// whoever runs the mail of a company opens that company for one of its people, and nothing that is theirs elsewhere.
func roleSaid(role string) string {
	if role == identity.RoleAdmin {
		return role
	}
	return ""
}

// dutiesOf are the duties a token of a company says: those of an admin who was not given all of them.
func dutiesOf(role string, duties []string) []string {
	missing := func(duty string) bool { return !slices.Contains(duties, duty) }
	if role != identity.RoleAdmin || len(duties) == 0 || !slices.ContainsFunc(allDuties, missing) {
		return nil
	}
	return duties
}

// lastProof is the newest proof of a session that still means something. A session in its hold has one, of the address or
// number for recovery that opened it.
func lastProof(v store.Visiting) identity.SessionProof {
	var last identity.SessionProof
	for _, p := range stillStand(v) {
		if p.ProvedAtMs >= last.ProvedAtMs {
			last = p
		}
	}
	return last
}

// stillStand are the proofs of a session that still mean something, whichever door they would count at.
func stillStand(v store.Visiting) []identity.SessionProof {
	return slices.DeleteFunc(slices.Clone(v.Proofs), func(p identity.SessionProof) bool {
		alone := v.Visitor
		alone.Proofs = []identity.SessionProof{p}
		return !door.Proven(alone)
	})
}

// mainAddress is the account's main address, once it was proved or while the company that has its domain stands for it.
// Any other is left out, so a token never names a mailbox that may be somebody else's.
func mainAddress(v store.Visiting) string {
	for _, i := range v.Identifiers {
		if i.Kind == identity.KindEmail && i.IsMain && i.Stands(v.ControlledBy[i.ID]) {
			return i.Address
		}
	}
	return ""
}

// ClaimsOf are the claims of a token that was verified, as the other areas read them. What says two things at once is
// nobody, and its Kind is empty.
func ClaimsOf(claims *jwt.Claims) identity.Claims {
	// Not ok leaves the kind empty, and no call lets such a caller in.
	kind, _ := claims.Subject()
	read := identity.Claims{
		Role:          claims.Role,
		Kind:          kind,
		Email:         claims.Email,
		EmailVerified: claims.EmailVerified,
		TenantRole:    claims.TenantRole,
		TenantDuties:  claims.TenantDuties,
		BreakGlass:    claims.BreakGlass,
		Opens:         claims.Opens,
		AMR:           claims.AMR,
		AuthTime:      claims.AuthTime,
		Purpose:       claims.Purpose,
	}
	// A token of no company names the project's default tenant, which is nobody's choice. One of a company says a role
	// there.
	if claims.TenantRole != "" {
		read.Tenant = claims.Tenant
	}
	return read
}

// belongsBy is the address somebody belongs to a company by, as its token may say it. It is never another address of the
// account in its place.
func belongsBy(v store.Visiting) string {
	for _, i := range v.Identifiers {
		if i.ID != v.Membership.IdentifierID || i.State != identity.IdentifierActive {
			continue
		}
		switch i.Kind {
		case identity.KindEmail, identity.KindProvider, identity.KindCompany:
			return i.OnMainDomain()
		}
	}
	return ""
}

// scope is the issuer and the audiences every token of a project says.
func scope(set Settings, projectID string) (issuer string, audience []string) {
	if set.Audience != "" {
		audience = append(audience, set.Audience)
	}
	if set.ProjectAudience && projectID != "" && projectID != set.Audience {
		audience = append(audience, projectID)
	}
	return set.Issuer, audience
}

// lifetime is how long a token lasts, in seconds. One for a company ends when the place there does, or when its rule asks
// again.
func lifetime(v store.Visiting, set Settings, pastRule bool) int64 {
	times := v.Project.Times
	seconds, until := times.TenantTokenSeconds, int64(0)
	switch {
	case pastRule:
		seconds, until = times.BreakGlassSeconds, v.Membership.EndsAtMs
	case v.Tenant.ID != "":
		until = door.Until(v.Visitor)
		if v.Account.ManagedByTenantID != "" {
			seconds = times.TenantAccountTokenSeconds
		}
	case v.Account.ManagedByTenantID != "":
		seconds = times.TenantAccountTokenSeconds
	case len(door.New().OwnSpace(v.Visitor)) == 0:
		seconds = set.OwnTokenSeconds
	}
	if until > 0 {
		seconds = min(seconds, (until-v.NowMs)/1000)
	}
	return max(seconds, 1)
}

// amrOrder is the order a token says how somebody signed in: the words of RFC 8176 where it has one.
var amrOrder = []string{
	"pwd", "swk", "user", "otp", "recovery_code", "email", "sms", "federated", "recovery_email", "unvouched", "mfa",
	"credential_enrollment",
}

// amrOf names how somebody signed in. inHold says that the session was opened by an address or number for recovery and
// still waits, so its code is told apart from one to an address they sign in with. No proof is no word.
func amrOf(proofs []identity.SessionProof, inHold bool) []string {
	said := map[string]bool{}
	for _, p := range proofs {
		switch p.Way {
		case identity.WayPassword:
			said["pwd"] = true
		case identity.WayPasskey:
			said["swk"], said["user"] = true, true
		case identity.WayAuthenticator:
			said["otp"] = true
		case identity.WayRecoveryCode:
			said["recovery_code"] = true
		case identity.WayEmailCode, identity.WayPhoneCode:
			said[codeWord(p.Way, inHold)] = true
		case identity.WayProvider, identity.WayCompany:
			said["federated"] = true
		case identity.WayEarlier:
			said["unvouched"] = true
		}
	}
	said["mfa"] = door.Two(proofs)
	said["credential_enrollment"] = inHold && len(proofs) > 0
	var words []string
	for _, word := range amrOrder {
		if said[word] {
			words = append(words, word)
		}
	}
	return words
}

// codeWord is the word for a code that was sent: by mail, by text, or to what only gets an account back.
func codeWord(way string, inHold bool) string {
	switch {
	case inHold:
		return "recovery_email"
	case way == identity.WayEmailCode:
		return "email"
	default:
		return "sms"
	}
}

// authTimeOf is when somebody last proved something that counted, in seconds, or 0. It is rounded down, so a verifier
// never sees a time that has not come.
func authTimeOf(proofs []identity.SessionProof) int64 {
	latest := int64(0)
	for _, p := range proofs {
		latest = max(latest, p.ProvedAtMs)
	}
	return latest / 1000
}

// errGone is an account that is not there although its session is.
var errGone = errors.New("the account of a session is not there")

// sign makes the token of these claims. The key may be kept by another service, so a caller that can waits for it
// outside its transaction.
func (s *Service) sign(ctx context.Context, claims jwt.Claims, seconds int64) (string, error) {
	claims, err := s.settled(ctx, claims)
	if err != nil {
		return "", err
	}
	token, err := s.d.Signer.SignAccessToken(ctx, claims, time.Duration(seconds)*time.Second)
	if err != nil {
		return "", fmt.Errorf("signing an access token: %w", err)
	}
	return token, nil
}

// settled asks what claimsAt could not know: whether somebody with a guardian is still in their care, which ends when
// they are of age, and whether somebody whose date of birth is known is a minor today.
func (s *Service) settled(ctx context.Context, claims jwt.Claims) (jwt.Claims, error) {
	if claims.Child {
		managed, err := s.d.Guardians.Managed(ctx, claims.Sub)
		if err != nil {
			return jwt.Claims{}, fmt.Errorf("reading whether an account is in a guardian's care: %w", err)
		}
		claims.Child = managed
	}
	if claims.IsMinor {
		u, err := s.d.People.User(ctx, claims.Sub)
		if err != nil {
			return jwt.Claims{}, fmt.Errorf("reading the account of a session: %w", err)
		}
		if u == nil {
			return jwt.Claims{}, errGone
		}
		if err := s.d.Ages.Fill(ctx, u); err != nil {
			return jwt.Claims{}, fmt.Errorf("reading whether somebody is a minor: %w", err)
		}
		claims.IsMinor = u.IsMinor
	}
	return claims, nil
}
