package ways

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/emailaddr"
)

// emailCode proves an address by a code mailed to it, or by the link the same mail carries.
type emailCode struct{ s *Service }

func (emailCode) Way() string { return identity.WayEmailCode }

// codeKinds are the messages a code goes out in, by what the code will do.
type codeKinds struct{ signIn, add, merge string }

var (
	byMail = codeKinds{signIn: "sign_in_code", add: "add_address_code", merge: "merge_code"}
	byText = codeKinds{signIn: "sign_in_code_text", add: "add_phone_code_text", merge: "merge_code_text"}
)

// Ask mails a code, and a link beside it where the app named an address to come back to or the link opens an older
// page. The mail says what the code is for: signing in, adding the address to an account, or merging the account that
// has it into another.
//
// The link is safe to be in a mail because it opens nothing alone. The page it leads to hands its secret to the app
// that asked, and only that app has the id of the proof. A project without a page to lead to sends the code alone.
//
// Neither secret is kept, logged or answered: the attempt gets their digests. The caller deletes the attempt when the
// mail did not go, so nobody waits for it.
func (w emailCode) Ask(ctx context.Context, a identity.ProofAttempt, st identity.Start) (identity.Asked, error) {
	n, keeps, err := w.s.named(ctx, a, st)
	if err != nil {
		return identity.Asked{}, err
	}
	then, err := w.s.mailed(ctx, st, n)
	if err != nil {
		return identity.Asked{}, err
	}
	kind, err := w.s.purpose(ctx, a, n)
	if err != nil {
		return identity.Asked{}, err
	}
	fields, err := w.s.codeFields(ctx, a, kind)
	if err != nil {
		return identity.Asked{}, err
	}
	tenant, err := w.s.shownTenant(ctx, st, n)
	if err != nil {
		return identity.Asked{}, err
	}
	code, err := newCode()
	if err != nil {
		return identity.Asked{}, err
	}

	project := identity.ProjectOf(ctx)
	challenge := challengeFor(keeps)
	secret := map[string]string{"code": code}
	if (st.RedirectURI != "" || st.Page != "") && project.Look.LinkBase != "" {
		link, err := newSecret()
		if err != nil {
			return identity.Asked{}, err
		}
		challenge.Link = w.s.digest(ofLink, a.ID, link)
		secret["link"] = link
		if st.RedirectURI != "" {
			fields["redirect"] = st.RedirectURI
		}
		if st.Page != "" {
			fields["page"] = st.Page
		}
	}
	a.SecretSHA256 = w.s.digest(ofCode, a.ID, code)
	if a.Challenge, err = keep(challenge); err != nil {
		return identity.Asked{}, fmt.Errorf("keeping what a code must match: %w", err)
	}

	// UserID is left out: whoever reads the mail may be somebody else than the account's holder.
	about := identity.Told{ProjectID: project.ID, TenantID: tenant, Typed: mailbox(n), Language: st.Language, Fields: fields}
	if err := w.s.sendCode(ctx, a, kind, about, secret); err != nil {
		return identity.Asked{}, err
	}
	return identity.Asked{Attempt: a, Sent: &then}, nil
}

// Check takes the code, or the secret of the link, whichever came. It names no account: a mailbox proves an address, and
// whose account that is is somebody else's question.
func (w emailCode) Check(_ context.Context, a identity.ProofAttempt, answer identity.Answer) (identity.Proven, error) {
	ch, err := kept[codeChallenge](a)
	if err != nil {
		return identity.Proven{}, err
	}
	digest, what, secret := a.SecretSHA256, ofCode, readCode(answer.Code)
	if answer.LinkSecret != "" {
		digest, what, secret = ch.Link, ofLink, answer.LinkSecret
	}
	if !w.s.matches(digest, what, a.ID, secret) {
		return identity.Proven{}, refuse(refusal.CodeWrong)
	}
	return identity.Proven{Way: identity.WayEmailCode, Names: []identity.Name{ch.provedBy(identity.KindEmail, a)}}, nil
}

// named is the name a code is for, twice: send is the name in full, to send the code and to ask about its holder, and
// keeps is as much of it as the attempt may have, in a project that keeps no such addresses. An attempt that was begun
// for another name than the one its code would go to is a fault.
func (s *Service) named(ctx context.Context, a identity.ProofAttempt, st identity.Start) (send, keeps identity.Name, err error) {
	send, err = s.Names.Typed(ctx, a.Kind, st.Address)
	if err != nil {
		return identity.Name{}, identity.Name{}, err
	}
	forms, err := s.Names.Kept(ctx, send)
	if err != nil {
		return identity.Name{}, identity.Name{}, fmt.Errorf("reading what the project keeps of a name: %w", err)
	}
	if len(forms) == 0 || forms[0].Value != a.Value {
		return identity.Name{}, identity.Name{}, errors.New("proof " + a.ID + " was begun for another name than its code would go to")
	}
	keeps = identity.Name{
		Kind: a.Kind, Value: a.Value, Address: forms[0].Address, Domain: send.Domain,
		KeyVersion: forms[0].KeyVersion, Before: forms[0].Before,
	}
	return send, keeps, nil
}

// mailed is what the answer to a mailed code says, after everything that can be refused without a word about an
// account. Would and Ask both begin with it.
//
// The page behind the link sends the browser to st.RedirectURI with the link's secret, so an address the project did not
// name would be handed half of somebody's sign-in.
func (s *Service) mailed(ctx context.Context, st identity.Start, n identity.Name) (identity.CodeSent, error) {
	if st.RedirectURI != "" {
		allowed, err := s.Returns.Allows(ctx, st.RedirectURI)
		if err != nil {
			return identity.CodeSent{}, fmt.Errorf("reading where the project lets a sign-in come back to: %w", err)
		}
		if !allowed {
			return identity.CodeSent{}, identity.Refuse(connect.CodeInvalidArgument, refusal.ReturnNotAllowed,
				"The address to come back to is not one of this product's.")
		}
	}
	from, _, err := s.Mail.InUse(ctx)
	if err != nil {
		return identity.CodeSent{}, fmt.Errorf("reading the address the project's mail leaves under: %w", err)
	}
	if from == "" {
		return identity.CodeSent{}, identity.Refuse(connect.CodeUnavailable, refusal.WayUnavailable,
			"This product sends no mail just now.")
	}
	return sent(st, n, from, identity.CallerOf(ctx).SID != ""), nil
}

// mailbox is where a code for an address is sent, so that whoever reads it does hold the address the code proves.
//
// Nearly every mail host brings alice+news@ to alice@, and an account is held by alice@. A host that does not could
// give the tagged address to somebody else, and a code sent there would prove an address they do not have. So a tag is
// left out, except where the mail host is known to ignore it.
func mailbox(n identity.Name) string {
	if sameMailbox(n.Address) {
		return n.Address
	}
	return emailaddr.Canonicalize(n.Address)
}

// sameMailbox says whether an address and its folded form are one mailbox at every mail host, so that proving the one
// proves the other.
func sameMailbox(address string) bool {
	if _, usable := emailaddr.Mailbox(address); !usable {
		return false
	}
	at := strings.LastIndexByte(address, '@')
	return !strings.Contains(address[:at], "+") || emailaddr.CanonicalizeDomain(address[at+1:]) == "gmail.com"
}

// purpose picks the message a code goes out in. A code never goes out without saying what it will do, and which one it
// is stays between the mail and its reader: the app that asked is not told, as it would learn whether somebody has the
// address.
//
// A name that was only claimed is nobody's yet, whoever claimed it: its reader may be a stranger, and learns that the
// code would give it to an account.
func (s *Service) purpose(ctx context.Context, a identity.ProofAttempt, n identity.Name) (string, error) {
	kinds := byMail
	if n.Kind == identity.KindPhone {
		kinds = byText
	}
	if a.Use != identity.ProofOneCall {
		return kinds.signIn, nil
	}

	holder, err := s.Accounts.Holder(ctx, n)
	if err != nil {
		return "", fmt.Errorf("reading who holds a name: %w", err)
	}
	switch {
	case holder == nil, holder.State == identity.IdentifierUnproved:
		return kinds.add, nil
	case holder.UserID == identity.CallerOf(ctx).UserID:
		return kinds.signIn, nil
	default:
		return kinds.merge, nil
	}
}

// shownAccount is how a code's message names the caller's account to whoever reads it: the address, number or username
// this session came in by, half hidden, and the one proved last where it proved several. It is empty where the session
// came in by none, such as by a passkey or by an account at a provider that names no address.
//
// No other address of the account is ever named. A session that came in by a company's address opens that company alone,
// and somebody else may read the company's mail: they would learn an address its holder never gave the company.
func (s *Service) shownAccount(ctx context.Context) (string, error) {
	caller := identity.CallerOf(ctx)
	proved, err := s.proofs.Of(ctx, caller.SID)
	if err != nil {
		return "", fmt.Errorf("reading what a session came in by: %w", err)
	}
	held, err := s.Names.Of(ctx, caller.UserID)
	if err != nil {
		return "", fmt.Errorf("reading what an account is known by: %w", err)
	}
	for _, p := range slices.Backward(proved) {
		at := slices.IndexFunc(held, func(i identity.Identifier) bool { return i.ID == p.IdentifierID })
		if at < 0 {
			continue // A passkey or a password proves the account itself, and an address may be gone since.
		}
		if shown := shownName(held[at]); shown != "" {
			return shown, nil
		}
	}
	return "", nil
}

// shownName is an identifier half hidden, or empty for one that says nothing: a claimed one, and an account at a
// provider that names no address. Of an address the project keeps only a digest of, its domain is left to show.
func shownName(i identity.Identifier) string {
	switch {
	case i.State == identity.IdentifierUnproved:
		return ""
	case i.Kind == identity.KindPhone, i.Kind == identity.KindUsername:
		return identity.Hidden(i.Kind, i.Value)
	case strings.Contains(i.Address, "@"):
		return identity.Hidden(identity.KindEmail, i.Address)
	case i.Domain != "":
		return "•••@" + i.Domain
	default:
		return ""
	}
}

// shownTenant is the company whose name and mark a code's mail carries: the one asked for, and only where the address
// is on a domain that company verified. Anybody can type any address and name any company, so without the second half
// a stranger could have a company's mark mailed to whomever they like.
func (s *Service) shownTenant(ctx context.Context, st identity.Start, n identity.Name) (string, error) {
	if st.TenantID == "" || n.Domain == "" {
		return "", nil
	}
	c, err := s.Rules.Controller(ctx, n.Domain)
	if err != nil {
		return "", fmt.Errorf("reading which company has a domain: %w", err)
	}
	if c == nil || c.TenantID != st.TenantID {
		return "", nil
	}
	return c.TenantID, nil
}
