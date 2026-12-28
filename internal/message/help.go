package message

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"connectrpc.com/connect"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/emailaddr"
)

// The limits of asking an admin for help.
const (
	helpWaiting    = 64 // requests that wait to be filed, on one server
	helpAtOnce     = 4  // requests filed at the same time
	helpTakes      = 30 * time.Second
	helpEnds       = 5 * time.Second // for what still waits when the server stops
	helpWindow     = 24 * time.Hour  // what the numbers below are counted over
	helpsPerHuman  = 3               // requests for one address that wait
	addressBytes   = 320             // no address is longer
	userAgentBytes = 512
	reasonBytes    = 1024
	notesBytes     = 2048
	helpPage       = 50
	helpPageMost   = 500
)

// helpAsked is the kind of message that tells a company's admins.
const helpAsked = "help_asked"

// helpSourceLabel keeps the key of sourceKey apart from every other use of the server's secret.
const helpSourceLabel = "identity/managed-help-source/v1"

// helpAsk is one request for help on its way to be filed.
type helpAsk struct {
	ProjectID string
	Email     string
	Reason    string
	Network   string
	UserAgent string
	AtMs      int64
}

// What became of a request for help about an account its company made.
const (
	helpTold      = "told"           // the company's admins are told
	helpAgain     = "duplicate"      // they were told of this account within a day
	helpTenantCap = "tenant_limited" // they were told as often as a day allows
	helpSourceCap = "source_limited" // that network asked as often as a day allows
)

// What identity_help_requests_total counts a request as. Each request is counted once, so they add up to what was asked.
const (
	countFiled   = "filed"
	countTold    = "told"
	countAgain   = "duplicate"
	countTooMany = "too_many"
	countLimited = "limited"
	countDropped = "dropped"
	countFailed  = "failed"
)

// AskHelp takes a request of somebody who cannot sign in. They hear nothing but that it was taken: whether the
// address has an account, whose it is, and whether anybody is told would each say something about its holder. It is
// filed after the answer, so that the time it takes says nothing either.
func (s *Service) AskHelp(ctx context.Context, address, reason string) error {
	address = trimmedTo(strings.ToLower(address), addressBytes)
	if !strings.Contains(address, "@") {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.HelpAddressInvalid, "This is no email address.")
	}
	projectID, caller := identity.ProjectOf(ctx).ID, identity.CallerOf(ctx)
	ask := helpAsk{
		ProjectID: projectID, Email: address, Reason: trimmedTo(reason, reasonBytes),
		Network: caller.Network, UserAgent: cut(caller.UserAgent, userAgentBytes), AtMs: s.now(),
	}
	select {
	case s.asked <- ask:
	default:
		observability.LoggerFor(ctx, s.Log).Error("admin_help_dropped", zap.String("project_id", projectID))
		s.countHelp(ctx, projectID, countDropped)
	}
	return nil
}

// trimmedTo is a text without the spaces at its ends, and at most that many bytes of it.
func trimmedTo(text string, most int) string {
	return strings.TrimSpace(cut(strings.TrimSpace(text), most))
}

func (s *Service) countHelp(ctx context.Context, projectID, outcome string) {
	s.Meters.help.Add(ctx, 1, metric.WithAttributes(attribute.String("project", projectID), attribute.String("outcome", outcome)))
}

// RunHelp files requests for help until ctx ends, and then those that were taken already.
func (s *Service) RunHelp(ctx context.Context) error {
	// Whoever asked was told that the request was taken, so the end of ctx does not end what is being filed.
	filing, stop := context.WithCancel(context.WithoutCancel(ctx))
	defer stop()
	context.AfterFunc(ctx, func() { time.AfterFunc(helpEnds, stop) })

	var filers sync.WaitGroup
	for range helpAtOnce {
		filers.Go(func() {
			for {
				select {
				case ask := <-s.asked:
					s.fileOne(filing, ask)
				case <-ctx.Done():
					s.fileRest(filing)
					return
				}
			}
		})
	}
	filers.Wait()
	return nil
}

// fileRest files what waits and returns when nothing does. Where ctx has ended each of them fails at once, and so has
// its line in the log.
func (s *Service) fileRest(ctx context.Context) {
	for {
		select {
		case ask := <-s.asked:
			s.fileOne(ctx, ask)
		default:
			return
		}
	}
}

// fileOne files one request in its own project, with that project's settings. One that fails is lost, as nobody waits for it; the person may ask
// again.
func (s *Service) fileOne(ctx context.Context, a helpAsk) {
	ctx, cancel := context.WithTimeout(ctx, helpTakes)
	defer cancel()
	log := observability.LoggerFor(ctx, s.Log).With(zap.String("project_id", a.ProjectID))
	defer func() {
		if p := recover(); p != nil {
			log.Error("admin_help_panic", zap.String("panic", scrub(fmt.Sprint(p))), zap.ByteString("stack", debug.Stack()))
			s.countHelp(ctx, a.ProjectID, countFailed)
		}
	}()
	in, err := s.Projects.With(ctx, a.ProjectID)
	if err == nil {
		err = s.fileHelp(in, a)
	}
	if err != nil {
		log.Error("admin_help_failed", zap.Error(err))
		s.countHelp(ctx, a.ProjectID, countFailed)
	}
}

// fileHelp brings one request to whoever can help: the admins of the company that made the account, or, for any other
// address, the list of the project's own admins.
func (s *Service) fileHelp(ctx context.Context, a helpAsk) error {
	userID, tenantID, err := s.madeFor(ctx, a.Email)
	if err != nil {
		return err
	}
	if tenantID != "" {
		taken, err := s.askCompany(ctx, a, tenantID, userID)
		if taken || err != nil {
			return err
		}
	}
	return s.askProject(ctx, a)
}

// madeFor returns the account that somebody asks for help with, and the company that made it. Both are empty where no
// account has the name, and where no company made the one that has it.
//
// A company may have switched the account off: whoever did that is the one to ask.
func (s *Service) madeFor(ctx context.Context, typed string) (userID, tenantID string, err error) {
	names, controllerID, err := s.namesTyped(ctx, typed)
	if err != nil {
		return "", "", err
	}
	for _, name := range names {
		userID, tenantID, err := s.madeWith(ctx, name)
		if err != nil {
			return "", "", err
		}
		// A username is looked for inside the company that was named, and in no other.
		if tenantID != "" && (name.Kind != identity.KindUsername || tenantID == controllerID) {
			return userID, tenantID, nil
		}
	}
	return "", "", nil
}

// madeWith returns the account that has one name, and the company that made it, both empty where there is none.
func (s *Service) madeWith(ctx context.Context, name identity.Name) (userID, tenantID string, err error) {
	holder, err := s.Accounts.Holder(ctx, name)
	var refused *identity.Refusal
	switch {
	case errors.As(err, &refused):
		return "", "", nil // It is no name that an account can have.
	case err != nil:
		return "", "", fmt.Errorf("reading who asks for help: %w", err)
	case holder == nil:
		return "", "", nil
	case holder.State != identity.IdentifierActive && holder.State != identity.IdentifierSuspended:
		return "", "", nil
	}
	tenantID, err = s.Helps.MadeFor(ctx, identity.ProjectOf(ctx).ID, holder.UserID)
	if err != nil {
		return "", "", fmt.Errorf("reading which company made an account: %w", err)
	}
	return holder.UserID, tenantID, nil
}

// namesTyped reads what was typed as the names an account may have it by, and returns the company whose domain it is
// on, or none. A name on another name of a company's domain is the one on its main name. There are no names for what no
// mailbox can be called.
//
// On a company's domain it may be the username the company gave as well as an address. Somebody may have only that one,
// where the company gave them no mailbox or took the address back.
func (s *Service) namesTyped(ctx context.Context, typed string) (names []identity.Name, tenantID string, err error) {
	value, ok := emailaddr.Mailbox(typed)
	if !ok {
		return nil, "", nil
	}
	at := strings.LastIndexByte(value, '@')
	address := identity.Name{Kind: identity.KindEmail, Value: value, Address: typed, Domain: value[at+1:]}
	company, err := s.Rules.Controller(ctx, address.Domain)
	if err != nil {
		return nil, "", fmt.Errorf("reading whose domain a name is on: %w", err)
	}
	if company == nil {
		return []identity.Name{address}, "", nil
	}
	address.Value = value[:at+1] + company.Domain
	// A username is compared as it is written: what a mail system leaves out of an address is part of it.
	written := typed[:strings.LastIndexByte(typed, '@')+1]
	username := identity.Name{
		Kind: identity.KindUsername, Value: written + company.Domain, Address: written + address.Domain, Domain: address.Domain,
	}
	return []identity.Name{address, username}, company.TenantID, nil
}

// askProject keeps a request on the project's own list, unless enough of that address wait there.
func (s *Service) askProject(ctx context.Context, a helpAsk) error {
	projectID := identity.ProjectOf(ctx).ID
	request := store.HelpRequest{
		ID: identity.NewID(), ProjectID: projectID, Email: a.Email, Reason: a.Reason, SourceIP: a.Network,
		UserAgent: a.UserAgent, Status: store.HelpPending, CreatedAtMs: a.AtMs,
	}
	details, err := json.Marshal(map[string]string{"email": a.Email})
	if err != nil {
		return fmt.Errorf("writing the details of an audit line: %w", err)
	}
	var kept bool
	err = s.DB.InTx(ctx, func(ctx context.Context) error {
		kept, err = s.Helps.Add(ctx, request, helpsPerHuman, a.AtMs-helpWindow.Milliseconds())
		if err != nil {
			return fmt.Errorf("keeping a request for help: %w", err)
		}
		if !kept {
			return nil
		}
		err = s.Events.Audit(ctx, identity.AuditEvent{
			EventType: string(audit.EventAdminHelpRequested), Target: request.ID, IPAddress: a.Network, UserAgent: a.UserAgent,
			Success: true, Details: details, OccurredAtMs: a.AtMs,
		})
		if err != nil {
			return fmt.Errorf("writing the audit line of a request for help: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if !kept {
		observability.LoggerFor(ctx, s.Log).Info("admin_help_rate_limited", zap.String("project_id", projectID))
		s.countHelp(ctx, projectID, countTooMany)
		return nil
	}
	s.countHelp(ctx, projectID, countFiled)
	return nil
}

// askCompany tells the admins of the company that made an account that somebody asks for help with it. False says
// that nobody there can be told, and that the project's own admins must get it instead.
func (s *Service) askCompany(ctx context.Context, a helpAsk, tenantID, userID string) (bool, error) {
	projectID := identity.ProjectOf(ctx).ID
	about := identity.Told{ProjectID: projectID, EventID: identity.NewID(), TenantID: tenantID, UserID: userID}
	admins, err := s.helpers(ctx, about)
	if err != nil || admins == 0 {
		return false, err
	}
	limits, err := s.HelpLimits(ctx)
	if err != nil {
		return false, fmt.Errorf("reading how often a company is asked for help: %w", err)
	}

	var outcome string
	err = s.DB.InTx(ctx, func(ctx context.Context) error {
		outcome, err = s.tellCompany(ctx, about, sourceKey(s.Key, a.Network), limits)
		if err != nil {
			return err
		}
		known, err := s.onRecord(ctx, about, outcome)
		if err != nil || known {
			return err
		}
		return s.auditHelp(ctx, a, about, outcome, admins)
	})
	if err != nil {
		return false, err
	}

	line := "managed_account_help_not_sent"
	switch outcome {
	case helpTold:
		line = "managed_account_help_requested"
		s.countHelp(ctx, projectID, countTold)
	case helpAgain:
		s.countHelp(ctx, projectID, countAgain)
	case helpTenantCap, helpSourceCap:
		s.countHelp(ctx, projectID, countLimited)
	}
	observability.LoggerFor(ctx, s.Log).Info(line, zap.String("project_id", projectID), zap.String("tenant_id", tenantID),
		zap.String("user_id", userID), zap.String("outcome", outcome))
	return true, nil
}

// helpers says at how many addresses the admins of a company would be told. None where the project does not want them
// told, or sends no mail.
func (s *Service) helpers(ctx context.Context, about identity.Told) (int, error) {
	kind, err := kindOf(helpAsked)
	if err != nil {
		return 0, err
	}
	if stopped(helpAsked, kind, identity.ProjectOf(ctx).Look) {
		return 0, nil
	}
	route, err := s.Mail.Route(ctx)
	if err != nil {
		return 0, fmt.Errorf("reading whose relay takes the mail: %w", err)
	}
	if route == FromNone {
		return 0, nil
	}
	admins, err := s.whoGets(ctx, helpAsked, kind, about)
	if err != nil {
		return 0, fmt.Errorf("reading who can help: %w", err)
	}
	return len(admins), nil
}

// tellCompany tells a company's admins once a day of one account, and no more often than the limits let it. It runs in
// a transaction, and says what became of the request.
//
// Nothing the asker wrote is in what they are told: anybody may type an address and a reason.
func (s *Service) tellCompany(ctx context.Context, about identity.Told, source string, limits HelpLimits) (string, error) {
	if err := s.Helps.LockTenant(ctx, about.ProjectID, about.TenantID); err != nil {
		return "", fmt.Errorf("waiting for a company's other requests for help: %w", err)
	}
	now := s.now()
	counts, err := s.Helps.CountNotices(ctx, about.ProjectID, about.TenantID, about.UserID, source, now-helpWindow.Milliseconds())
	if err != nil {
		return "", fmt.Errorf("counting a company's requests for help: %w", err)
	}
	outcome := helpOutcome(counts, limits)
	if outcome != helpTold {
		return outcome, nil
	}
	account, err := s.Helps.NameFor(ctx, about.ProjectID, about.TenantID, about.UserID)
	if err != nil {
		return "", fmt.Errorf("reading the name of an account: %w", err)
	}
	if account != "" {
		about.Fields = map[string]string{"account": account}
	}
	err = s.Helps.AddNotice(ctx, store.HelpNotice{
		ID: about.EventID, ProjectID: about.ProjectID, TenantID: about.TenantID, UserID: about.UserID,
		SourceKey: source, CreatedAtMs: now,
	})
	if err != nil {
		return "", fmt.Errorf("keeping that a company was asked for help: %w", err)
	}
	if err := s.Tell(ctx, helpAsked, about); err != nil {
		return "", fmt.Errorf("telling a company that somebody asks for help: %w", err)
	}
	return outcome, nil
}

// onRecord says whether the company's list needs no line of a request. One line a day about an account is enough, so
// that somebody who asks all day cannot bury what else the list says. That the admins were told is always written. It
// runs in the transaction of tellCompany, which holds the company's other requests.
func (s *Service) onRecord(ctx context.Context, about identity.Told, outcome string) (bool, error) {
	switch outcome {
	case helpTold:
		return false, nil
	case helpAgain:
		return true, nil
	}
	known, err := s.Helps.OnRecord(ctx, about.ProjectID, about.TenantID, about.UserID,
		string(audit.EventManagedAccountHelpRequested), s.now()-helpWindow.Milliseconds())
	if err != nil {
		return false, fmt.Errorf("reading whether a request for help is on record: %w", err)
	}
	return known, nil
}

// auditHelp writes what became of a request about an account a company made, on the company's own list. It names no
// network and no browser, as a company's admins may not learn where a stranger sat. The reason is among the details,
// which the company's list does not show.
func (s *Service) auditHelp(ctx context.Context, a helpAsk, about identity.Told, outcome string, admins int) error {
	if outcome != helpTold {
		admins = 0
	}
	details, err := json.Marshal(map[string]any{
		"tenant_id": about.TenantID, "outcome": outcome, "recipients": admins, "reason": a.Reason,
	})
	if err != nil {
		return fmt.Errorf("writing the details of an audit line: %w", err)
	}
	err = s.Events.Audit(ctx, identity.AuditEvent{
		EventType: string(audit.EventManagedAccountHelpRequested), TenantID: about.TenantID, Target: about.UserID,
		Success: outcome == helpTold, Details: details, OccurredAtMs: a.AtMs,
	})
	if err != nil {
		return fmt.Errorf("writing the audit line of a request for help: %w", err)
	}
	return nil
}

// helpOutcome says whether a company's admins are told, by what a day already brought.
func helpOutcome(c store.HelpCounts, limits HelpLimits) string {
	switch {
	case c.Account > 0:
		return helpAgain
	case c.Tenant >= limits.PerTenant:
		return helpTenantCap
	case c.Source >= limits.PerSource:
		return helpSourceCap
	default:
		return helpTold
	}
}

// sourceKey stands for the network a request came from. The address itself is not kept, and cannot be had back
// without the server's secret.
func sourceKey(secret []byte, network string) string {
	key := hmac.New(sha256.New, secret)
	key.Write([]byte(helpSourceLabel))
	digest := hmac.New(sha256.New, key.Sum(nil))
	digest.Write([]byte(oneSource(network)))
	return hex.EncodeToString(digest.Sum(nil))
}

// oneSource is the part of a network address that counts as one asker: an IPv4 address whole, also one written as
// IPv6, and of an IPv6 address its /64, as one host has all of that. What is no address stays as it came.
func oneSource(network string) string {
	address, err := netip.ParseAddr(network)
	if err != nil {
		return network
	}
	address = address.Unmap().WithZone("")
	if address.Is4() {
		return address.String()
	}
	return netip.PrefixFrom(address, 64).Masked().String()
}

// HelpPage is one page of requests for help. Pending is how many wait in all, whatever the page shows.
type HelpPage struct {
	Requests []store.HelpRequest
	Next     string
	Pending  int
}

// ListHelp lists the project's requests for help, newest first.
func (s *Service) ListHelp(ctx context.Context, status, cursor string, limit int) (HelpPage, error) {
	switch status {
	case "", store.HelpPending, store.HelpResolved, store.HelpRejected:
	default:
		return HelpPage{}, identity.Refuse(connect.CodeInvalidArgument, refusal.HelpStatusInvalid, "No request for help has this state.")
	}
	if limit <= 0 {
		limit = helpPage
	}
	limit = min(limit, helpPageMost)
	beforeMs, beforeID, err := readHelpCursor(cursor)
	if err != nil {
		return HelpPage{}, err
	}

	projectID := identity.ProjectOf(ctx).ID
	requests, err := s.Helps.List(ctx, projectID, status, beforeMs, beforeID, limit+1)
	if err != nil {
		return HelpPage{}, fmt.Errorf("listing the requests for help: %w", err)
	}
	page := HelpPage{Requests: requests}
	if len(requests) > limit {
		page.Requests = requests[:limit]
		page.Next = helpCursor(page.Requests[limit-1])
	}
	if page.Pending, err = s.Helps.CountPending(ctx, projectID); err != nil {
		return HelpPage{}, fmt.Errorf("counting the requests for help that wait: %w", err)
	}
	return page, nil
}

// CloseHelp ends a request for help as resolved, or as rejected, with a note for the other admins. The person who
// asked is not told: nothing says that the address is theirs.
func (s *Service) CloseHelp(ctx context.Context, id string, reject bool, notes string) (store.HelpRequest, error) {
	if !storable(id) {
		return store.HelpRequest{}, helpUnknown()
	}
	status := store.HelpResolved
	if reject {
		status = store.HelpRejected
	}
	details, err := json.Marshal(map[string]string{"outcome": status})
	if err != nil {
		return store.HelpRequest{}, fmt.Errorf("writing the details of an audit line: %w", err)
	}
	projectID, notes := identity.ProjectOf(ctx).ID, trimmedTo(notes, notesBytes)

	var closed *store.HelpRequest
	err = s.DB.InTx(ctx, func(ctx context.Context) error {
		closed, err = s.Helps.Close(ctx, projectID, id, status, identity.CallerOf(ctx).By(), notes, s.now())
		if err != nil {
			return fmt.Errorf("closing a request for help: %w", err)
		}
		if closed == nil {
			return s.whyNotClosed(ctx, projectID, id)
		}
		err = s.Events.Audit(ctx, identity.AuditEvent{
			EventType: string(audit.EventAdminHelpResolved), Target: id, Success: true, Details: details,
		})
		if err != nil {
			return fmt.Errorf("writing the audit line of a closed request for help: %w", err)
		}
		return nil
	})
	if err != nil {
		return store.HelpRequest{}, err
	}
	return *closed, nil
}

// whyNotClosed refuses to close a request that does not wait: it was closed already, or the project has none of that
// id.
func (s *Service) whyNotClosed(ctx context.Context, projectID, id string) error {
	request, err := s.Helps.Of(ctx, projectID, id)
	if err != nil {
		return fmt.Errorf("reading a request for help: %w", err)
	}
	if request == nil {
		return helpUnknown()
	}
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.HelpRequestClosed, "The request for help was closed already.")
}

func helpUnknown() error {
	return identity.Refuse(connect.CodeNotFound, refusal.HelpRequestUnknown, "There is no such request for help.")
}

// storable says whether the database takes a text as an argument. It refuses one that is not UTF-8 or has a zero byte.
func storable(text string) bool {
	return utf8.ValidString(text) && !strings.Contains(text, "\x00")
}

// helpCursor names the last request of a page.
func helpCursor(r store.HelpRequest) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(r.CreatedAtMs, 10) + "." + r.ID))
}

// readHelpCursor reads what helpCursor wrote. An empty one is the first page.
func readHelpCursor(cursor string) (beforeMs int64, beforeID string, err error) {
	if cursor == "" {
		return 0, "", nil
	}
	refused := identity.Refuse(connect.CodeInvalidArgument, refusal.HelpCursorInvalid, "The cursor is not one that a list of requests for help gave.")
	written, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return 0, "", refused
	}
	at, id, _ := strings.Cut(string(written), ".")
	beforeMs, err = strconv.ParseInt(at, 10, 64)
	if err != nil || beforeMs < 1 || id == "" || !storable(id) {
		return 0, "", refused
	}
	return beforeMs, id, nil
}

// SweepHelp deletes the notices that no limit counts any more. Requests for help stay: they are the admins' record.
func (s *Service) SweepHelp(ctx context.Context) (int, error) {
	n, err := s.Helps.DeleteNotices(ctx, identity.ProjectOf(ctx).ID, s.now()-helpWindow.Milliseconds())
	if err != nil {
		return 0, fmt.Errorf("deleting the notices of requests for help: %w", err)
	}
	return n, nil
}
