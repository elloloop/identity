package settings

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"slices"
	"strconv"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/emailaddr"
)

// ErrConflict is the refusal of a write against a version that is no longer the one stored. Whoever sent it reads the
// settings again.
var ErrConflict = identity.Refuse(connect.CodeAborted, refusal.SettingsVersionOld, "These settings were changed by somebody else. Read them again.")

// eventSaved is the type of the audit line of every write.
const eventSaved = "project_settings_updated"

// Saved is a project's configuration as it is stored.
type Saved struct {
	ConfigJSON string
	Version    int64
}

// Save writes a project's whole configuration in place of the one at version was. Every writer of a project's settings
// comes through here, whichever section it changes: the product's owners, the host's staff, and the server's own work.
// It refuses what no project may have, and what would leave a company with a door nobody can come in by.
func (s *Service) Save(ctx context.Context, projectID string, was int64, next string) (Saved, error) {
	return s.save(ctx, projectID, was, next, false)
}

// save is Save. carried marks the write that carries a project's older settings over, which must not stop the server's
// start: its sender is kept as it was, ready or not, and companies it shuts are told and not refused.
func (s *Service) save(ctx context.Context, projectID string, was int64, next string, carried bool) (Saved, error) {
	after, strays, err := parse(next)
	if err != nil {
		return Saved{}, err
	}
	var saved Saved
	// The caller may be at work in another project, as the console is.
	ctx = identity.WithProject(ctx, identity.Project{ID: projectID, Ways: after.Ways, Look: after.Look})
	err = s.db.InTx(ctx, func(ctx context.Context) error {
		saved = Saved{}
		row, err := s.projects.Lock(ctx, projectID)
		if err != nil {
			return fmt.Errorf("locking a project's settings: %w", err)
		}
		before, err := readAt(row, was, next, strays, carried)
		if err != nil {
			return err
		}
		shut, err := s.judge(ctx, projectID, before, after, carried)
		if err != nil {
			return err
		}
		if shut > 0 {
			return shutsOut(shut)
		}
		config, err := s.configOf(row, next, after)
		if err != nil {
			return err
		}
		stored, err := s.projects.Save(ctx, projectID, was, config, s.now())
		if err != nil {
			return fmt.Errorf("storing a project's settings: %w", err)
		}
		if stored == nil {
			return ErrConflict
		}
		saved = Saved{ConfigJSON: stored.ConfigJSON, Version: stored.ConfigVersion}
		store.After(ctx, func(context.Context) { s.forget(projectID) })
		return s.auditSaved(ctx, projectID, before, after)
	})
	if err != nil {
		return Saved{}, err
	}
	return saved, nil
}

// readAt reads the sections of a project a write is about, which must still be at the version the writer read. strays
// are the keys of the write that this server has no setting for.
//
// A project that waits to be carried is written by the carrying alone. Anybody else may only correct it in the words it
// has, so that next waits too: with a section of today it would count as carried, and what it had closed would be open.
func readAt(row *store.ProjectRow, was int64, next string, strays []stray, carried bool) (Sections, error) {
	if row == nil {
		return Sections{}, unknownProject()
	}
	if row.ConfigVersion != was {
		return Sections{}, ErrConflict
	}
	if err := refuseNew(strays, row.ConfigJSON); err != nil {
		return Sections{}, err
	}
	stored, err := sectionsOf(row.ConfigJSON)
	if err == nil && waits(stored) && !carried {
		sent, err := sectionsOf(next)
		if err != nil {
			return Sections{}, err
		}
		if !waits(sent) {
			return Sections{}, &identity.UnreadableSettingsError{ProjectID: row.ID, Err: errWaits}
		}
	}
	return Read(row.ConfigJSON)
}

// configOf is what a write stores: next with both sections written out, and with the address keys of the server's own
// making, whatever next says of them.
//
// The correction of a project that waits to be carried is stored without the two sections, so the next start of the
// server carries what next says in older words.
func (s *Service) configOf(row *store.ProjectRow, next string, after Sections) (string, error) {
	keys, err := s.keep(row.ID, row.ConfigJSON, after)
	if err != nil {
		return "", err
	}
	was, err := sectionsOf(row.ConfigJSON)
	if err != nil {
		return "", err
	}
	now, err := sectionsOf(next)
	if err != nil {
		return "", err
	}
	config := next
	if !waits(was) || !waits(now) {
		if config, err = Write(next, after); err != nil {
			return "", err
		}
	}
	return writeKeys(config, keys)
}

// auditSaved writes the audit line of a write, with the names of the settings that changed and no value. Where none of
// these did there is no line: whoever changes another section writes its own.
func (s *Service) auditSaved(ctx context.Context, projectID string, before, after Sections) error {
	changed, err := changedPaths(before, after)
	if err != nil || len(changed) == 0 {
		return err
	}
	details, err := json.Marshal(map[string][]string{"settings": changed})
	if err != nil {
		return err
	}
	if err := s.events.Audit(ctx, identity.AuditEvent{EventType: eventSaved, Target: projectID, Success: true, Details: details}); err != nil {
		return fmt.Errorf("writing the audit line of a project's settings: %w", err)
	}
	return nil
}

func shutsOut(shut int) error {
	companies := "a company"
	if shut > 1 {
		companies = strconv.Itoa(shut) + " companies"
	}
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.SettingShutsOut, "This would leave "+companies+" that nobody could enter.")
}

// Try says how many companies a write would leave with a door nobody can come in by, and stores nothing. Everything
// else Save would refuse it refuses too, so a try that passes with 0 is a write that passes.
func (s *Service) Try(ctx context.Context, projectID string, was int64, next string) (int, error) {
	after, strays, err := parse(next)
	if err != nil {
		return 0, err
	}
	shut := 0
	ctx = identity.WithProject(ctx, identity.Project{ID: projectID, Ways: after.Ways, Look: after.Look})
	err = s.db.InTx(ctx, func(ctx context.Context) error {
		row, err := s.projects.ByID(ctx, projectID)
		if err != nil {
			return fmt.Errorf("reading a project's settings: %w", err)
		}
		before, err := readAt(row, was, next, strays, false)
		if err != nil {
			return err
		}
		shut, err = s.judge(ctx, projectID, before, after, false)
		return err
	})
	return shut, err
}

// judge holds a change of settings to everything a project may have, and says how many companies it would shut. A
// section that did not change is not judged, so an old setting never stops a change that has nothing to do with it.
func (s *Service) judge(ctx context.Context, projectID string, before, after Sections, carried bool) (shut int, err error) {
	paths, err := changedPaths(before, after)
	if err != nil {
		return 0, err
	}
	changed := func(section string) bool {
		return slices.ContainsFunc(paths, func(path string) bool { return strings.HasPrefix(path, section+".") })
	}
	if changed(sectionLook) {
		if err := s.checkLook(after.Look); err != nil {
			return 0, err
		}
		if sender := after.Look.SenderAddress; sender != "" && sender != before.Look.SenderAddress && !carried {
			if err := s.checkSender(ctx, projectID, sender); err != nil {
				return 0, err
			}
		}
	}
	if carried && changed(sectionWays) {
		return 0, errors.Join(CheckWays(after.Ways), s.checkWithRows(ctx, before.Ways, after.Ways))
	}
	if !changed(sectionWays) {
		return 0, nil
	}
	if err := CheckWays(after.Ways); err != nil {
		return 0, err
	}
	if err := s.checkWithRows(ctx, before.Ways, after.Ways); err != nil {
		return 0, err
	}
	return s.shutOut(ctx, before.Ways, after.Ways)
}

// checkWithRows refuses a change of the ways that what is already stored does not allow.
func (s *Service) checkWithRows(ctx context.Context, before, after identity.ProjectWays) error {
	if after.Companies != before.Companies && after.Companies == companiesNone {
		doors, err := s.projects.Doors(ctx)
		if err != nil {
			return fmt.Errorf("looking for the companies of a project: %w", err)
		}
		if len(doors) > 0 {
			return identity.Refuse(connect.CodeFailedPrecondition, refusal.SettingInUse, "The product has companies.")
		}
	}
	if err := s.changeMailDomains(ctx, before.MailDomains, after.MailDomains); err != nil {
		return err
	}
	if after.AddressesKept == before.AddressesKept {
		return nil
	}
	if after.AddressesKept == keptDigestOfWork && !s.seals.HasKey() {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.ServerKeyMissing, "This server has no key to encrypt secrets with.")
	}
	has, err := s.projects.HasNames(ctx)
	if err != nil {
		return fmt.Errorf("looking for the addresses of a project: %w", err)
	}
	if has { // What was kept whole would stay in the tables, and what was not cannot be read back.
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.SettingInUse, "The product has addresses already, and ways.addresses_kept can only change before the first.")
	}
	return nil
}

// checkSender refuses a sender's address that is more than one address, and one on a domain the project has not proved
// is its own.
func (s *Service) checkSender(ctx context.Context, projectID, address string) error {
	if err := checkOneSender(address); err != nil {
		return err
	}
	hosts, err := s.projects.VerifiedHosts(ctx, projectID)
	if err != nil {
		return fmt.Errorf("reading the domains of a project: %w", err)
	}
	domain := address[strings.LastIndexByte(address, '@')+1:]
	if atOneOf(hosts, strings.ToLower(domain)) {
		return nil
	}
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.SenderDomainNotVerified,
		"look.sender_address is on a domain that is not shown to be the product's own. AddProjectAuthDomain and VerifyProjectAuthDomain show it.")
}

// checkOneSender asks that a sender's address is the address of one mailbox and nothing else. In a list of addresses, or
// behind a line of a mail's head, only the last would be on the domain that is asked about, and the mail would go out
// under all.
func checkOneSender(address string) error {
	parsed, err := mail.ParseAddress(address)
	_, isMailbox := emailaddr.Mailbox(address)
	if err != nil || parsed.Address != address || !isMailbox {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.LookInvalid, "look.sender_address must be one email address, without a name beside it.")
	}
	return nil
}

// keep returns the address keys a write leaves behind: those that are stored, or a first one where the project begins
// to keep digests.
func (s *Service) keep(projectID, stored string, after Sections) (AddressKeys, error) {
	keys, err := readKeys(stored)
	if err != nil || keys.Version > 0 || after.Ways.AddressesKept != keptDigestOfWork {
		return keys, err
	}
	return s.firstKey(projectID)
}

// unknownProject is the refusal for a project that is not there.
func unknownProject() error {
	return identity.Refuse(connect.CodeNotFound, refusal.ProjectUnknown, "There is no such product.")
}
