package settings

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// SecretAddressKey is the name the host's staff ask for a new address key by.
const SecretAddressKey = "address_keys.key"

const addressKeyBytes = 32

// Digests returns the forms a value of a project that keeps digests is found by: under the newest key, and under the
// one from before while there is one. A new value is written in the first form with newest beside it. Every lookup
// asks for all of them, so that a new key never lets two people hold one address.
//
// The keys are read each time and never remembered. A server that knew only the key from before would not find who is
// kept under the new one. Whoever writes a form holds the settings first (Hold), so the keys cannot change before the
// write is committed.
func (s *Service) Digests(ctx context.Context, value string) (forms []string, newest int32, err error) {
	row, err := s.projectRow(ctx)
	if err != nil {
		return nil, 0, err
	}
	stored, err := readKeys(row.ConfigJSON)
	if err != nil {
		return nil, 0, err
	}
	keys, err := s.open(row.ID, stored)
	if err != nil {
		return nil, 0, err
	}
	if len(keys) == 0 {
		return nil, 0, fmt.Errorf("project %s has no key to make a digest with", row.ID)
	}
	for _, key := range keys {
		forms = append(forms, digest(key, value))
	}
	return forms, stored.Version, nil
}

// digest is the keyed digest of a value: HMAC-SHA-256, as base64url without padding. With a key nobody outside has, a
// list of likely addresses does not turn the table back into names. It has 43 characters and no at sign, so it is
// never mistaken for an address.
func digest(key []byte, value string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(value))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// open decrypts the address keys of a project, the newest first. It returns none where the project has none.
func (s *Service) open(projectID string, keys AddressKeys) ([][]byte, error) {
	if keys.Version == 0 {
		return nil, nil
	}
	newest, err := s.openOne(projectID, keys.Version, keys.KeyEnc)
	if err != nil {
		return nil, err
	}
	if keys.BeforeKeyEnc == "" {
		return [][]byte{newest}, nil
	}
	before, err := s.openOne(projectID, keys.Version-1, keys.BeforeKeyEnc)
	if err != nil {
		return nil, err
	}
	return [][]byte{newest, before}, nil
}

func (s *Service) openOne(projectID string, version int32, ciphertext string) ([]byte, error) {
	text, err := s.seals.OpenRecordSecret(projectID, keyBinding(version), ciphertext)
	if err != nil {
		return nil, fmt.Errorf("opening address key %d of project %s: %w", version, projectID, err)
	}
	key, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil || len(key) != addressKeyBytes {
		return nil, fmt.Errorf("address key %d of project %s is not a key", version, projectID)
	}
	return key, nil
}

// firstKey makes a project's first address key.
func (s *Service) firstKey(projectID string) (AddressKeys, error) {
	const version = 1
	key, err := s.sealed(projectID, version)
	if err != nil {
		return AddressKeys{}, err
	}
	return AddressKeys{Version: version, KeyEnc: key, MadeAtMs: s.now()}, nil
}

// sealed makes a new key of random bytes and returns it encrypted for one project and one version.
func (s *Service) sealed(projectID string, version int32) (string, error) {
	if !s.seals.HasKey() {
		return "", identity.Refuse(connect.CodeFailedPrecondition, refusal.ServerKeyMissing, "This server has no key to encrypt secrets with.")
	}
	key := make([]byte, addressKeyBytes)
	_, _ = rand.Read(key) // It never fails: it ends the process when the system has no randomness.
	text, err := s.seals.SealRecordSecret(projectID, keyBinding(version), base64.RawURLEncoding.EncodeToString(key), time.UnixMilli(s.now()))
	if err != nil {
		return "", fmt.Errorf("encrypting address key %d of project %s: %w", version, projectID, err)
	}
	return text, nil
}

// keyBinding names the place a key is encrypted for, so the key of one place opens in no other.
func keyBinding(version int32) string {
	return "address_keys:" + strconv.Itoa(int(version))
}

// NewKey gives a project a new address key, such as when somebody who should not have may have seen the old one. The
// key from before goes on finding addresses for digest_key_days. By then whoever proves theirs again is kept under the
// new one, and the rest are taken back.
//
// What a company keeps for nobody is not proved by anybody, so it is kept under the new key at once.
//
// Whoever is writing an address at this moment holds the project's row shared, so this waits for them.
func (s *Service) NewKey(ctx context.Context, projectID string) error {
	_, err := s.changeKeys(ctx, projectID, func(ctx context.Context, _ identity.ProjectWays, keys AddressKeys) (AddressKeys, error) {
		if keys.Version == 0 {
			return keys, identity.Refuse(connect.CodeFailedPrecondition, refusal.AddressKeyNone, "This product keeps no digests.")
		}
		if keys.BeforeKeyEnc != "" { // With a third key somebody could be found under none.
			return keys, identity.Refuse(connect.CodeFailedPrecondition, refusal.AddressKeyTooSoon, "The key from before is still in use.")
		}
		key, err := s.sealed(projectID, keys.Version+1)
		if err != nil {
			return keys, err
		}
		next := AddressKeys{Version: keys.Version + 1, KeyEnc: key, MadeAtMs: s.now(), BeforeKeyEnc: keys.KeyEnc}
		return next, s.keepUnder(ctx, projectID, next)
	})
	return err
}

// keepUnder keeps the addresses that companies keep for nobody under the newest of some keys.
func (s *Service) keepUnder(ctx context.Context, projectID string, keys AddressKeys) error {
	key, err := s.openOne(projectID, keys.Version, keys.KeyEnc)
	if err != nil {
		return err
	}
	if err := s.kept.Rekey(ctx, keys.Version, func(address string) string { return digest(key, address) }); err != nil {
		return fmt.Errorf("keeping addresses for nobody under a new key: %w", err)
	}
	return nil
}

// KeyMadeAtMs returns when a project's newest address key was made, in milliseconds, or 0 where it has none.
func (s *Service) KeyMadeAtMs(ctx context.Context, projectID string) (int64, error) {
	row, err := s.projectRow(identity.WithProject(ctx, identity.Project{ID: projectID}))
	if err != nil {
		return 0, err
	}
	keys, err := readKeys(row.ConfigJSON)
	return keys.MadeAtMs, err
}

// EndingKey returns the version of the newest key where the time of the one from before is over, or 0. An address
// kept under a lower version is to be taken back: its holder has not proved it in all that time.
func (s *Service) EndingKey(ctx context.Context) (int32, error) {
	row, err := s.projectRow(ctx)
	if err != nil {
		return 0, err
	}
	keys, err := readKeys(row.ConfigJSON)
	if err != nil {
		return 0, err
	}
	if keys.BeforeKeyEnc == "" {
		return 0, nil
	}
	sections, err := readCarried(row.ConfigJSON)
	if err != nil {
		return 0, err
	}
	if keys.MadeAtMs+int64(sections.Ways.Times.DigestKeyDays)*daySeconds*1000 > s.now() {
		return 0, nil
	}
	return keys.Version, nil
}

// SweepAddressKeys drops the keys no address is kept under any more, and says how many: those from before, and every
// key of a project that keeps each address as it is again. Until then a key stays, however old it is, as an address
// nobody could find would let a second person take it.
func (s *Service) SweepAddressKeys(ctx context.Context) (int, error) {
	dropped := 0
	err := s.Each(ctx, func(ctx context.Context) error {
		for _, drop := range []func(context.Context) (bool, error){s.dropBefore, s.dropUnneeded} {
			did, err := drop(ctx)
			if err != nil {
				return err
			}
			if did {
				dropped++
			}
		}
		return nil
	})
	return dropped, err
}

// dropBefore drops the key from before of the project in the context, once its time is over and nothing is kept under
// it, and says whether it did.
func (s *Service) dropBefore(ctx context.Context) (bool, error) {
	newest, err := s.EndingKey(ctx)
	if err != nil || newest == 0 {
		return false, err
	}
	// The accounts part takes back what is still under it, and this comes again tomorrow.
	kept, err := s.keptUnder(ctx, newest)
	if err != nil || kept {
		return false, err
	}
	return s.changeKeys(ctx, identity.ProjectOf(ctx).ID, func(_ context.Context, _ identity.ProjectWays, keys AddressKeys) (AddressKeys, error) {
		if keys.Version == newest {
			keys.BeforeKeyEnc = ""
		}
		return keys, nil
	})
}

// dropUnneeded drops the keys of the project in the context where it keeps every address as it is, and nothing is kept
// under one from the time it did not. It says whether it did.
func (s *Service) dropUnneeded(ctx context.Context) (bool, error) {
	row, err := s.projectRow(ctx)
	if err != nil {
		return false, err
	}
	keys, err := readKeys(row.ConfigJSON)
	if err != nil || keys.Version == 0 {
		return false, err
	}
	sections, err := readCarried(row.ConfigJSON)
	if err != nil || sections.Ways.AddressesKept != keptAll {
		return false, err
	}
	newest := keys.Version
	kept, err := s.keptUnder(ctx, newest+1)
	if err != nil || kept {
		return false, err
	}
	return s.changeKeys(ctx, row.ID, func(_ context.Context, ways identity.ProjectWays, keys AddressKeys) (AddressKeys, error) {
		if ways.AddressesKept == keptAll && keys.Version == newest {
			return AddressKeys{}, nil
		}
		return keys, nil
	})
}

// keptUnder says whether an address of the project in the context is kept under a key older than version.
func (s *Service) keptUnder(ctx context.Context, version int32) (bool, error) {
	found, err := s.names.OnOldKey(ctx, version, "", 1)
	if err != nil {
		return false, fmt.Errorf("looking for addresses under a key from before: %w", err)
	}
	return len(found) > 0, nil
}

// changeKeys stores what change makes of a project's address keys, with one audit line, and says whether there was
// anything to store. It holds the project's row, so two changes at once come one after the other.
func (s *Service) changeKeys(ctx context.Context, projectID string, change func(ctx context.Context, ways identity.ProjectWays, keys AddressKeys) (AddressKeys, error)) (bool, error) {
	changed := false
	ctx = identity.WithProject(ctx, identity.Project{ID: projectID})
	err := s.db.InTx(ctx, func(ctx context.Context) error {
		changed = false
		row, err := s.projects.Lock(ctx, projectID)
		if err != nil {
			return fmt.Errorf("locking a project's settings: %w", err)
		}
		if row == nil {
			return unknownProject()
		}
		sections, err := readCarried(row.ConfigJSON)
		if err != nil {
			return err
		}
		keys, err := readKeys(row.ConfigJSON)
		if err != nil {
			return err
		}
		next, err := change(ctx, sections.Ways, keys)
		if err != nil || next == keys {
			return err
		}
		if err := s.storeKeys(ctx, row, next); err != nil {
			return err
		}
		changed = true
		return nil
	})
	return changed && err == nil, err
}

// storeKeys writes the address keys of a project whose row the transaction holds, and the audit line of it. The line
// says which version is the newest now and nothing of a key.
func (s *Service) storeKeys(ctx context.Context, row *store.ProjectRow, keys AddressKeys) error {
	config, err := writeKeys(row.ConfigJSON, keys)
	if err != nil {
		return err
	}
	saved, err := s.projects.Save(ctx, row.ID, row.ConfigVersion, config, s.now())
	if err != nil {
		return fmt.Errorf("storing a project's address keys: %w", err)
	}
	if saved == nil {
		return ErrConflict
	}
	details, err := json.Marshal(struct {
		Settings []string `json:"settings"`
		Version  int32    `json:"version"`
	}{[]string{sectionKeys}, keys.Version})
	if err != nil {
		return err
	}
	if err := s.events.Audit(ctx, identity.AuditEvent{EventType: eventSaved, Target: row.ID, Success: true, Details: details}); err != nil {
		return fmt.Errorf("writing the audit line of a new address key: %w", err)
	}
	store.After(ctx, func(context.Context) { s.forget(row.ID) })
	return nil
}

// projectRow reads the project of the context as it is stored now.
func (s *Service) projectRow(ctx context.Context) (*store.ProjectRow, error) {
	id := identity.ProjectOf(ctx).ID
	if id == "" {
		return nil, errors.New("settings: no project in the context")
	}
	row, err := s.projects.ByID(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("reading a project's settings: %w", err)
	}
	if row == nil {
		return nil, unknownProject()
	}
	return row, nil
}

var _ identity.Projects = (*Service)(nil)
