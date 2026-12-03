package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/audit"
)

// Before ADR-0027 every project that listed a delivery channel used the
// host's sender for it. Projects now start with no source, which is none, so
// an upgrade that did nothing would stop the channels projects already
// rely on. AdoptHostDefaults runs once, at the first boot of a server that has
// it, and gives each such project the host default it was already using:
// only for an integration the host has configured a default for, and only
// for a project that uses the integration and has not chosen a source. It
// records project_config_updated for each project it changes, so the grant
// is on the audit trail with the project it went to. A project created
// afterwards starts at none like any other.
//
// A project with no source chosen looks the same whether it predates the
// upgrade or a new replica made it while the rollout was still running, so
// the adoption is bounded by time instead: it reaches only projects created
// before the first boot that ran it began, a moment recorded once for every
// replica and every retry (adoptionCutoffStepName). A project made after it,
// by a new replica, keeps the none it started at; one an old replica made
// after it has to be given its source, which fails closed.

const (
	// adoptionStepName is the record, in the upgrade steps, that the
	// adoption finished.
	adoptionStepName = "host_default_sources"
	// adoptionCutoffStepName is the record of when the adoption first began:
	// the time before which a project is one the adoption may reach.
	adoptionCutoffStepName = "host_default_sources_cutoff"
)

// adoptionPageSize is how many projects one page of the adoption reads.
const adoptionPageSize = 200

// HostDefaults says which integrations the host has a default for: the
// server-wide values that exist only when its operator configured them.
type HostDefaults struct {
	// TemplateMessages: the host has a default sender for the message
	// channel of phone verification (GATEWAY_TEMPLATEMSG_*, or a sender an
	// embedder supplied).
	TemplateMessages bool
}

// UpgradeStepStore records the data upgrades the server runs once at boot.
type UpgradeStepStore interface {
	// UpgradeStepDoneAt reports whether the step called name is recorded and
	// when, in Unix milliseconds.
	UpgradeStepDoneAt(ctx context.Context, name string) (doneAtMs int64, done bool, err error)
	// MarkUpgradeStepDone records the step at doneAtMs. Recording it twice is
	// not an error and keeps the first time.
	MarkUpgradeStepDone(ctx context.Context, name string, doneAtMs int64) error
}

// hostAdoptionProjects is the part of the control-plane store the adoption
// reads and writes projects through.
type hostAdoptionProjects interface {
	ProjectSettingsStore
	ListProjects(ctx context.Context, afterID string, limit int) ([]*ProjectSummary, error)
}

// AdoptionResult is what a run of the adoption did.
type AdoptionResult struct {
	// Adopted is how many projects it gave a host default.
	Adopted int
	// Skipped are the ids of the projects it could not read, whose stored
	// config does not parse. While there are any the adoption is not recorded
	// as finished, so the next boot tries them again, once their config has
	// been repaired.
	Skipped []string
}

// HostDefaultAdoption is the one-time upgrade described above.
type HostDefaultAdoption struct {
	store   hostAdoptionProjects
	steps   UpgradeStepStore
	host    HostDefaults
	audit   *audit.Logger
	logger  *zap.Logger
	nowFunc func() time.Time
}

// NewHostDefaultAdoption returns the adoption for a server whose host has the
// defaults host names. store is the control-plane project store and steps the
// record of upgrades already run.
func NewHostDefaultAdoption(store ControlPlaneProjectStore, steps UpgradeStepStore, host HostDefaults, auditLog *audit.Logger, logger *zap.Logger) *HostDefaultAdoption {
	return &HostDefaultAdoption{store: store, steps: steps, host: host, audit: auditLog, logger: logger, nowFunc: time.Now}
}

// Run adopts the host defaults, unless an earlier boot already has. A project
// whose stored config does not parse cannot be read, so it is skipped, put on
// the audit trail and named in the result, and the adoption is not recorded
// as finished: once its config is repaired, the next boot gives it what it
// was using, and what was changed already is not changed twice. Any other
// failure stops the run before it is recorded, with the same effect.
func (a *HostDefaultAdoption) Run(ctx context.Context) (AdoptionResult, error) {
	var result AdoptionResult
	_, done, err := a.steps.UpgradeStepDoneAt(ctx, adoptionStepName)
	if err != nil {
		return result, fmt.Errorf("host default adoption: %w", err)
	}
	if done {
		return result, nil
	}
	cutoffMs, err := a.cutoff(ctx)
	if err != nil {
		return result, fmt.Errorf("host default adoption: %w", err)
	}
	afterID := ""
	for {
		page, err := a.store.ListProjects(ctx, afterID, adoptionPageSize)
		if err != nil {
			return result, fmt.Errorf("host default adoption: listing projects: %w", err)
		}
		for _, project := range page {
			afterID = project.ID
			if project.CreatedAtMs >= cutoffMs {
				continue
			}
			changed, err := a.adoptProject(ctx, project.ID)
			switch {
			case errors.Is(err, errUnparseableConfig):
				result.Skipped = append(result.Skipped, project.ID)
				a.auditSkipped(ctx, project.ID)
			case err != nil:
				return result, fmt.Errorf("host default adoption: project %q: %w", project.ID, err)
			case changed:
				result.Adopted++
			}
		}
		if len(page) < adoptionPageSize {
			break
		}
	}
	if len(result.Skipped) > 0 {
		return result, nil
	}
	if err := a.steps.MarkUpgradeStepDone(ctx, adoptionStepName, a.nowFunc().UnixMilli()); err != nil {
		return result, fmt.Errorf("host default adoption: %w", err)
	}
	return result, nil
}

// errUnparseableConfig is a project config the adoption cannot read.
var errUnparseableConfig = errors.New("the stored project config does not parse")

// auditSkipped records, for a project the adoption could not read, that it
// was left as it is. The event names the project and the reason, never the
// config.
func (a *HostDefaultAdoption) auditSkipped(ctx context.Context, projectID string) {
	a.audit.Log(ctx, audit.EventProjectConfigUpdated, audit.WithSuccess(false), audit.WithDetails(map[string]any{
		"project_id": projectID,
		"reason":     "host_default_adoption_skipped_unparseable_config",
	}))
}

// cutoff is the time before which a project may be adopted: when the adoption
// first began, recorded at the first attempt and read back on every later one,
// so a retry or another replica does not move it forward.
func (a *HostDefaultAdoption) cutoff(ctx context.Context) (int64, error) {
	if at, found, err := a.steps.UpgradeStepDoneAt(ctx, adoptionCutoffStepName); err != nil || found {
		return at, err
	}
	if err := a.steps.MarkUpgradeStepDone(ctx, adoptionCutoffStepName, a.nowFunc().UnixMilli()); err != nil {
		return 0, err
	}
	at, _, err := a.steps.UpgradeStepDoneAt(ctx, adoptionCutoffStepName)
	return at, err
}

// adoptProject gives one project the host defaults it uses, retrying past a
// concurrent config write.
func (a *HostDefaultAdoption) adoptProject(ctx context.Context, projectID string) (bool, error) {
	for range maxConfigWriteAttempts {
		current, version, err := a.store.GetProjectConfig(ctx, projectID)
		if err != nil {
			return false, err
		}
		next, adopted, err := adoptHostDefaults(current, a.host)
		if err != nil {
			return false, errUnparseableConfig
		}
		if len(adopted) == 0 {
			return false, nil
		}
		_, _, err = a.store.UpdateProjectConfig(ctx, projectID, version, next)
		if errors.Is(err, ErrProjectConfigConflict) {
			continue
		}
		if err != nil {
			return false, err
		}
		a.audit.Log(ctx, audit.EventProjectConfigUpdated, audit.WithSuccess(true), audit.WithDetails(map[string]any{
			"project_id":            projectID,
			"adopted_host_defaults": adopted,
		}))
		return true, nil
	}
	return false, fmt.Errorf("%w: project config write contended after %d attempts", ErrProjectConfigConflict, maxConfigWriteAttempts)
}

// adoptHostDefaults returns configJSON with source host_default set for every
// integration the host has a default for, the project uses, and the project
// has not chosen a source for, with the paths it set. It returns configJSON
// unchanged, and no paths, when there is nothing to adopt.
func adoptHostDefaults(configJSON string, host HostDefaults) (next string, adopted []string, err error) {
	parsed, err := parseStoredConfig(configJSON)
	if err != nil {
		return "", nil, err
	}
	root, err := decodeJSONObject(configJSON)
	if err != nil {
		return "", nil, fmt.Errorf("stored project config: %w", err)
	}
	for _, setting := range integrationSourceSettings {
		if !setting.HostHasDefault(host) || !setting.InUse(parsed) {
			continue
		}
		if raw, chosen, err := lookupConfigPath(root, setting.Path); err != nil {
			return "", nil, err
		} else if chosen && strings.TrimSpace(string(raw)) != `""` && !isJSONNull(raw) {
			continue
		}
		if err := setAtPath(root, strings.Split(setting.Path, settingPathSeparator), IntegrationSourceHostDefault); err != nil {
			return "", nil, err
		}
		adopted = append(adopted, setting.Path)
	}
	if len(adopted) == 0 {
		return configJSON, nil, nil
	}
	encoded, err := json.Marshal(root)
	if err != nil {
		return "", nil, fmt.Errorf("project config: %w", err)
	}
	return string(encoded), adopted, nil
}
