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
// host's sender for it, every project was held to the host's identity
// verification requirement, and every project's sign-ins returned to the
// host's return URLs. Projects now start with no source, so an upgrade
// that did nothing would stop what projects already rely on. The adoption of
// each source setting runs once, at the first boot of a server that has the
// setting (its AdoptionStep), and gives each such project the host default it
// was already using: only where the host has configured a default, and only
// for a project that uses the setting and has not chosen a source. It
// records project_config_updated for each project it changes, so the grant
// is on the audit trail with the project it went to. A project created
// afterwards starts with no source like any other.
//
// A project with no source chosen looks the same whether it predates the
// upgrade or a new replica made it while the rollout was still running, so
// each setting's adoption is bounded by time instead: it reaches only
// projects created before the first boot that ran it began, a moment recorded
// once for every replica and every retry (adoptionCutoffStep). A project made
// after it, by a new replica, keeps the source it started with; one an old
// replica made after it has to be given its source.

// adoptionStepName is the record, in the upgrade steps, that the adoption of
// the message channel's sender finished: the first setting adopted, whose
// name predates the other settings' steps.
const adoptionStepName = "host_default_sources"

// adoptionStepBranding is the record that the adoption of the email branding
// finished.
const adoptionStepBranding = "host_default_sources.branding"

// adoptionStepOAuth is the step of the OAuth providers' sources. The five
// providers' settings share it: they are one area, adopted together.
const adoptionStepOAuth = "host_default_sources_oauth"

// adoptionStepSAMLIDP is the step of the SAML signing key's source.
const adoptionStepSAMLIDP = "host_default_sources_saml_idp"

// adoptionStepLinks is the record that the adoption of the links finished.
const adoptionStepLinks = "host_default_sources.links"

// adoptionCutoffSuffix names, after a setting's AdoptionStep, the record of
// when that setting's adoption first began.
const adoptionCutoffSuffix = "_cutoff"

// adoptionCutoffStep is the record of when the adoption recorded as step
// first began: the time before which a project is one it may reach.
func adoptionCutoffStep(step string) string {
	return step + adoptionCutoffSuffix
}

// adoptionPageSize is how many projects one page of the adoption reads.
const adoptionPageSize = 200

// HostDefaults says which integrations the host has a default for: the
// server-wide values that exist only when its operator configured them.
type HostDefaults struct {
	// TemplateMessages: the host has a default sender for the message
	// channel of phone verification (GATEWAY_TEMPLATEMSG_*, or a sender an
	// embedder supplied).
	TemplateMessages bool
	// SMS: the host has an SMS account for phone verification (Config.HasDefaultSMS).
	SMS bool
	// WebCaptcha: the host has a web CAPTCHA, from the server's environment or
	// a verifier an embedder supplied.
	WebCaptcha bool
	// IDVRequired: the host requires identity verification
	// (GATEWAY_IDV_REQUIRED), which every project was held to before the
	// requirement became each project's own.
	IDVRequired bool
	// Email: the host has a mail relay that delivers (GATEWAY_SMTP_*, or a
	// transport an embedder supplied), which every project sent through before
	// email became each project's own.
	Email bool
	// IDVProvider: the host has an identity-verification provider
	// (GATEWAY_IDV_PROVIDER, or one an embedder supplied), which every
	// project could verify its people with before providers became each
	// project's own.
	IDVProvider bool
	// Branding: the host has branding for its projects' emails, or an
	// authenticator issuer, to use (GATEWAY_EMAIL_BRAND_*,
	// GATEWAY_EMAIL_LIST_UNSUBSCRIBE, GATEWAY_TOTP_ISSUER), which every
	// project's email carried before branding became the project's own.
	Branding bool
	// CORSOrigins: the host lists allowed origins (GATEWAY_ALLOWED_ORIGINS).
	CORSOrigins bool
	// Passkeys: the host chose a relying party (GATEWAY_PASSKEY_*).
	Passkeys bool
	// AgeRules: the host asks for a date of birth or for data minimization
	// (GATEWAY_AGEGATE_REQUIRE_DOB, GATEWAY_MINOR_DATA_MINIMIZATION).
	AgeRules bool
	// AgeBands: the host set age thresholds other than the compiled-in pair
	// (GATEWAY_AGEGATE_CHILD_MAX_AGE, GATEWAY_AGEGATE_ADULT_AGE).
	AgeBands bool
	// GuardianNoPasswordStepUp: the host lets a guardian with no password act
	// without proof (GATEWAY_GUARDIAN_STEPUP_ALLOW_NO_PASSWORD).
	GuardianNoPasswordStepUp bool
	// OAuthHubProviders are the host's OAuth providers that every project
	// without a provider of its own was using, because the host had hub
	// sharing on (GATEWAY_OAUTH_HUB_SHARING). Empty when it did not, which is
	// the default: then no project was using the host's providers.
	OAuthHubProviders []string
	// ReturnURLs: the host has a return-URL allowlist
	// (GATEWAY_OAUTH_ALLOWED_RETURN_URLS), which every project's sign-ins
	// returned to before the list became each project's own.
	ReturnURLs bool
	// LoginPolicy, Sessions, Lifetimes and Cooldowns: the server runs with a
	// value in that policy section other than the compiled default
	// (HostConfiguresPolicy).
	LoginPolicy, Sessions, Lifetimes, Cooldowns bool
	// SAMLIDP: the host serves SAML and has a signing key of its own
	// (GATEWAY_SAML_IDP_ENABLED and its key and certificate).
	SAMLIDP bool
	// Links: the host has an address for its projects' emailed links and QR
	// codes to point at (GATEWAY_APP_BASE_URL, GATEWAY_EMAIL_LINK_BASE_URL,
	// GATEWAY_TENANT_INVITATION_PAGE_URL, GATEWAY_TENANT_MEMBERS_PAGE_URL),
	// which every project's links were built on before they became the
	// project's own.
	Links bool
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

// Run adopts the host defaults of every setting whose adoption an earlier
// boot has not finished. A project whose stored config does not parse cannot
// be read, so it is skipped, put on the audit trail and named in the result,
// and no pending adoption is recorded as finished: once its config is
// repaired, the next boot gives it what it was using, and what was changed
// already is not changed twice. Any other failure stops the run before it is
// recorded, with the same effect.
func (a *HostDefaultAdoption) Run(ctx context.Context) (AdoptionResult, error) {
	var result AdoptionResult
	pending, err := a.pendingSettings(ctx)
	if err != nil {
		return result, fmt.Errorf("host default adoption: %w", err)
	}
	if len(pending) == 0 {
		return result, nil
	}
	afterID := ""
	for {
		page, err := a.store.ListProjects(ctx, afterID, adoptionPageSize)
		if err != nil {
			return result, fmt.Errorf("host default adoption: listing projects: %w", err)
		}
		for _, project := range page {
			afterID = project.ID
			settings := pending.reaching(project.CreatedAtMs)
			if len(settings) == 0 {
				continue
			}
			changed, err := a.adoptProject(ctx, project.ID, settings)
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
	for _, adoption := range pending {
		if err := a.steps.MarkUpgradeStepDone(ctx, adoption.setting.AdoptionStep, a.nowFunc().UnixMilli()); err != nil {
			return result, fmt.Errorf("host default adoption: %w", err)
		}
	}
	return result, nil
}

// pendingAdoption is a setting whose adoption has not finished, and the time
// before which a project is one it may reach.
type pendingAdoption struct {
	setting  integrationSourceSetting
	cutoffMs int64
}

type pendingAdoptions []pendingAdoption

// reaching is the settings whose adoption may reach a project created at
// createdAtMs.
func (p pendingAdoptions) reaching(createdAtMs int64) []integrationSourceSetting {
	var settings []integrationSourceSetting
	for _, adoption := range p {
		if createdAtMs < adoption.cutoffMs {
			settings = append(settings, adoption.setting)
		}
	}
	return settings
}

// pendingSettings is the source settings whose adoption has not finished,
// each with its cutoff.
func (a *HostDefaultAdoption) pendingSettings(ctx context.Context) (pendingAdoptions, error) {
	var pending pendingAdoptions
	for _, setting := range integrationSourceSettings {
		_, done, err := a.steps.UpgradeStepDoneAt(ctx, setting.AdoptionStep)
		if err != nil {
			return nil, err
		}
		if done {
			continue
		}
		cutoffMs, err := a.cutoff(ctx, adoptionCutoffStep(setting.AdoptionStep))
		if err != nil {
			return nil, err
		}
		pending = append(pending, pendingAdoption{setting: setting, cutoffMs: cutoffMs})
	}
	return pending, nil
}

// errUnparseableConfig is a project config the adoption cannot read, or whose
// adopted form would not validate: it is never written.
var errUnparseableConfig = errors.New("the stored project config does not parse or validate")

// ErrOAuthHubSharingWithoutProjects refuses the boot of a server that has
// GATEWAY_OAUTH_HUB_SHARING on but no control plane: there are no projects to
// share with, so the setting never meant anything there.
var ErrOAuthHubSharingWithoutProjects = errors.New("GATEWAY_OAUTH_HUB_SHARING is on but this server has no control plane, " +
	"so there are no projects to share the host's OAuth providers with; remove the setting")

// OAuthHubSharingSpent reports whether the adoption of the OAuth providers'
// sources was already recorded. The setting GATEWAY_OAUTH_HUB_SHARING is read by
// that one upgrade, so once it is recorded the setting is ignored: the other
// replicas of a rolling upgrade, which boot after the first one recorded it,
// must start, not crash-loop. Ignoring it is safe, since it could only widen
// sharing and each project's sharing is now in its own config.
func OAuthHubSharingSpent(ctx context.Context, steps UpgradeStepStore) (bool, error) {
	_, done, err := steps.UpgradeStepDoneAt(ctx, adoptionStepOAuth)
	if err != nil {
		return false, fmt.Errorf("reading the OAuth sources upgrade step: %w", err)
	}
	return done, nil
}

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
// first began, recorded as step at the first attempt and read back on every
// later one, so a retry or another replica does not move it forward.
func (a *HostDefaultAdoption) cutoff(ctx context.Context, step string) (int64, error) {
	if at, found, err := a.steps.UpgradeStepDoneAt(ctx, step); err != nil || found {
		return at, err
	}
	if err := a.steps.MarkUpgradeStepDone(ctx, step, a.nowFunc().UnixMilli()); err != nil {
		return 0, err
	}
	at, _, err := a.steps.UpgradeStepDoneAt(ctx, step)
	return at, err
}

// adoptProject gives one project the host defaults it uses among settings,
// retrying past a concurrent config write.
func (a *HostDefaultAdoption) adoptProject(ctx context.Context, projectID string, settings []integrationSourceSetting) (bool, error) {
	for range maxConfigWriteAttempts {
		current, version, err := a.store.GetProjectConfig(ctx, projectID)
		if err != nil {
			return false, err
		}
		next, adopted, err := adoptHostDefaults(current, a.host, settings)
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
// one of settings the host has a default for, the project uses, and the
// project has not chosen a source for, with the paths it set. It returns
// configJSON unchanged, and no paths, when there is nothing to adopt.
func adoptHostDefaults(configJSON string, host HostDefaults, settings []integrationSourceSetting) (next string, adopted []string, err error) {
	parsed, err := parseStoredConfig(configJSON)
	if err != nil {
		return "", nil, err
	}
	root, err := decodeJSONObject(configJSON)
	if err != nil {
		return "", nil, fmt.Errorf("stored project config: %w", err)
	}
	for _, setting := range settings {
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
	// What is written is what a config write would accept.
	if err := validateProjectConfigJSON(nil, string(encoded)); err != nil {
		return "", nil, fmt.Errorf("adopted project config: %w", err)
	}
	return string(encoded), adopted, nil
}
