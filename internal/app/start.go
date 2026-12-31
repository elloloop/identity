package app

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/events"
)

// importMost bounds what is taken from the environment once. The start fails rather than wait longer for a database
// that does not answer, and the next start goes on with what was not recorded as done.
const importMost = time.Minute

// stepListeners is the step of an upgrade that puts the listeners of the environment into their projects. Its name is
// the one older servers recorded, so an installation that had them taken does not get them again.
const stepListeners = "webhook_subscriptions_from_environment"

// begin brings what is stored to what this server expects, before it answers anybody. An error ends the start: a server
// that answers with half of it done would shut people out.
//
// Each step reads what the one before it wrote. Two servers that start together do each once, as each step takes a lock
// or writes a project at the version it read.
func begin(ctx context.Context, deps Deps, h *host, a *areas) error {
	carried, err := a.older.CarrySettings(ctx)
	if err != nil {
		return fmt.Errorf("carrying the settings of the projects: %w", err)
	}
	if carried > 0 {
		h.log.Info("project_settings_carried", zap.Int("projects", carried))
	}
	if err := adoptDefaults(ctx, deps, h, a); err != nil {
		return fmt.Errorf("adopting the defaults of the host: %w", err)
	}
	if err := a.older.Ready(ctx); err != nil {
		return fmt.Errorf("looking whether the database can be served: %w", err)
	}
	if err := importOnce(ctx, deps, h, a); err != nil {
		return fmt.Errorf("importing what the environment names: %w", err)
	}
	if err := keepStaffKey(ctx, h, a); err != nil {
		return fmt.Errorf("keeping the public key of the staff's project: %w", err)
	}
	projects := 0
	unreadable, err := identity.SetAside(a.settings.Each(ctx, func(context.Context) error {
		projects++
		return nil
	}))
	if err != nil {
		return fmt.Errorf("counting the projects: %w", err)
	}
	for _, project := range unreadable {
		h.log.Error("project_settings_unreadable", zap.String("project_id", project.ProjectID), zap.String("setting", project.Setting),
			zap.String("hint", "its requests fail until its settings are corrected. Restart the server then: "+
				"settings of the release before are carried at a start, and the project waits for it"))
	}
	if mailHasNoAddress(h) {
		h.log.Warn("host_mail_has_no_address",
			zap.String("setting", config.EnvSmtpFrom),
			zap.String("hint", "projects that show the host's look send no mail until this names an address, or the host's look a sender_address"))
	}
	h.log.Info("server_ready", zap.Int("projects", projects))
	return nil
}

// keepStaffKey gives the staff's project the public key an app names it by, where it has none, and says in the log which
// it is. The first of the staff signs in with it, as nobody can have given that project an address before. The key is
// public by its nature: every app of a project carries it.
func keepStaffKey(ctx context.Context, h *host, a *areas) error {
	id := h.cfg.StaffProjectID
	if id == "" {
		return nil
	}
	details, err := json.Marshal(map[string]string{"project_id": id, "kind": service.CredentialKindPublishable})
	if err != nil {
		return err
	}
	var (
		key   string
		given bool
	)
	ctx = identity.WithProject(ctx, identity.Project{ID: id})
	if err := h.db.InTx(ctx, func(ctx context.Context) (err error) {
		key, given, err = store.NewPublicKeys(h.db).Keep(ctx, service.NewPublishableKey(), h.now())
		if err != nil || !given {
			return err
		}
		return a.event.Audit(ctx, identity.AuditEvent{
			EventType: string(audit.EventProjectCredentialCreated), Target: id, Success: true, Details: details,
		})
	}); err != nil {
		return err
	}
	h.log.Info("staff_project_ensured",
		zap.String("project_id", id), zap.String("publishable_key", key), zap.Bool("key_given", given))
	return nil
}

// mailHasNoAddress says whether this server was given a way to send mail and no address to send it under. Only the
// projects that verified an address of their own send mail then, and the others would find out from their people.
func mailHasNoAddress(h *host) bool {
	sends := h.cfg.SMTPHost != "" || h.cfg.SMTPProviders != ""
	return sends && h.cfg.SMTPFrom == "" && h.defaults.Look.SenderAddress == ""
}

// importOnce takes what the environment names into the tables of the projects, the first time a server of this
// installation starts with it: listeners, the token of a directory and the products of phone apps.
// What a host has switched off is not looked at, so it is taken at the first start after it is switched on.
func importOnce(ctx context.Context, deps Deps, h *host, a *areas) error {
	ctx, cancel := context.WithTimeout(ctx, importMost)
	defer cancel()
	if h.cfg.WebhooksEnabled {
		if err := importListeners(ctx, h, a); err != nil {
			return err
		}
	}
	if h.cfg.SCIMEnabled {
		// It says itself in the log what it took, and what it found and no longer reads.
		if _, err := a.directory.ImportProjectToken(ctx, h.cfg.SCIMProjectID, h.cfg.SCIMBearerToken); err != nil {
			return err
		}
	}
	//nolint:contextcheck // this import bounds itself, and stops at no other end of the start
	return importNativeProducts(deps, h.audit, h.log)
}

// importListeners takes the listeners of the environment. Later the setting is not even read, so one that a person
// removed does not come back, and a setting that is wrong by then stops no server.
//
// Those of a project whose settings cannot be read wait for a start that can read them, and hold back no other
// project's. A later start looks only at what waits, so nothing that was taken can stop it. The entries that name no
// project wait as one part, by the empty name: whichever project is the default when they are taken has them for good.
func importListeners(ctx context.Context, h *host, a *areas) error {
	taken := 0
	var unread []*identity.UnreadableSettingsError
	ran, err := store.NewUpgradeSteps(h.db).InParts(ctx, stepListeners, func(ctx context.Context, first bool, waited []string) ([]string, error) {
		taken, unread = 0, nil
		listed, err := h.cfg.WebhookSubscriptionList()
		if err != nil || len(listed) == 0 {
			return nil, err
		}
		list, into := listenersOf(listed), ctx
		var waits, skip, seen []string
		for _, listener := range list {
			id := listener.ProjectID
			if slices.Contains(seen, id) {
				continue
			}
			seen = append(seen, id)
			if !first && !slices.Contains(waited, id) {
				skip = append(skip, id)
				continue
			}
			in, err := a.settings.With(ctx, cmp.Or(id, h.cfg.DefaultProjectID))
			if cannot, _ := identity.SetAside(err); len(cannot) > 0 {
				unread, waits, skip = append(unread, cannot...), append(waits, id), append(skip, id)
				continue
			}
			if id != "" {
				continue // Whatever else is wrong with it is said below, with the entry that names it.
			}
			if err != nil {
				return nil, fmt.Errorf("the default project: %w", err)
			}
			into = in
		}
		taken, err = a.event.ImportListeners(into, list, skip...)
		return waits, err
	})
	if err != nil {
		return fmt.Errorf("taking the listeners of the environment: %w", err)
	}
	for _, project := range unread {
		h.log.Error("webhook_subscriptions_import_waits",
			zap.String("project_id", project.ProjectID), zap.String("source", config.EnvWebhookSubscriptions),
			zap.String("hint", "the listeners named for this project were not taken, as its settings cannot be read, and nothing is "+
				"delivered to them until they are. Correct its settings, leave the listeners in the environment, and restart the server"))
	}
	if taken > 0 {
		h.log.Info("webhook_subscriptions_import_done", zap.Int("subscriptions", taken))
	}
	if !ran && strings.TrimSpace(h.cfg.WebhookSubscriptions) != "" {
		h.log.Warn("webhook_subscriptions_environment_ignored",
			zap.String("setting", config.EnvWebhookSubscriptions),
			zap.String("hint", "it was read when this step ran at an earlier start, and is not read again: take it out"))
	}
	return nil
}

func listenersOf(listed []config.WebhookSubscription) []events.Subscription {
	list := make([]events.Subscription, 0, len(listed))
	for _, l := range listed {
		list = append(list, events.Subscription{ProjectID: l.ProjectID, URL: l.URL, Secret: l.Secret, EventTypes: l.EventTypes})
	}
	return list
}

// tellAfterwards tells the people whose name went to another account when the names were moved. It runs beside the
// timers, once the server answers, as it writes to them. An error stops nothing: the next start tries again.
func tellAfterwards(ctx context.Context, h *host, a *areas) {
	told, err := a.older.TellLosers(ctx)
	switch {
	case err != nil:
		h.log.Error("names_of_two_not_told", zap.Error(err))
	case told > 0:
		h.log.Info("names_of_two_told", zap.Int("names", told))
	}
}
