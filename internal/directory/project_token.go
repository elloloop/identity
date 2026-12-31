package directory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/audit"
)

// integration is what the console's setting calls the project's directory.
const integration = "scim"

// importStep is the step of an upgrade that puts a token from the server's settings into its project.
const importStep = "scim_token_from_environment"

// importer is who the audit list says an upgrade was done by.
const importer = "system:upgrade"

// settingToken and settingProject are the two settings of a server that carry a token into its project.
const (
	settingToken   = config.EnvScimBearerToken
	settingProject = config.EnvScimProjectId
)

// leastImported is how many characters a token from the settings has at least, as somebody made it up. One with fewer
// could be guessed.
const leastImported = 32

// ProjectToken says whether a project has a directory token of its own, and since when. It never holds the token.
type ProjectToken struct {
	Set     bool
	SetAtMs int64
}

// ProjectToken says whether a project has a directory token of its own. The project is the one named, which need not be
// the one the call came to: the console and the host's staff ask about others.
func (s *Service) ProjectToken(ctx context.Context, projectID string) (ProjectToken, error) {
	ctx, err := s.mayTouch(ctx, projectID, false, false)
	if err != nil {
		return ProjectToken{}, err
	}
	row, err := s.projectTokens.ByProject(ctx)
	if err != nil {
		return ProjectToken{}, fmt.Errorf("reading the token of a project's directory: %w", err)
	}
	if row == nil {
		return ProjectToken{}, nil
	}
	return ProjectToken{Set: true, SetAtMs: row.SetAtMs}, nil
}

// RotateProject gives a project's own directory a new token and answers with it, the only time it is ever shown. The
// one it had ends at once. byOwner says that the project's owner or admin asks, whom the console may not let.
func (s *Service) RotateProject(ctx context.Context, projectID string, byOwner bool) (string, ProjectToken, error) {
	ctx, err := s.mayTouch(ctx, projectID, byOwner, true)
	if err != nil {
		return "", ProjectToken{}, err
	}
	token, digest := newToken(projectTokenPrefix)
	var setAtMs int64
	err = s.write(ctx, "", func(ctx context.Context) error {
		setAtMs = s.now()
		if err := s.decided(ctx); err != nil {
			return err
		}
		if err := s.projectTokens.Set(ctx, digest, setAtMs); err != nil {
			return fmt.Errorf("keeping the new token of a project's directory: %w", err)
		}
		return s.auditedProject(ctx, audit.EventSCIMTokenRotated, "", nil)
	})
	if err != nil {
		return "", ProjectToken{}, err
	}
	return token, ProjectToken{Set: true, SetAtMs: setAtMs}, nil
}

// RevokeProject ends the token of a project's own directory. The accounts it made stay as they are.
func (s *Service) RevokeProject(ctx context.Context, projectID string, byOwner bool) error {
	ctx, err := s.mayTouch(ctx, projectID, byOwner, true)
	if err != nil {
		return err
	}
	return s.write(ctx, "", func(ctx context.Context) error {
		if err := s.decided(ctx); err != nil {
			return err
		}
		ended, err := s.projectTokens.End(ctx)
		if err != nil {
			return fmt.Errorf("ending the token of a project's directory: %w", err)
		}
		if !ended {
			return identity.Refuse(connect.CodeNotFound, refusal.DirectoryNoToken, "This project's directory is not connected.")
		}
		return s.auditedProject(ctx, audit.EventSCIMTokenRevoked, "", nil)
	})
}

// decided notes, in the transaction of the change, that somebody decided about the project's token, so the one of the
// server's settings waits for this project no longer. It comes before the token's row is written, as an import holds the
// step while it writes that row.
func (s *Service) decided(ctx context.Context) error {
	return s.steps.Forget(ctx, importStep, identity.ProjectOf(ctx).ID)
}

// mayTouch gives the context of the project a call names, once the console and the server allow it. The console is asked
// first, so an owner hears of its rule and not of the server's settings, and only about a change: an owner may see what
// they may not change. The host's staff are never asked about.
func (s *Service) mayTouch(ctx context.Context, projectID string, byOwner, changes bool) (context.Context, error) {
	ctx, err := s.projects.With(ctx, projectID)
	if err != nil {
		return nil, err
	}
	if byOwner && changes {
		if err := s.owners.MayChange(ctx, integration); err != nil {
			return nil, err
		}
	}
	if err := s.onlyServed(); err != nil {
		return nil, err
	}
	return ctx, nil
}

// auditedProject writes the audit line of a change to a project's own directory, in the transaction of the change. An
// empty actor is the caller.
func (s *Service) auditedProject(ctx context.Context, what audit.EventType, actor string, details map[string]string) error {
	project := identity.ProjectOf(ctx).ID
	whole := map[string]string{"project_id": project}
	maps.Copy(whole, details)
	kept, err := json.Marshal(whole)
	if err != nil {
		return fmt.Errorf("writing what changed in a project's directory as JSON: %w", err)
	}
	err = s.events.Audit(ctx, identity.AuditEvent{
		EventType: string(what), Actor: actor, Target: project, Success: true, Details: kept,
	})
	if err != nil {
		return fmt.Errorf("writing the audit line of a project's directory: %w", err)
	}
	return nil
}

// ImportProjectToken puts the directory token that the server's settings carry into the project they name, once for the
// whole installation, so the directory of an installation from before goes on without a new token. It says whether it
// did. After that the settings are not read, and a server that still has them says so in its log.
//
// It is called when the server starts, before it listens. An error stops the start and records nothing, so the next
// start tries again. A token the project has already is never replaced.
//
// A project whose settings cannot be read stops no start: the token waits for a start that can read them, or until
// somebody gives the project a token of its own or takes it away.
func (s *Service) ImportProjectToken(ctx context.Context, projectID, token string) (bool, error) {
	imported, waits := false, false
	ignored := false
	ran, err := s.steps.InParts(ctx, importStep, func(ctx context.Context, first bool, waited []string) (still []string, err error) {
		imported, waits, ignored = false, false, false
		if projectID == "" && token == "" {
			return nil, nil
		}
		if err := checkImported(projectID, token); err != nil {
			return nil, err
		}
		if !first && !slices.Contains(waited, projectID) {
			ignored = true // The settings name another project since.
			return waited, nil
		}
		ctx, err = s.projects.With(ctx, projectID)
		if _, waits = errors.AsType[*identity.UnreadableSettingsError](err); waits {
			return []string{projectID}, nil
		}
		if err != nil {
			return nil, fmt.Errorf("the project %q that %s names: %w", projectID, settingProject, err)
		}
		if imported, err = s.projectTokens.Import(ctx, digestOf(token), s.now()); err != nil || !imported {
			return nil, err
		}
		return nil, s.auditedProject(ctx, audit.EventSCIMTokenImported, importer, map[string]string{"source": settingToken})
	})
	if err != nil {
		return false, fmt.Errorf("taking the token of a directory from the server's settings: %w", err)
	}
	if waits {
		s.logger.Error("scim_token_import_waits", zap.String("project_id", projectID), zap.String("source", settingToken),
			zap.String("hint", "the token was not taken, as the project's settings cannot be read, and its directory is refused until "+
				"it is. Correct the settings, leave the token in the environment, and restart the server"))
	}
	if imported {
		s.logger.Info("scim_token_imported", zap.String("project_id", projectID), zap.String("source", settingToken))
	}
	if (!ran || ignored) && (projectID != "" || token != "") {
		s.logger.Warn("scim_token_environment_ignored",
			zap.Strings("settings", []string{settingToken, settingProject}),
			zap.String("hint", "they were read when this step ran at an earlier start, and are not read again: take them out"))
	}
	return imported, nil
}

// checkImported refuses settings that say half of something, and a token somebody could guess. It never says the token.
func checkImported(projectID, token string) error {
	switch {
	case token == "":
		return errors.New(settingProject + " is set and " + settingToken + " is not: set both or neither")
	case projectID == "":
		return errors.New(settingToken + " is set and " + settingProject + " is not: set both or neither")
	case len(token) < leastImported:
		return errors.New(settingToken + " has fewer than " + strconv.Itoa(leastImported) + " characters")
	}
	return nil
}
