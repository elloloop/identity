package app

import (
	"context"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
)

// resourceServerImportTimeout bounds the one-time import of the
// environment's resource servers into their projects. The boot fails rather
// than serve past it, and the next boot imports again from scratch.
const resourceServerImportTimeout = time.Minute

// projectResourceServers is each project's resource servers for delegated
// non-human identity OAuth, read the one way this deployment's driver
// allows. With a control plane (postgres) they are the project's rows,
// managed with the RPCs. Without one (sqlite, memory) the server has one
// project, the default project, and they are the environment's. That choice
// is made here, once: the delegation service reads through the resolver and
// never asks which driver it is.
type projectResourceServers struct {
	// resolver answers a project's resource servers; nil when delegated
	// OAuth is off.
	resolver service.ResourceServers
	// manager registers them through the RPCs; nil when delegated OAuth is
	// off or there is no control plane.
	manager *service.ProjectResourceServers
}

// buildResourceServers builds the resource servers and, with a control
// plane, runs the one-time import of the environment's into their projects.
func buildResourceServers(deps Deps, auditLog *audit.Logger, logger *zap.Logger) (projectResourceServers, error) {
	if !deps.Config.NonHumanIdentityDelegationEnabled {
		return projectResourceServers{}, nil
	}
	if deps.ResourceServers == nil || deps.UpgradeSteps == nil || deps.ActiveProjects == nil {
		credentials, err := deps.Config.NonHumanIdentityDelegationCredentials()
		if err != nil {
			return projectResourceServers{}, err
		}
		resolver, err := service.NewSingleProjectResourceServers(deps.Config.DefaultProjectID, credentials)
		if err != nil {
			return projectResourceServers{}, err
		}
		return projectResourceServers{resolver: resolver}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), resourceServerImportTimeout)
	defer cancel()
	imported, err := service.ResourceServerImport{
		Store:    deps.ResourceServers,
		Steps:    deps.UpgradeSteps,
		Projects: deps.ActiveProjects,
		Audit:    auditLog,
		Logger:   logger,
		Now:      time.Now,
	}.Run(ctx, deps.Config)
	if err != nil {
		return projectResourceServers{}, err
	}
	if imported > 0 {
		logger.Info("resource_servers_import_done", zap.Int("resource_servers", imported))
	}
	return projectResourceServers{
		resolver: deps.ResourceServers,
		manager:  service.NewProjectResourceServers(deps.ResourceServers, auditLog),
	}, nil
}
