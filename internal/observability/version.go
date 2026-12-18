package observability

import "runtime/debug"

// modulePath is identity's Go module, whose version an embedding host's build
// records.
const modulePath = "github.com/elloloop/identity"

// buildVersion is the release a build of the identity command is, stamped by
// the release build: -ldflags "-X github.com/elloloop/identity/internal/observability.buildVersion=<version>".
var buildVersion string

// serviceVersion is the release the running identity is, for the
// service.version resource attribute: the stamped release, else the module
// version Go recorded for identity (a host embedding identityserver records
// it as a dependency), else "".
func serviceVersion() string {
	if buildVersion != "" {
		return buildVersion
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	return moduleVersion(info)
}

func moduleVersion(info *debug.BuildInfo) string {
	if info.Main.Path == modulePath && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	for _, dep := range info.Deps {
		if dep.Path == modulePath {
			return dep.Version
		}
	}
	return ""
}
