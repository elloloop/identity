package app

import (
	"context"
	"fmt"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
)

// nativeProductImportTimeout bounds the one-time import of the server's native
// product map. It claims one selector per pair, a handful in practice; the
// boot fails rather than serve past the bound, and the next boot imports what
// was not recorded as done.
const nativeProductImportTimeout = time.Minute

// importNativeProducts runs, once per deployment, the upgrade that keeps the
// native product selectors GATEWAY_NATIVE_OAUTH_PRODUCT_PROJECTS routed now
// that they are claims in the control plane. Without a control plane there is
// nowhere to claim them (config.Validate refuses a map there).
func importNativeProducts(deps Deps, auditLog *audit.Logger, logger *zap.Logger) error {
	if deps.NativeProducts == nil || deps.UpgradeSteps == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), nativeProductImportTimeout)
	defer cancel()
	imported := service.NewNativeProductImport(deps.NativeProducts, deps.UpgradeSteps, deps.Config.NativeOAuthProductProjectMap(), auditLog, logger)
	claimed, err := imported.Run(ctx)
	if err != nil {
		return fmt.Errorf("importing the native product map: %w", err)
	}
	if claimed > 0 {
		logger.Info("native_products_imported", zap.Int("claims", claimed))
	}
	return nil
}
