package server

import (
	"errors"
	"os"
	"path/filepath"

	"dingodocs/internal/app"
)

// localStorageHealth mirrors LocalStorageProvider.healthCheck for readiness
// until integrations-ops installs d.Storage. Non-local providers report not
// ready (they need the real provider). Remove once integrations-ops lands.
func localStorageHealth(d *app.Deps) error {
	provider := d.Config.GetDefault("STORAGE_PROVIDER", "local")
	if provider != "local" {
		return errors.New("storage provider " + provider + " is not implemented yet")
	}
	root, err := filepath.Abs(d.Config.GetDefault("LOCAL_STORAGE_ROOT", "./storage/data"))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	_, err = os.Stat(root)
	return err
}
