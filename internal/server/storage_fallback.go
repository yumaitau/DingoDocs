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
	st, err := os.Stat(root)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return errors.New("LOCAL_STORAGE_ROOT is not a directory")
	}
	f, err := os.CreateTemp(root, ".dingodocs-ready-*")
	if err != nil {
		return err
	}
	name := f.Name()
	return errors.Join(f.Close(), os.Remove(name))
}
