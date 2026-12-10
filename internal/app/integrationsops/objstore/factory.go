package objstore

import (
	"context"
	"fmt"

	"dingodocs/internal/storage"
)

// New mirrors storage(): STORAGE_PROVIDER local (default) | s3 | minio | r2
// | azure | azure-blob.
func New(ctx context.Context, getenv func(string) string) (storage.Provider, error) {
	return ForRegion(ctx, getenv, "")
}

// ForRegion mirrors storageForRegion: an S3 client for a caller-supplied
// region label (buckets are not moved).
func ForRegion(ctx context.Context, getenv func(string) string, region string) (storage.Provider, error) {
	name := getenv("STORAGE_PROVIDER")
	if name == "" {
		name = "local"
	}
	switch name {
	case "local":
		return NewLocal(getenv("LOCAL_STORAGE_ROOT"))
	case "s3", "minio", "r2":
		settings, err := S3SettingsFrom(name, getenv, region)
		if err != nil {
			return nil, err
		}
		return NewS3(ctx, name, settings)
	case "azure", "azure-blob":
		return NewAzure(name, getenv)
	}
	return nil, fmt.Errorf("Unknown storage provider %s", name)
}
