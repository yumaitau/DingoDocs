package objstore

import (
	"context"
	"fmt"
	"io"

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

// Unavailable stands in for a provider that could not be built (unknown
// STORAGE_PROVIDER, missing S3_BUCKET or Azure settings). TS constructed
// the provider lazily in storage() and threw on first use, so the server
// still started; every call here returns that construction error instead
// of leaving d.Storage nil (callers would nil-deref) or letting readiness
// fall back to a "not implemented" message.
type Unavailable struct {
	Provider string
	Err      error
}

func (u Unavailable) Name() string { return u.Provider }

func (u Unavailable) Put(context.Context, storage.PutInput) (storage.StoredObject, error) {
	return storage.StoredObject{}, u.Err
}

func (u Unavailable) Get(context.Context, string) (io.ReadCloser, error) { return nil, u.Err }

func (u Unavailable) Delete(context.Context, string) error { return u.Err }

func (u Unavailable) Exists(context.Context, string) (bool, error) { return false, u.Err }

func (u Unavailable) HealthCheck(context.Context) error { return u.Err }

func (u Unavailable) Destroy(context.Context, string) error { return u.Err }

// NewOrUnavailable is New, falling back to Unavailable on error.
func NewOrUnavailable(ctx context.Context, getenv func(string) string) (storage.Provider, error) {
	p, err := New(ctx, getenv)
	if err != nil {
		name := getenv("STORAGE_PROVIDER")
		if name == "" {
			name = "local"
		}
		return Unavailable{Provider: name, Err: err}, err
	}
	return p, nil
}
