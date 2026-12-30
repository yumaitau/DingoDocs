// Package storage defines the object-storage contract (ports
// src/lib/storage/types.ts). integrations-ops implements local, s3/minio/r2
// and azure providers selected by STORAGE_PROVIDER with the same env vars
// and the same key layout so existing stored evidence stays readable.
package storage

import (
	"context"
	"io"
	"time"
)

// StoredObject mirrors StoredObject.
type StoredObject struct {
	Key                string
	Size               int64
	SHA256             string // hex
	MediaType          string
	EncryptionMetadata map[string]string
}

// PutInput mirrors PutObjectInput. ExpectedSize < 0 means unknown.
type PutInput struct {
	Key          string
	Body         io.Reader
	MediaType    string
	ExpectedSize int64
}

// DownloadURLOptions mirrors DownloadUrlOptions.
type DownloadURLOptions struct {
	Filename    string
	ContentType string
}

// Provider mirrors StorageProvider.
type Provider interface {
	Name() string
	Put(ctx context.Context, in PutInput) (StoredObject, error)
	Get(ctx context.Context, key string) (io.ReadCloser, error)
	Delete(ctx context.Context, key string) error
	Exists(ctx context.Context, key string) (bool, error)
	HealthCheck(ctx context.Context) error
}

// Destroyer is optional (permanently remove versions).
type Destroyer interface {
	Destroy(ctx context.Context, key string) error
}

// Presigner is optional (createDownloadUrl).
type Presigner interface {
	CreateDownloadURL(ctx context.Context, key string, expires time.Duration, o DownloadURLOptions) (string, error)
}

// ReadHealthChecker is optional (read-only reachability check that never
// creates directories or temporary files, used by read-only audit commands).
type ReadHealthChecker interface {
	ReadHealthCheck(ctx context.Context) error
}
