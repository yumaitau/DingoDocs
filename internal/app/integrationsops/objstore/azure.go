package objstore

import (
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/bloberror"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blockblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/container"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/sas"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/service"

	"dingodocs/internal/storage"
)

// BlobItem is one listing entry (name + version or snapshot).
type BlobItem struct{ Name, VersionID, Snapshot string }

// AzureBackend is the SDK surface the provider needs, so tests can fake it
// like the TS suite injects serviceClient/containerClient.
type AzureBackend interface {
	Upload(ctx context.Context, key string, body io.Reader, mediaType string) error
	Download(ctx context.Context, key string) (io.ReadCloser, error)
	// DeleteIfExists deletes key including snapshots; versionID/snapshot
	// target one version or snapshot instead.
	DeleteIfExists(ctx context.Context, key, versionID, snapshot string) error
	Exists(ctx context.Context, key string) (bool, error)
	ListVersions(ctx context.Context, prefix string) ([]BlobItem, error)
	ContainerProperties(ctx context.Context) error
	BlobURL(key string) string
	// UserDelegationCredential is only used in managed-identity mode.
	UserDelegationCredential(ctx context.Context, start, expiry time.Time) (*service.UserDelegationCredential, error)
}

// AzureAuth mirrors AzureBlobAuth.
type AzureAuth struct {
	Mode        string // shared-key | managed-identity
	AccountName string
	SharedKey   *service.SharedKeyCredential
}

// Azure mirrors AzureBlobStorageProvider.
type Azure struct {
	name           string
	containerName  string
	backend        AzureBackend
	auth           AzureAuth
	isHTTPEndpoint bool
	now            func() time.Time
}

// NewAzureWithBackend is for tests (AzureBlobProviderDeps).
func NewAzureWithBackend(name, containerName string, backend AzureBackend, auth AzureAuth, endpoint string) (*Azure, error) {
	if strings.TrimSpace(containerName) == "" {
		return nil, errors.New("AZURE_STORAGE_CONTAINER is required")
	}
	return &Azure{name: name, containerName: containerName, backend: backend, auth: auth,
		isHTTPEndpoint: strings.HasPrefix(strings.ToLower(strings.TrimSpace(endpoint)), "http://"), now: time.Now}, nil
}

// NewAzure reads AZURE_STORAGE_* with the same precedence as the TS
// provider: connection string, account+key, then account/endpoint with
// DefaultAzureCredential (AZURE_CLIENT_ID selects a user-assigned identity).
func NewAzure(name string, getenv func(string) string) (*Azure, error) {
	env := func(k string) string { return strings.TrimSpace(getenv(k)) }
	containerName := env("AZURE_STORAGE_CONTAINER")
	if containerName == "" {
		return nil, errors.New("AZURE_STORAGE_CONTAINER is required")
	}
	connectionString := env("AZURE_STORAGE_CONNECTION_STRING")
	accountName := env("AZURE_STORAGE_ACCOUNT")
	accountKey := env("AZURE_STORAGE_ACCOUNT_KEY")
	customEndpoint := env("AZURE_STORAGE_ENDPOINT")

	var (
		svc      *service.Client
		auth     AzureAuth
		endpoint string
		err      error
	)
	switch {
	case connectionString != "":
		pairs := parseConnectionString(connectionString)
		if pairs["accountname"] == "" || pairs["accountkey"] == "" {
			return nil, errors.New("AZURE_STORAGE_CONNECTION_STRING must include AccountName and AccountKey; for Managed Identity use AZURE_STORAGE_ACCOUNT instead")
		}
		key, err := service.NewSharedKeyCredential(pairs["accountname"], pairs["accountkey"])
		if err != nil {
			return nil, err
		}
		if svc, err = service.NewClientFromConnectionString(connectionString, nil); err != nil {
			return nil, err
		}
		auth = AzureAuth{Mode: "shared-key", AccountName: pairs["accountname"], SharedKey: key}
		if strings.EqualFold(pairs["defaultendpointsprotocol"], "http") || strings.HasPrefix(strings.ToLower(pairs["blobendpoint"]), "http://") {
			endpoint = "http://"
		}
	case accountName != "" && accountKey != "":
		endpoint = customEndpoint
		if endpoint == "" {
			endpoint = "https://" + accountName + ".blob.core.windows.net"
		}
		key, err := service.NewSharedKeyCredential(accountName, accountKey)
		if err != nil {
			return nil, err
		}
		if svc, err = service.NewClientWithSharedKeyCredential(endpoint, key, nil); err != nil {
			return nil, err
		}
		auth = AzureAuth{Mode: "shared-key", AccountName: accountName, SharedKey: key}
	case accountName != "" || customEndpoint != "":
		resolved := accountName
		if resolved == "" {
			if resolved, err = accountFromEndpoint(customEndpoint); err != nil {
				return nil, err
			}
		}
		endpoint = customEndpoint
		if endpoint == "" {
			endpoint = "https://" + resolved + ".blob.core.windows.net"
		}
		credential, err := azidentity.NewDefaultAzureCredential(nil)
		if err != nil {
			return nil, err
		}
		if svc, err = service.NewClient(endpoint, credential, nil); err != nil {
			return nil, err
		}
		auth = AzureAuth{Mode: "managed-identity", AccountName: resolved}
	default:
		return nil, errors.New("Azure Blob Storage requires AZURE_STORAGE_ACCOUNT (for Managed Identity / Workload Identity) or AZURE_STORAGE_CONNECTION_STRING")
	}
	backend := &sdkBackend{service: svc, container: svc.NewContainerClient(containerName)}
	return NewAzureWithBackend(name, containerName, backend, auth, endpoint)
}

func parseConnectionString(s string) map[string]string {
	out := map[string]string{}
	for _, segment := range strings.Split(s, ";") {
		i := strings.Index(segment, "=")
		if i <= 0 {
			continue
		}
		out[strings.ToLower(strings.TrimSpace(segment[:i]))] = strings.TrimSpace(segment[i+1:])
	}
	return out
}

func accountFromEndpoint(endpoint string) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" {
		return "", errors.New("AZURE_STORAGE_ENDPOINT must be a valid URL")
	}
	hostname := u.Hostname()
	host := strings.Split(hostname, ".")[0]
	if host != "" && host != "localhost" && net.ParseIP(hostname) == nil {
		return host, nil
	}
	for _, part := range strings.Split(u.Path, "/") {
		if part != "" {
			return part, nil
		}
	}
	return "", errors.New("AZURE_STORAGE_ACCOUNT is required when using a custom endpoint without an account subdomain")
}

func (a *Azure) Name() string { return a.name }

func (a *Azure) Put(ctx context.Context, in storage.PutInput) (storage.StoredObject, error) {
	m := newMeter(in.Body)
	if err := a.backend.Upload(ctx, in.Key, limitExpectedReader(m, in.ExpectedSize), in.MediaType); err != nil {
		return storage.StoredObject{}, err
	}
	if in.ExpectedSize >= 0 && in.ExpectedSize != m.size {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_ = a.Delete(cleanupCtx, in.Key)
		return storage.StoredObject{}, ErrSizeMismatch
	}
	return storage.StoredObject{
		Key: in.Key, Size: m.size, SHA256: m.sum(), MediaType: in.MediaType,
		EncryptionMetadata: map[string]string{"sse": "AzureStorageServiceEncryption"},
	}, nil
}

func (a *Azure) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	return a.backend.Download(ctx, key)
}

func (a *Azure) Delete(ctx context.Context, key string) error {
	return a.backend.DeleteIfExists(ctx, key, "", "")
}

// Destroy purges every version and snapshot of exactly key.
func (a *Azure) Destroy(ctx context.Context, key string) error {
	if err := a.backend.DeleteIfExists(ctx, key, "", ""); err != nil {
		return err
	}
	items, err := a.backend.ListVersions(ctx, key)
	if err != nil {
		return err
	}
	for _, item := range items {
		if item.Name != key {
			continue
		}
		switch {
		case item.VersionID != "":
			err = a.backend.DeleteIfExists(ctx, key, item.VersionID, "")
		case item.Snapshot != "":
			err = a.backend.DeleteIfExists(ctx, key, "", item.Snapshot)
		}
		if err != nil {
			return err
		}
	}
	remaining, err := a.backend.ListVersions(ctx, key)
	if err != nil {
		return err
	}
	for _, item := range remaining {
		if item.Name == key {
			return errors.New("Evidence versions remain after deletion")
		}
	}
	return nil
}

func (a *Azure) Exists(ctx context.Context, key string) (bool, error) {
	return a.backend.Exists(ctx, key)
}

// CreateDownloadURL issues a read SAS (shared-key or user delegation) that
// forces an attachment disposition and a passive content type.
func (a *Azure) CreateDownloadURL(ctx context.Context, key string, expires time.Duration, o storage.DownloadURLOptions) (string, error) {
	ttl := min(900*time.Second, max(30*time.Second, expires))
	now := a.now()
	start, expiry := now.Add(-60*time.Second).UTC(), now.Add(ttl).UTC()
	protocol := sas.ProtocolHTTPS
	if a.isHTTPEndpoint {
		protocol = sas.ProtocolHTTPSandHTTP
	}
	values := sas.BlobSignatureValues{
		Protocol:           protocol,
		StartTime:          start,
		ExpiryTime:         expiry,
		Permissions:        to.Ptr(sas.BlobPermissions{Read: true}).String(),
		ContainerName:      a.containerName,
		BlobName:           key,
		ContentDisposition: AttachmentDisposition(o.Filename),
		ContentType:        DownloadContentType(o.ContentType),
	}
	var (
		params sas.QueryParameters
		err    error
	)
	if a.auth.Mode == "shared-key" {
		params, err = values.SignWithSharedKey(a.auth.SharedKey)
	} else {
		credential, credErr := a.backend.UserDelegationCredential(ctx, start, expiry)
		if credErr != nil {
			return "", credErr
		}
		params, err = values.SignWithUserDelegation(credential)
	}
	if err != nil {
		return "", err
	}
	base := a.backend.BlobURL(key)
	separator := "?"
	if strings.Contains(base, "?") {
		separator = "&"
	}
	return base + separator + params.Encode(), nil
}

func (a *Azure) HealthCheck(ctx context.Context) error { return a.backend.ContainerProperties(ctx) }

// sdkBackend adapts the azblob SDK.
type sdkBackend struct {
	service   *service.Client
	container *container.Client
}

func (b *sdkBackend) block(key string) *blockblob.Client { return b.container.NewBlockBlobClient(key) }

func (b *sdkBackend) Upload(ctx context.Context, key string, body io.Reader, mediaType string) error {
	_, err := b.block(key).UploadStream(ctx, body, &blockblob.UploadStreamOptions{
		HTTPHeaders: &blob.HTTPHeaders{
			BlobContentType: to.Ptr(mediaType),
			// Direct container reads download rather than render inline.
			BlobContentDisposition: to.Ptr("attachment"),
		},
	})
	return err
}

func (b *sdkBackend) Download(ctx context.Context, key string) (io.ReadCloser, error) {
	resp, err := b.block(key).DownloadStream(ctx, nil)
	if err != nil {
		return nil, err
	}
	if resp.Body == nil {
		return nil, errors.New("Object body is unavailable")
	}
	return resp.Body, nil
}

func (b *sdkBackend) DeleteIfExists(ctx context.Context, key, versionID, snapshot string) error {
	client := b.container.NewBlobClient(key)
	var options *blob.DeleteOptions
	var err error
	switch {
	case versionID != "":
		client, err = client.WithVersionID(versionID)
	case snapshot != "":
		client, err = client.WithSnapshot(snapshot)
	default:
		options = &blob.DeleteOptions{DeleteSnapshots: to.Ptr(blob.DeleteSnapshotsOptionTypeInclude)}
	}
	if err != nil {
		return err
	}
	_, err = client.Delete(ctx, options)
	if bloberror.HasCode(err, bloberror.BlobNotFound) {
		return nil
	}
	return err
}

func (b *sdkBackend) Exists(ctx context.Context, key string) (bool, error) {
	_, err := b.container.NewBlobClient(key).GetProperties(ctx, nil)
	if err == nil {
		return true, nil
	}
	if bloberror.HasCode(err, bloberror.BlobNotFound) {
		return false, nil
	}
	return false, err
}

func (b *sdkBackend) ListVersions(ctx context.Context, prefix string) ([]BlobItem, error) {
	pager := b.container.NewListBlobsFlatPager(&container.ListBlobsFlatOptions{
		Prefix:  to.Ptr(prefix),
		Include: container.ListBlobsInclude{Versions: true, Snapshots: true},
	})
	const maxAzureListPages = 10_000
	var out []BlobItem
	for pages := 0; pager.More(); pages++ {
		if pages >= maxAzureListPages {
			return nil, errors.New("Incomplete evidence version listing")
		}
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		if page.Segment == nil {
			continue
		}
		for _, item := range page.Segment.BlobItems {
			out = append(out, BlobItem{
				Name: deref(item.Name), VersionID: deref(item.VersionID), Snapshot: deref(item.Snapshot),
			})
		}
	}
	return out, nil
}

func (b *sdkBackend) ContainerProperties(ctx context.Context) error {
	_, err := b.container.GetProperties(ctx, nil)
	return err
}

// BlobURL keeps "/" in the key unescaped, like the JS SDK's
// getBlockBlobClient(key).url (the Go SDK escapes it).
func (b *sdkBackend) BlobURL(key string) string {
	segments := strings.Split(key, "/")
	for i, s := range segments {
		segments[i] = url.PathEscape(s)
	}
	return strings.TrimRight(b.container.URL(), "/") + "/" + strings.Join(segments, "/")
}

func (b *sdkBackend) UserDelegationCredential(ctx context.Context, start, expiry time.Time) (*service.UserDelegationCredential, error) {
	return b.service.GetUserDelegationCredential(ctx, service.KeyInfo{
		Start:  to.Ptr(start.UTC().Format(sas.TimeFormat)),
		Expiry: to.Ptr(expiry.UTC().Format(sas.TimeFormat)),
	}, nil)
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
