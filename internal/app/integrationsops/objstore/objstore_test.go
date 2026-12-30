package objstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/service"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"dingodocs/internal/storage"
)

// --- s3.test.ts -----------------------------------------------------------

func TestServesOnlyPassiveImageTypes(t *testing.T) {
	if DownloadContentType("image/png") != "image/png" || DownloadContentType("IMAGE/JPEG; charset=binary") != "image/jpeg" {
		t.Fatal("passive types not preserved")
	}
	for _, typ := range []string{"application/pdf", "text/html", "image/svg+xml", "application/xml", ""} {
		if got := DownloadContentType(typ); got != "application/octet-stream" {
			t.Fatalf("%q -> %q", typ, got)
		}
	}
}

func TestEncodesFilenamesSoTheyCannotBreakTheHeader(t *testing.T) {
	cases := map[string]string{
		AttachmentDisposition(""):               "attachment",
		AttachmentDisposition("a\"b\r\nx.png"):  `attachment; filename="a_b_x.png"; filename*=UTF-8''a%22b%0D%0Ax.png`,
		AttachmentDisposition("résumé (1).pdf"): `attachment; filename="r_sum_ (1).pdf"; filename*=UTF-8''r%C3%A9sum%C3%A9%20%281%29.pdf`,
		InlineDisposition("shot\"1\r\n.png"):    `inline; filename="shot_1_.png"; filename*=UTF-8''shot%221%0D%0A.png`,
		AttachmentDisposition("report.pdf"):     `attachment; filename="report.pdf"; filename*=UTF-8''report.pdf`,
		AttachmentDisposition("a/b\\c.txt"):     `attachment; filename="a_b_c.txt"; filename*=UTF-8''a%2Fb%5Cc.txt`,
		AttachmentDisposition("   日本  "):        `attachment; filename="_"; filename*=UTF-8''%E6%97%A5%E6%9C%AC`,
	}
	for got, want := range cases {
		if got != want {
			t.Fatalf("got %q want %q", got, want)
		}
	}
}

type fakeS3 struct {
	S3API
	calls   []any
	replies []func() (any, error)
}

func (f *fakeS3) next(input any) (any, error) {
	f.calls = append(f.calls, input)
	if len(f.replies) == 0 {
		return nil, errors.New("unexpected call")
	}
	reply := f.replies[0]
	f.replies = f.replies[1:]
	return reply()
}

func (f *fakeS3) DeleteObject(_ context.Context, in *s3.DeleteObjectInput, _ ...func(*s3.Options)) (*s3.DeleteObjectOutput, error) {
	out, err := f.next(in)
	if err != nil {
		return nil, err
	}
	return out.(*s3.DeleteObjectOutput), nil
}

func (f *fakeS3) ListObjectVersions(_ context.Context, in *s3.ListObjectVersionsInput, _ ...func(*s3.Options)) (*s3.ListObjectVersionsOutput, error) {
	out, err := f.next(in)
	if err != nil {
		return nil, err
	}
	return out.(*s3.ListObjectVersionsOutput), nil
}

func version(key, id string) types.ObjectVersion {
	return types.ObjectVersion{Key: aws.String(key), VersionId: aws.String(id)}
}

func TestRemovesEveryVersionOfExactKeyBeforeMarkers(t *testing.T) {
	key := "org/evidence"
	del := func(out *s3.DeleteObjectOutput) func() (any, error) { return func() (any, error) { return out, nil } }
	list := func(out *s3.ListObjectVersionsOutput) func() (any, error) {
		return func() (any, error) { return out, nil }
	}
	fake := &fakeS3{replies: []func() (any, error){
		del(&s3.DeleteObjectOutput{DeleteMarker: aws.Bool(true), VersionId: aws.String("marker")}),
		list(&s3.ListObjectVersionsOutput{Versions: []types.ObjectVersion{version(key, "v1")}, IsTruncated: aws.Bool(true), NextKeyMarker: aws.String(key), NextVersionIdMarker: aws.String("v1")}),
		list(&s3.ListObjectVersionsOutput{
			Versions:      []types.ObjectVersion{version(key, "v2"), version(key+"-other", "sibling")},
			DeleteMarkers: []types.DeleteMarkerEntry{{Key: aws.String(key), VersionId: aws.String("marker")}},
		}),
		del(&s3.DeleteObjectOutput{}), del(&s3.DeleteObjectOutput{}), del(&s3.DeleteObjectOutput{}),
		list(&s3.ListObjectVersionsOutput{Versions: []types.ObjectVersion{version(key+"-other", "sibling")}}),
	}}
	if err := NewS3WithClient("s3", "evidence-test", fake, nil).Destroy(context.Background(), key); err != nil {
		t.Fatal(err)
	}
	if len(fake.calls) != 7 {
		t.Fatalf("calls %d", len(fake.calls))
	}
	first := fake.calls[0].(*s3.DeleteObjectInput)
	if aws.ToString(first.Bucket) != "evidence-test" || aws.ToString(first.Key) != key || first.VersionId != nil {
		t.Fatalf("first %+v", first)
	}
	second := fake.calls[2].(*s3.ListObjectVersionsInput)
	if aws.ToString(second.KeyMarker) != key || aws.ToString(second.VersionIdMarker) != "v1" {
		t.Fatalf("pagination %+v", second)
	}
	for i, want := range []string{"v1", "v2", "marker"} {
		in := fake.calls[3+i].(*s3.DeleteObjectInput)
		if aws.ToString(in.VersionId) != want || aws.ToString(in.Key) != key {
			t.Fatalf("delete %d %+v", i, in)
		}
	}
}

func TestKeepsDestructionPendingWhenVersionListingIsDenied(t *testing.T) {
	fake := &fakeS3{replies: []func() (any, error){
		func() (any, error) { return &s3.DeleteObjectOutput{DeleteMarker: aws.Bool(true)}, nil },
		func() (any, error) { return nil, errors.New("AccessDenied") },
	}}
	err := NewS3WithClient("s3", "evidence-test", fake, nil).Destroy(context.Background(), "org/evidence")
	if err == nil || !strings.Contains(err.Error(), "AccessDenied") {
		t.Fatalf("got %v", err)
	}
}

func TestPresignsDownloadsAsAttachmentsWithSafeContentType(t *testing.T) {
	client := s3.New(s3.Options{
		Region:      "ap-southeast-2",
		Credentials: credentials.NewStaticCredentialsProvider("AKIAEXAMPLE", "example-secret", ""),
	})
	p := NewS3WithClient("s3", "evidence-test", client, s3.NewPresignClient(client))
	signed, err := p.CreateDownloadURL(context.Background(), "org/evidence/1", 120*time.Second, storage.DownloadURLOptions{Filename: "report.pdf", ContentType: "application/pdf"})
	if err != nil {
		t.Fatal(err)
	}
	if got := queryValue(signed, "response-content-disposition"); got != `attachment; filename="report.pdf"; filename*=UTF-8''report.pdf` {
		t.Fatalf("disposition %q", got)
	}
	if got := queryValue(signed, "response-content-type"); got != "application/octet-stream" {
		t.Fatalf("type %q", got)
	}
	if got := queryValue(signed, "X-Amz-Expires"); got != "120" {
		t.Fatalf("expires %q", got)
	}
}

// --- azure-blob.test.ts ---------------------------------------------------

var demoAccountKey = base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))

func TestAzureRequiresContainerAndAccount(t *testing.T) {
	env := func(values map[string]string) func(string) string { return func(k string) string { return values[k] } }
	if _, err := NewAzure("azure", env(nil)); err == nil || err.Error() != "AZURE_STORAGE_CONTAINER is required" {
		t.Fatalf("got %v", err)
	}
	if _, err := NewAzure("azure", env(map[string]string{"AZURE_STORAGE_CONTAINER": "dingodocs-evidence"})); err == nil || !strings.Contains(err.Error(), "AZURE_STORAGE_ACCOUNT") {
		t.Fatalf("got %v", err)
	}
}

func TestAzureSharedKeySASUsesSafeContentTypeAndAttachment(t *testing.T) {
	p, err := NewAzure("azure", func(k string) string {
		return map[string]string{
			"AZURE_STORAGE_CONTAINER":   "dingodocs-evidence",
			"AZURE_STORAGE_ACCOUNT":     "stdingodocsprod",
			"AZURE_STORAGE_ACCOUNT_KEY": demoAccountKey,
		}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := p.CreateDownloadURL(context.Background(), "org-1/evidence/report.pdf", 120*time.Second, storage.DownloadURLOptions{Filename: "report.pdf", ContentType: "application/pdf"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(signed, "https://stdingodocsprod.blob.core.windows.net/dingodocs-evidence/org-1/evidence/report.pdf?") {
		t.Fatalf("url %s", signed)
	}
	for key, want := range map[string]string{
		"sp": "r", "spr": "https",
		"rscd": `attachment; filename="report.pdf"; filename*=UTF-8''report.pdf`,
		"rsct": "application/octet-stream",
	} {
		if got := queryValue(signed, key); got != want {
			t.Fatalf("%s = %q want %q", key, got, want)
		}
	}
	if queryValue(signed, "sig") == "" {
		t.Fatal("unsigned")
	}
}

type fakeAzure struct {
	AzureBackend
	delegations   int
	uploads       [][]byte
	deletes       []string
	deleteCtxErrs []error
	listings      [][]BlobItem
	properties    int
}

func (f *fakeAzure) BlobURL(key string) string {
	return "https://stdingodocsmi.blob.core.windows.net/dingodocs-evidence/" + key
}

func (f *fakeAzure) UserDelegationCredential(_ context.Context, start, expiry time.Time) (*service.UserDelegationCredential, error) {
	f.delegations++
	return userDelegationCredentialForTest(start, expiry), nil
}

func (f *fakeAzure) Upload(_ context.Context, _ string, body io.Reader, _ string) error {
	b, err := io.ReadAll(body)
	f.uploads = append(f.uploads, b)
	return err
}

func (f *fakeAzure) DeleteIfExists(ctx context.Context, key, versionID, snapshot string) error {
	f.deletes = append(f.deletes, key+"|"+versionID+"|"+snapshot)
	f.deleteCtxErrs = append(f.deleteCtxErrs, ctx.Err())
	return nil
}

func (f *fakeAzure) ListVersions(context.Context, string) ([]BlobItem, error) {
	out := f.listings[0]
	f.listings = f.listings[1:]
	return out, nil
}

func (f *fakeAzure) ContainerProperties(context.Context) error { f.properties++; return nil }

func TestAzureUserDelegationSASKeepsPassiveImageTypeAndClampsTTL(t *testing.T) {
	fake := &fakeAzure{}
	p, _ := NewAzureWithBackend("azure", "dingodocs-evidence", fake, AzureAuth{Mode: "managed-identity", AccountName: "stdingodocsmi"}, "")
	signed, err := p.CreateDownloadURL(context.Background(), "org-1/shot.png", time.Hour, storage.DownloadURLOptions{Filename: "shot.png", ContentType: "image/png"})
	if err != nil {
		t.Fatal(err)
	}
	if fake.delegations != 1 {
		t.Fatalf("delegations %d", fake.delegations)
	}
	if queryValue(signed, "skoid") != "11111111-2222-3333-4444-555555555555" || queryValue(signed, "rsct") != "image/png" ||
		queryValue(signed, "rscd") != `attachment; filename="shot.png"; filename*=UTF-8''shot.png` {
		t.Fatalf("url %s", signed)
	}
	expires, err := time.Parse(time.RFC3339, queryValue(signed, "se"))
	if err != nil || time.Until(expires) > 905*time.Second {
		t.Fatalf("expiry %v %v", expires, err)
	}
}

func TestAzureMetersPutAndDeletesOnSizeMismatch(t *testing.T) {
	payload := []byte("dingodocs evidence payload")
	fake := &fakeAzure{}
	p, _ := NewAzureWithBackend("azure", "c", fake, AzureAuth{Mode: "managed-identity"}, "")
	stored, err := p.Put(context.Background(), storage.PutInput{Key: "org-1/e1", Body: bytes.NewReader(payload), MediaType: "text/plain", ExpectedSize: int64(len(payload))})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	if stored.Size != int64(len(payload)) || stored.SHA256 != hex.EncodeToString(sum[:]) || stored.EncryptionMetadata["sse"] != "AzureStorageServiceEncryption" {
		t.Fatalf("stored %+v", stored)
	}
	_, err = p.Put(context.Background(), storage.PutInput{Key: "org-1/e2", Body: bytes.NewReader(payload), MediaType: "text/plain", ExpectedSize: int64(len(payload) + 10)})
	if !errors.Is(err, ErrSizeMismatch) || len(fake.deletes) != 1 || fake.deletes[0] != "org-1/e2||" {
		t.Fatalf("err %v deletes %v", err, fake.deletes)
	}
	// Rollback delete must still receive a live context even if the caller's context was cancelled.
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = p.Put(cancelled, storage.PutInput{Key: "org-1/e3", Body: bytes.NewReader(payload), MediaType: "text/plain", ExpectedSize: int64(len(payload) + 10)})
	if !errors.Is(err, ErrSizeMismatch) || len(fake.deletes) != 2 || fake.deleteCtxErrs[1] != nil {
		t.Fatalf("cancelled rollback: err=%v deletes=%v ctxErrs=%v", err, fake.deletes, fake.deleteCtxErrs)
	}
	// Case-insensitive HTTP endpoint detection allows HTTP SAS protocol for local Azurite endpoints.
	httpAzure, err := NewAzureWithBackend("azure", "c", fake, AzureAuth{Mode: "managed-identity"}, "HTTP://127.0.0.1:10000/devstoreaccount1")
	if err != nil || !httpAzure.isHTTPEndpoint {
		t.Fatalf("expected HTTP endpoint detection, err=%v isHTTP=%v", err, httpAzure.isHTTPEndpoint)
	}
	// S3 storedVersions respects context cancellation before listing.
	if _, _, err := NewS3WithClient("s3", "evidence-test", &fakeS3{}, nil).storedVersions(cancelled, "org/ev"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from storedVersions, got %v", err)
	}
}

func TestAzurePurgesEveryVersionAndSnapshotOfExactKey(t *testing.T) {
	key := "org/evidence"
	fake := &fakeAzure{listings: [][]BlobItem{
		{{Name: key, VersionID: "2026-12-01T00:00:00Z"}, {Name: key, Snapshot: "2026-12-02T00:00:00Z"}, {Name: key + "-other", VersionID: "sibling-v1"}},
		{{Name: key + "-other", VersionID: "sibling-v1"}},
	}}
	p, _ := NewAzureWithBackend("azure", "c", fake, AzureAuth{Mode: "managed-identity"}, "")
	if err := p.Destroy(context.Background(), key); err != nil {
		t.Fatal(err)
	}
	want := []string{key + "||", key + "|2026-12-01T00:00:00Z|", key + "||2026-12-02T00:00:00Z"}
	if strings.Join(fake.deletes, ",") != strings.Join(want, ",") {
		t.Fatalf("deletes %v", fake.deletes)
	}
}

func TestAzureHealthCheckReadsContainerProperties(t *testing.T) {
	fake := &fakeAzure{}
	p, _ := NewAzureWithBackend("azure", "c", fake, AzureAuth{Mode: "managed-identity"}, "")
	if err := p.HealthCheck(context.Background()); err != nil || fake.properties != 1 {
		t.Fatalf("%v %d", err, fake.properties)
	}
}

// --- local provider -------------------------------------------------------

func TestLocalProviderRoundTripAndKeyGuards(t *testing.T) {
	p, err := NewLocal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	stored, err := p.Put(ctx, storage.PutInput{Key: "org/ev/1", Body: strings.NewReader("bytes"), MediaType: "text/plain", ExpectedSize: 5})
	if err != nil || stored.Size != 5 {
		t.Fatalf("%+v %v", stored, err)
	}
	if _, err := p.Put(ctx, storage.PutInput{Key: "org/ev/1", Body: strings.NewReader("x"), ExpectedSize: -1}); err == nil {
		t.Fatal("overwrote an existing object")
	}
	r, err := p.Get(ctx, "org/ev/1")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(r)
	r.Close()
	if string(body) != "bytes" {
		t.Fatalf("body %q", body)
	}
	for _, key := range []string{"", "/abs", "a/../b", "a//b", "a b"} {
		if _, err := p.Get(ctx, key); err == nil || err.Error() != "Invalid storage key" {
			t.Fatalf("%q accepted: %v", key, err)
		}
	}
	if _, err := p.Put(ctx, storage.PutInput{Key: "org/ev/2", Body: strings.NewReader("abc"), ExpectedSize: 9}); !errors.Is(err, ErrSizeMismatch) {
		t.Fatalf("got %v", err)
	}
	if ok, _ := p.Exists(ctx, "org/ev/2"); ok {
		t.Fatal("mismatched upload kept")
	}
	if err := p.Delete(ctx, "org/ev/1"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := p.Exists(ctx, "org/ev/1"); ok {
		t.Fatal("not deleted")
	}
	if ok, _ := p.Exists(ctx, "org/ev"); ok {
		t.Fatal("directory prefix must not report as an existing object")
	}
	if _, err := p.Get(ctx, "org/ev"); err == nil {
		t.Fatal("directory prefix must not open as an object")
	}
	if err := p.Delete(ctx, "org/ev/1"); err != nil {
		t.Fatal("delete of missing key must be a no-op")
	}
}

type countingReader struct {
	remaining int64
	readBytes int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	if c.remaining <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if int64(n) > c.remaining {
		n = int(c.remaining)
	}
	for i := 0; i < n; i++ {
		p[i] = 'a'
	}
	c.remaining -= int64(n)
	c.readBytes += int64(n)
	return n, nil
}

func TestLocalProviderRejectsSymlinksAndCapsOversizedUploads(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	secretPath := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secretPath, []byte("outside-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	p, err := NewLocal(root)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Direct file symlink inside storage root.
	if err := os.MkdirAll(filepath.Join(root, "org"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretPath, filepath.Join(root, "org", "link.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Get(ctx, "org/link.txt"); err == nil {
		t.Fatal("Get followed direct symlink")
	}
	if ok, err := p.Exists(ctx, "org/link.txt"); ok || err == nil {
		t.Fatalf("Exists on direct symlink: got (%v, %v), want (false, non-nil err)", ok, err)
	}
	if err := p.Delete(ctx, "org/link.txt"); err == nil {
		t.Fatal("Delete accepted direct symlink")
	}

	// Symlinked intermediate directory pointing outside root.
	if err := os.Symlink(outside, filepath.Join(root, "org", "escape")); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Get(ctx, "org/escape/secret.txt"); err == nil {
		t.Fatal("Get traversed symlinked directory")
	}
	if ok, err := p.Exists(ctx, "org/escape/secret.txt"); ok || err == nil {
		t.Fatalf("Exists on symlinked directory: got (%v, %v), want (false, non-nil err)", ok, err)
	}
	if err := p.Delete(ctx, "org/escape/secret.txt"); err == nil {
		t.Fatal("Delete traversed symlinked directory")
	}
	if _, err := p.Put(ctx, storage.PutInput{Key: "org/escape/new.txt", Body: strings.NewReader("x"), ExpectedSize: 1}); err == nil {
		t.Fatal("Put traversed symlinked directory")
	}
	// Target outside root must remain intact.
	if got, err := os.ReadFile(secretPath); err != nil || string(got) != "outside-secret" {
		t.Fatalf("outside file altered: %q %v", got, err)
	}

	// Oversized stream with declared ExpectedSize must stop reading at ExpectedSize+1.
	cr := &countingReader{remaining: 1 << 20}
	if _, err := p.Put(ctx, storage.PutInput{Key: "org/oversized", Body: cr, ExpectedSize: 5}); !errors.Is(err, ErrSizeMismatch) {
		t.Fatalf("expected ErrSizeMismatch, got %v", err)
	}
	if cr.readBytes > 6 {
		t.Fatalf("expected Local.Put to stop reading at ExpectedSize+1 (<=6 bytes), read %d", cr.readBytes)
	}
	if ok, _ := p.Exists(ctx, "org/oversized"); ok {
		t.Fatal("oversized upload kept")
	}
}

func TestS3AndAzurePutCapOversizedStreams(t *testing.T) {
	ctx := context.Background()

	s3Reader := &countingReader{remaining: 1 << 20}
	s3Store := NewS3WithClient("s3", "evidence-test", &fakeS3{}, nil)
	if _, err := s3Store.Put(ctx, storage.PutInput{Key: "org/big", Body: s3Reader, MediaType: "text/plain", ExpectedSize: 5}); !errors.Is(err, ErrSizeMismatch) {
		t.Fatalf("S3 expected ErrSizeMismatch, got %v", err)
	}
	if s3Reader.readBytes > 6 {
		t.Fatalf("expected S3.Put to stop reading at ExpectedSize+1 (<=6 bytes), read %d", s3Reader.readBytes)
	}

	azReader := &countingReader{remaining: 1 << 20}
	fakeAz := &fakeAzure{}
	azStore, err := NewAzureWithBackend("azure", "c", fakeAz, AzureAuth{Mode: "managed-identity"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := azStore.Put(ctx, storage.PutInput{Key: "org/big", Body: azReader, MediaType: "text/plain", ExpectedSize: 5}); !errors.Is(err, ErrSizeMismatch) {
		t.Fatalf("Azure expected ErrSizeMismatch, got %v", err)
	}
	if azReader.readBytes > 6 {
		t.Fatalf("expected Azure.Put to stop reading at ExpectedSize+1 (<=6 bytes), read %d", azReader.readBytes)
	}
	if len(fakeAz.deletes) != 1 || fakeAz.deletes[0] != "org/big||" {
		t.Fatalf("expected rollback delete on oversized Azure upload, got %v", fakeAz.deletes)
	}
}

// storage() threw "Unknown storage provider X" / "S3_BUCKET is required"
// on first use; the Go server installs a provider that returns the same
// error from every call, including the readiness health check.
func TestMisconfiguredProviderFailsOnUseWithTSMessage(t *testing.T) {
	for env, want := range map[string]string{
		"gcs": "Unknown storage provider gcs",
		"s3":  "S3_BUCKET is required",
	} {
		getenv := func(k string) string {
			if k == "STORAGE_PROVIDER" {
				return env
			}
			return ""
		}
		p, err := NewOrUnavailable(context.Background(), getenv)
		if err == nil || err.Error() != want || p == nil || p.Name() != env {
			t.Fatalf("%s: %v %v", env, p, err)
		}
		if err := p.HealthCheck(context.Background()); err == nil || err.Error() != want {
			t.Fatalf("%s health: %v", env, err)
		}
		if _, err := p.Get(context.Background(), "k"); err == nil || err.Error() != want {
			t.Fatalf("%s get: %v", env, err)
		}
		if _, err := p.Put(context.Background(), storage.PutInput{Key: "k", Body: strings.NewReader("x")}); err == nil || err.Error() != want {
			t.Fatalf("%s put: %v", env, err)
		}
	}
}

func TestAccountFromEndpointHandlesIPv6AndIPv4Literals(t *testing.T) {
	cases := map[string]string{
		"http://[::1]:10000/devstoreaccount1":           "devstoreaccount1",
		"http://127.0.0.1:10000/devstoreaccount1":       "devstoreaccount1",
		"https://10.0.0.5:10000/customacct":             "customacct",
		"http://localhost:10000/localacct":              "localacct",
		"https://stdingodocsprod.blob.core.windows.net": "stdingodocsprod",
	}
	for endpoint, want := range cases {
		got, err := accountFromEndpoint(endpoint)
		if err != nil || got != want {
			t.Fatalf("accountFromEndpoint(%q) = (%q, %v), want %q", endpoint, got, err, want)
		}
	}
}

func TestLocalHealthCheckDetectsReadOnlyDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses POSIX read-only directory permissions")
	}
	dir := t.TempDir()
	store, err := NewLocal(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.HealthCheck(context.Background()); err != nil {
		t.Fatalf("writable directory should pass health check: %v", err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if err := store.HealthCheck(context.Background()); err == nil {
		t.Fatal("read-only storage root must fail HealthCheck")
	}
	if err := store.ReadHealthCheck(context.Background()); err != nil {
		t.Fatalf("read-only storage root must pass ReadHealthCheck: %v", err)
	}
}

func TestS3ExistsDistinguishesNotFoundFromErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/present"):
			w.Header().Set("Content-Length", "5")
			w.WriteHeader(http.StatusOK)
		case strings.HasSuffix(r.URL.Path, "/missing"):
			w.WriteHeader(http.StatusNotFound)
		case strings.HasSuffix(r.URL.Path, "/forbidden"):
			w.WriteHeader(http.StatusForbidden)
		case strings.HasSuffix(r.URL.Path, "/error"):
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	store, err := NewS3(context.Background(), "s3", S3Settings{
		Bucket:          "test-bucket",
		Region:          "us-east-1",
		Endpoint:        srv.URL,
		AccessKeyID:     "ak",
		SecretAccessKey: "sk",
		ForcePathStyle:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	if ok, err := store.Exists(ctx, "present"); err != nil || !ok {
		t.Fatalf("200 present: got (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := store.Exists(ctx, "missing"); err != nil || ok {
		t.Fatalf("404 missing: got (%v, %v), want (false, nil)", ok, err)
	}
	if ok, err := store.Exists(ctx, "forbidden"); err == nil || ok {
		t.Fatalf("403 forbidden: got (%v, %v), want (false, non-nil err)", ok, err)
	}
	if ok, err := store.Exists(ctx, "error"); err == nil || ok {
		t.Fatalf("500 error: got (%v, %v), want (false, non-nil err)", ok, err)
	}
}
