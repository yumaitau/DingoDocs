package objstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/google/uuid"

	"dingodocs/internal/storage"
)

// Opt-in test against a real S3 API (MinIO). Set
// DINGODOCS_TEST_MINIO=http://127.0.0.1:PORT plus DINGODOCS_TEST_MINIO_USER
// and DINGODOCS_TEST_MINIO_PASSWORD. It creates (and removes) a versioned
// bucket, then exercises the provider exactly as the app does with
// STORAGE_PROVIDER=minio: Put (SHA-256, SSE AES256), Exists, Get,
// CreateDownloadURL, Delete and Destroy. Like the TS provider, every Put
// sends ServerSideEncryption: AES256, so MinIO must run with a KMS key
// (MINIO_KMS_SECRET_KEY); without one it answers 501 NotImplemented.
func TestMinIOPutGetDestroyLive(t *testing.T) {
	endpoint := os.Getenv("DINGODOCS_TEST_MINIO")
	if endpoint == "" {
		t.Skip("DINGODOCS_TEST_MINIO is not set")
	}
	ctx := context.Background()
	bucket := "dd-io-" + strings.ReplaceAll(uuid.NewString()[:13], "-", "")
	env := map[string]string{
		"STORAGE_PROVIDER": "minio", "S3_BUCKET": bucket, "S3_REGION": "us-east-1", "S3_ENDPOINT": endpoint,
		"S3_ACCESS_KEY_ID": os.Getenv("DINGODOCS_TEST_MINIO_USER"), "S3_SECRET_ACCESS_KEY": os.Getenv("DINGODOCS_TEST_MINIO_PASSWORD"),
	}
	getenv := func(k string) string { return env[k] }
	settings, err := S3SettingsFrom("minio", getenv, "")
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewS3(ctx, "minio", settings)
	if err != nil {
		t.Fatal(err)
	}
	client := p.client.(*s3.Client)
	if _, err := client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{Bucket: aws.String(bucket),
		VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusEnabled}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		out, _ := client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: aws.String(bucket)})
		if out != nil {
			for _, v := range out.Versions {
				client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bucket), Key: v.Key, VersionId: v.VersionId})
			}
			for _, m := range out.DeleteMarkers {
				client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bucket), Key: m.Key, VersionId: m.VersionId})
			}
		}
		client.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: aws.String(bucket)})
	})

	if err := p.HealthCheck(ctx); err != nil {
		t.Fatalf("health: %v", err)
	}
	body := []byte("live evidence bytes " + uuid.NewString())
	sum := sha256.Sum256(body)
	key := "org/eng/" + uuid.NewString()
	stored, err := p.Put(ctx, storage.PutInput{Key: key, Body: bytes.NewReader(body), MediaType: "text/plain", ExpectedSize: int64(len(body))})
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	if stored.Size != int64(len(body)) || stored.SHA256 != hex.EncodeToString(sum[:]) || stored.Key != key {
		t.Fatalf("stored %+v", stored)
	}
	// Size mismatch never uploads.
	if _, err := p.Put(ctx, storage.PutInput{Key: key + "-bad", Body: bytes.NewReader(body), ExpectedSize: 3}); err == nil ||
		err.Error() != "Uploaded size does not match declared size" {
		t.Fatalf("size mismatch: %v", err)
	}
	if ok, err := p.Exists(ctx, key+"-bad"); err != nil || ok {
		t.Fatalf("mismatched upload exists=%v err=%v", ok, err)
	}
	if ok, err := p.Exists(ctx, key); err != nil || !ok {
		t.Fatalf("exists=%v err=%v", ok, err)
	}
	r, err := p.Get(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(r)
	r.Close()
	if !bytes.Equal(got, body) {
		t.Fatalf("get %q", got)
	}
	signed, err := p.CreateDownloadURL(ctx, key, time.Minute, storage.DownloadURLOptions{Filename: "proof.txt", ContentType: "text/plain"})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get(signed)
	if err != nil {
		t.Fatal(err)
	}
	fetched, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Equal(fetched, body) || !strings.Contains(resp.Header.Get("Content-Disposition"), "proof.txt") {
		t.Fatalf("presigned %d %q %q", resp.StatusCode, fetched, resp.Header.Get("Content-Disposition"))
	}
	// A second version, then Destroy removes every version and marker.
	if _, err := p.Put(ctx, storage.PutInput{Key: key, Body: bytes.NewReader([]byte("v2")), ExpectedSize: -1}); err != nil {
		t.Fatal(err)
	}
	if err := p.Delete(ctx, key); err != nil {
		t.Fatal(err)
	}
	if err := p.Destroy(ctx, key); err != nil {
		t.Fatalf("destroy: %v", err)
	}
	versions, markers, err := p.storedVersions(ctx, key)
	if err != nil || len(versions)+len(markers) != 0 {
		t.Fatalf("left %v %v %v", versions, markers, err)
	}
}
