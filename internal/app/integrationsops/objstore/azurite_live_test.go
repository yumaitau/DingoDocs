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

	"github.com/google/uuid"

	"dingodocs/internal/storage"
)

// azuriteKey is Azurite's published development-account key (not a secret).
const azuriteKey = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="

// Opt-in test against Azurite. Set DINGODOCS_TEST_AZURITE=http://HOST:PORT
// (blob endpoint). Uses the connection-string path the app uses with
// AZURE_STORAGE_CONNECTION_STRING; creates and removes its own container.
func TestAzuritePutGetDownloadURLLive(t *testing.T) {
	endpoint := os.Getenv("DINGODOCS_TEST_AZURITE")
	if endpoint == "" {
		t.Skip("DINGODOCS_TEST_AZURITE is not set")
	}
	ctx := context.Background()
	container := "io-" + strings.ReplaceAll(uuid.NewString()[:13], "-", "")
	env := map[string]string{
		"AZURE_STORAGE_CONTAINER": container,
		"AZURE_STORAGE_CONNECTION_STRING": "DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=" + azuriteKey +
			";BlobEndpoint=" + endpoint + "/devstoreaccount1;",
	}
	p, err := NewAzure("azure", func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	backend := p.backend.(*sdkBackend)
	if _, err := backend.container.Create(ctx, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { backend.container.Delete(ctx, nil) })

	if err := p.HealthCheck(ctx); err != nil {
		t.Fatalf("health: %v", err)
	}
	body := []byte("azure evidence " + uuid.NewString())
	sum := sha256.Sum256(body)
	key := "org/eng/" + uuid.NewString()
	stored, err := p.Put(ctx, storage.PutInput{Key: key, Body: bytes.NewReader(body), MediaType: "image/png", ExpectedSize: int64(len(body))})
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	if stored.SHA256 != hex.EncodeToString(sum[:]) || stored.Size != int64(len(body)) {
		t.Fatalf("stored %+v", stored)
	}
	if _, err := p.Put(ctx, storage.PutInput{Key: key + "-bad", Body: bytes.NewReader(body), ExpectedSize: 2}); err == nil ||
		err.Error() != "Uploaded size does not match declared size" {
		t.Fatalf("size mismatch: %v", err)
	}
	if ok, _ := p.Exists(ctx, key+"-bad"); ok {
		t.Fatal("mismatched upload left behind")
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
	signed, err := p.CreateDownloadURL(ctx, key, time.Minute, storage.DownloadURLOptions{Filename: "proof.png", ContentType: "image/png"})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get(signed)
	if err != nil {
		t.Fatal(err)
	}
	fetched, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Equal(fetched, body) || !strings.HasPrefix(resp.Header.Get("Content-Disposition"), "attachment") {
		t.Fatalf("SAS download %d %q %q", resp.StatusCode, resp.Header.Get("Content-Disposition"), fetched)
	}
	if err := p.Destroy(ctx, key); err != nil {
		t.Fatalf("destroy: %v", err)
	}
	if ok, err := p.Exists(ctx, key); err != nil || ok {
		t.Fatalf("after destroy exists=%v err=%v", ok, err)
	}
}
