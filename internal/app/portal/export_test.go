package portal

// Bridges the internal DB fixture to the external portal_test package (the
// HTTP tests import internal/server, which imports this package).

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"os"
	"testing"

	"dingodocs/internal/app"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/events"
	"dingodocs/internal/integrationcrypto"
	"dingodocs/internal/outbound"
)

// Fixture is the exported view of the seeded test tenant.
type Fixture struct {
	IDs      map[string]string
	Recorder *events.Recorder
	f        *fixture
}

// SetupFixture seeds the portal tenant (skips without TEST_DATABASE_URL).
func SetupFixture(t *testing.T) *Fixture {
	f := setup(t)
	return &Fixture{IDs: f.ids, Recorder: f.recorder, f: f}
}

// UseDeps points the fixture at another Deps (same database).
func (x *Fixture) UseDeps(d *app.Deps) { x.f.d = d; x.f.svc = &Service{D: d} }

// FakeReports is the test Reports port.
func FakeReports(d *app.Deps) app.Reports { return fakeReports{d} }

// DB is the fixture's database.
func (x *Fixture) DB() *db.DB { return x.f.d.DB }

// Ctx is a background context.
func (x *Fixture) Ctx() context.Context { return x.f.ctx }

// FakeEvidence is a minimal app.Evidence for the upload action: it inserts
// a clean client_visible evidence row (the real port is findings').
type FakeEvidence struct {
	D        *app.Deps
	Uploaded []app.EvidenceUpload
}

func (e *FakeEvidence) ScopedActor(_ context.Context, organisationID, userID string, _ []authz.Role) (app.EvidenceActor, error) {
	return app.EvidenceActor{OrganisationID: organisationID, UserID: userID}, nil
}

func (e *FakeEvidence) AccessCondition(app.EvidenceViewer, string, app.ArgAdder) string {
	return "true"
}

func (e *FakeEvidence) Upload(ctx context.Context, a app.EvidenceActor, in app.EvidenceUpload) (app.EvidenceRecord, error) {
	return e.UploadWith(ctx, a, in, nil)
}

func (e *FakeEvidence) UploadWith(ctx context.Context, a app.EvidenceActor, in app.EvidenceUpload,
	onStored func(ctx context.Context, row app.EvidenceRecord) error) (app.EvidenceRecord, error) {
	body, err := io.ReadAll(in.Body)
	if err != nil {
		return app.EvidenceRecord{}, err
	}
	in.Body = nil
	sum := sha256.Sum256(append(body, []byte(newID())...))
	rec := app.EvidenceRecord{EngagementID: in.EngagementID, Filename: in.Filename, MediaType: in.MediaType,
		SHA256: hex.EncodeToString(sum[:]), Classification: in.Classification, Size: int64(len(body))}
	err = e.D.DB.WithTenant(ctx, a.OrganisationID, func(ctx context.Context) error {
		if err := e.D.DB.Q(ctx).QueryRow(ctx, `insert into evidence (organisation_id, client_id, engagement_id, original_filename, storage_provider, storage_key,
media_type, size_bytes, sha256, uploaded_by, classification, malware_scan_status)
select e.organisation_id, e.client_id, e.id, $3, 'local', $4, $5, $6, $7, $8, $9, 'clean' from engagements e where e.id = $1 and e.organisation_id = $2
returning id`, in.EngagementID, a.OrganisationID, in.Filename, a.OrganisationID+"/"+newID(), in.MediaType, rec.Size, rec.SHA256, a.UserID, in.Classification).Scan(&rec.ID); err != nil {
			return err
		}
		if onStored != nil {
			return onStored(ctx, rec)
		}
		return nil
	})
	if err != nil {
		return app.EvidenceRecord{}, err
	}
	e.Uploaded = append(e.Uploaded, in)
	return rec, nil
}

// EncryptJiraConfig encrypts like encryptIntegrationSecret (v1.iv.tag.ct,
// base64url, AES-256-GCM, key = SHA-256 of the process key material).
func EncryptJiraConfig(t *testing.T, plaintext string) string {
	t.Helper()
	material, err := integrationcrypto.KeyMaterial(os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	k := sha256.Sum256([]byte(material))
	block, _ := aes.NewCipher(k[:])
	gcm, _ := cipher.NewGCM(block)
	iv := make([]byte, 12)
	_, _ = rand.Read(iv)
	sealed := gcm.Seal(nil, iv, []byte(plaintext), nil)
	ct, tag := sealed[:len(sealed)-gcm.Overhead()], sealed[len(sealed)-gcm.Overhead():]
	enc := base64.RawURLEncoding.EncodeToString
	return "v1." + enc(iv) + "." + enc(tag) + "." + enc(ct)
}

// AllowLoopbackJira lets the Jira push reach an httptest server.
func AllowLoopbackJira(t *testing.T) {
	old := jiraOutbound
	jiraOutbound = outbound.Options{AllowHTTP: true, AllowLoopback: true}
	t.Cleanup(func() { jiraOutbound = old })
}

// Exec runs SQL as the owner.
func (x *Fixture) Exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := x.f.d.DB.System().Exec(x.f.ctx, sql, args...); err != nil {
		t.Fatalf("%v\n%s", err, sql)
	}
}

// AddUser registers a user id for fixture cleanup.
func (x *Fixture) AddUser(id string) { x.f.users = append(x.f.users, id) }

// NewID is a random UUID v4.
func NewID() string { return newID() }
