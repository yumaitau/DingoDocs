package importsexchange

// Scanner sources are stored as immutable internal evidence in the SAME
// transaction as the import run (uploadEvidenceWith + onStored in
// src/server/services/evidence.ts). When the findings domain installs an
// Evidence port with UploadWith (rewrite/findings port.go), uploadSource
// delegates to it. Until then a faithful copy of uploadEvidenceWith below
// is used. Its storage provider is d.Storage (integrations-ops); without
// it only STORAGE_PROVIDER=local works, any other provider fails closed
// instead of silently writing to LOCAL_STORAGE_ROOT.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"dingodocs/internal/app"
	"dingodocs/internal/app/importsexchange/scanner"
	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
	"dingodocs/internal/storage"
)

var allowedMediaTypes = map[string]bool{
	"image/png": true, "image/jpeg": true, "image/webp": true, "video/mp4": true,
	"text/plain": true, "text/csv": true, "application/json": true, "application/xml": true,
	"application/pdf": true, "application/zip": true,
	"application/vnd.openxmlformats-officedocument.wordprocessingml.document": true,
	"application/vnd.tcpdump.pcap":                                            true, "application/yaml": true,
}

const (
	defaultMaxUploadBytes  = 104_857_600
	absoluteMaxUploadBytes = 1_073_741_824
)

var digitsOnly = regexp.MustCompile(`^[0-9]+$`)

// maxUploadBytes mirrors maxUploadBytes() (src/lib/security/upload.ts).
func maxUploadBytes(d *app.Deps) (int64, error) {
	raw := d.Config.Get("MAX_UPLOAD_BYTES")
	if raw == "" {
		return defaultMaxUploadBytes, nil
	}
	if !digitsOnly.MatchString(raw) {
		return 0, apperr.Domain("MAX_UPLOAD_BYTES is invalid")
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 1 || n > absoluteMaxUploadBytes {
		return 0, apperr.Domain("MAX_UPLOAD_BYTES is invalid")
	}
	return n, nil
}

var unsafeFilenameChars = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// safeUploadFilename mirrors safeUploadFilename (slice(0,120) counts UTF-16
// units, but the result is ASCII only, so bytes are equivalent).
func safeUploadFilename(filename string) string {
	safe := unsafeFilenameChars.ReplaceAllString(norm.NFKC.String(filename), "-")
	if len(safe) > 120 {
		safe = safe[:120]
	}
	if safe == "" {
		return "evidence"
	}
	return safe
}

// detectMediaType mirrors detectMediaType.
func detectMediaType(b []byte) string {
	has := func(sig ...byte) bool { return bytes.HasPrefix(b, sig) }
	ascii := func(start, end int) string {
		if len(b) < start {
			return ""
		}
		if end > len(b) {
			end = len(b)
		}
		return string(b[start:end])
	}
	switch {
	case has(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a):
		return "image/png"
	case has(0xff, 0xd8, 0xff):
		return "image/jpeg"
	case ascii(0, 4) == "RIFF" && ascii(8, 12) == "WEBP":
		return "image/webp"
	case ascii(0, 4) == "%PDF":
		return "application/pdf"
	case has(0x50, 0x4b, 0x03, 0x04):
		return "application/zip"
	case ascii(4, 8) == "ftyp":
		return "video/mp4"
	case has(0xd4, 0xc3, 0xb2, 0xa1), has(0xa1, 0xb2, 0xc3, 0xd4), has(0x0a, 0x0d, 0x0d, 0x0a):
		return "application/vnd.tcpdump.pcap"
	}
	if bytes.IndexByte(b, 0) >= 0 || !utf8.Valid(b) {
		return "application/octet-stream"
	}
	decoded := strings.TrimPrefix(string(b), "\ufeff")
	trimmed := scanner.TrimStart(decoded)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		if _, err := scanner.ParseJSON(decoded); err == nil {
			return "application/json"
		}
		return "text/plain"
	}
	if strings.HasPrefix(trimmed, "<") {
		return "application/xml"
	}
	return "text/plain"
}

// validateContentSignature mirrors validateContentSignature.
func validateContentSignature(b []byte, declared string) error {
	lower := strings.ToLower(declared)
	detected := detectMediaType(b)
	compatible := detected == lower ||
		(detected == "application/zip" && (lower == "application/zip" || lower == "application/vnd.openxmlformats-officedocument.wordprocessingml.document")) ||
		(detected == "text/plain" && (lower == "text/plain" || lower == "text/csv" || lower == "application/yaml"))
	if !compatible {
		return apperr.Domain("File content does not match declared media type " + declared)
	}
	return nil
}

// mediaTypeForImport mirrors mediaTypeForImport (data-exchange.ts).
func mediaTypeForImport(filename string, b []byte) string {
	if strings.HasSuffix(strings.ToLower(filename), ".csv") {
		return "text/csv"
	}
	source := lossyUTF8(b)
	if strings.HasPrefix(scanner.TrimStart(source), "<") {
		return "application/xml"
	}
	if _, err := scanner.ParseJSON(source); err == nil {
		return "application/json"
	}
	return "text/plain"
}

// lossyUTF8 is new TextDecoder("utf-8").decode(bytes): BOM stripped,
// invalid sequences replaced with U+FFFD.
func lossyUTF8(b []byte) string {
	b = bytes.TrimPrefix(b, []byte("\ufeff"))
	if utf8.Valid(b) {
		return string(b)
	}
	var out strings.Builder
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		out.WriteRune(r)
		b = b[size:]
	}
	return out.String()
}

// evidenceRecord is the stored source evidence (subset the callers use).
type evidenceRecord struct {
	ID               string
	ClientID         string
	OriginalFilename string
	SHA256           string
	Classification   string
	Immutable        bool
}

type uploadInput struct {
	EngagementID string
	Filename     string
	MediaType    string
	Bytes        []byte
}

// evidenceUploader is the findings Evidence port extension (UploadWith
// mirrors uploadEvidenceWith with an onStored hook run in the evidence
// transaction). Declared here structurally so this package never imports
// findings.
type evidenceUploader interface {
	UploadWith(ctx context.Context, a app.EvidenceActor, in app.EvidenceUpload,
		onStored func(ctx context.Context, row app.EvidenceRecord) error) (app.EvidenceRecord, error)
}

// uploadSource mirrors uploadEvidenceWith for scanner sources:
// classification "internal", allowDuplicate, canViewRestricted. onStored
// runs inside the evidence transaction (tenant scope on ctx).
func (s *service) uploadSource(ctx context.Context, actor authz.Actor, in uploadInput, onStored func(ctx context.Context, row evidenceRecord) error) error {
	if uploader, ok := s.d.Services.Evidence().(evidenceUploader); ok {
		_, err := uploader.UploadWith(ctx, app.EvidenceActor{
			OrganisationID: actor.OrganisationID, UserID: actor.UserID, CanViewRestricted: true, ServiceAccountID: actor.ServiceAccountID,
		}, app.EvidenceUpload{
			EngagementID: in.EngagementID, Filename: in.Filename, MediaType: in.MediaType,
			Body: bytes.NewReader(in.Bytes), Size: int64(len(in.Bytes)), Classification: "internal", AllowDuplicate: true,
		}, func(ctx context.Context, row app.EvidenceRecord) error {
			return onStored(ctx, evidenceRecord{ID: row.ID, OriginalFilename: row.Filename, SHA256: row.SHA256, Classification: row.Classification})
		})
		return err
	}
	return s.uploadSourceLocal(ctx, actor, in, onStored)
}

// uploadSourceLocal is the in-package copy of uploadEvidenceWith used while
// the Evidence port has no UploadWith. TODO(findings): delete at integration.
func (s *service) uploadSourceLocal(ctx context.Context, actor authz.Actor, in uploadInput, onStored func(ctx context.Context, row evidenceRecord) error) error {
	// storage() is the default argument of uploadEvidenceWith: resolved first.
	provider, err := s.storage()
	if err != nil {
		return err
	}
	max, err := maxUploadBytes(s.d)
	if err != nil {
		return err
	}
	if size := int64(len(in.Bytes)); size <= 0 || size > max {
		return apperr.Domain(fmt.Sprintf("File must be between 1 byte and %d bytes", max))
	}
	if !allowedMediaTypes[strings.ToLower(in.MediaType)] {
		return apperr.Domain("File type is not permitted")
	}
	safeName := safeUploadFilename(in.Filename)
	objectKey := time.Now().UTC().Format("2006-01-02") + "/" + newUUID() + "-" + safeName
	if err := validateContentSignature(in.Bytes, in.MediaType); err != nil {
		return err
	}

	// Two short tenant transactions around the storage write.
	var clientID string
	var retentionUntil *time.Time
	err = s.d.DB.WithTenant(ctx, actor.OrganisationID, func(ctx context.Context) error {
		var status string
		var archivedAt *time.Time
		err := s.d.DB.Q(ctx).QueryRow(ctx, `select e.client_id, e.status, e.archived_at from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1`, in.EngagementID, actor.OrganisationID).Scan(&clientID, &status, &archivedAt)
		if isNoRows(err) {
			// EvidenceScopeError is not mapped by apiError (a 500); actions
			// show its message.
			return apperr.Domain("Evidence is not available in the active organisation")
		}
		if err != nil {
			return err
		}
		if err := assertWritable(status, archivedAt); err != nil {
			return err
		}
		retentionUntil = s.evidenceRetention(ctx, actor.OrganisationID, clientID)
		return nil
	})
	if err != nil {
		return err
	}

	scannerConfigured := s.d.Config.Get("MALWARE_SCAN_URL") != ""
	key := actor.OrganisationID + "/" + clientID + "/" + in.EngagementID + "/" + objectKey
	stored, err := provider.Put(ctx, storage.PutInput{Key: key, Body: bytes.NewReader(in.Bytes), MediaType: in.MediaType, ExpectedSize: int64(len(in.Bytes))})
	if err != nil {
		return err
	}
	err = s.d.DB.WithTenant(ctx, actor.OrganisationID, func(ctx context.Context) error {
		q := s.d.DB.Q(ctx)
		scanStatus, scanResult := "pending", "{}"
		if !scannerConfigured {
			scanStatus = "unavailable"
			scanResult = `{"engine":"not-configured","scannedAt":"` + jsNow() + `"}`
		}
		encryption := stored.EncryptionMetadata
		if encryption == nil {
			encryption = map[string]string{}
		}
		encryptionJSON, _ := json.Marshal(encryption)
		row := evidenceRecord{ClientID: clientID, OriginalFilename: safeName, SHA256: stored.SHA256, Classification: "internal"}
		err := q.QueryRow(ctx, `insert into evidence (organisation_id, client_id, engagement_id, parent_id, original_filename,
  storage_provider, storage_key, media_type, size_bytes, sha256, uploaded_by, classification, restrictions,
  retention_until, encryption_metadata, version, malware_scan_status, malware_scan_result)
values ($1, $2, $3, null, $4, $5, $6, $7, $8, $9, $10, 'internal', '{}'::jsonb, $11, $12::jsonb, 1, $13, $14::jsonb)
returning id`, actor.OrganisationID, clientID, in.EngagementID, safeName, provider.Name(), stored.Key,
			strings.ToLower(in.MediaType), stored.Size, stored.SHA256, nullable(actor.UserID), retentionUntil,
			string(encryptionJSON), scanStatus, scanResult).Scan(&row.ID)
		if err != nil {
			return err
		}
		if _, err := q.Exec(ctx, `insert into background_jobs (organisation_id, type, payload, idempotency_key)
values ($1, 'evidence.scan', $2::jsonb, $3)`, actor.OrganisationID, `{"evidenceId":"`+row.ID+`"}`, "evidence.scan:"+row.ID); err != nil {
			return err
		}
		if err := insertAudit(ctx, s.d, auditRow{
			OrganisationID: actor.OrganisationID, ActorID: actor.UserID, Action: "evidence.uploaded",
			TargetType: "evidence", TargetID: row.ID,
			Metadata: orderedJSON("engagementId", in.EngagementID, "classification", "internal", "sha256", stored.SHA256, "version", 1),
		}); err != nil {
			return err
		}
		return onStored(ctx, row)
	})
	if err != nil {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if d, ok := provider.(storage.Destroyer); ok {
			_ = d.Destroy(cleanupCtx, stored.Key)
		} else {
			_ = provider.Delete(cleanupCtx, stored.Key)
		}
	}
	return err
}

// evidenceRetention mirrors readClientReportDefaults + retentionUntilFromPolicy
// (errors yield no retention date).
func (s *service) evidenceRetention(ctx context.Context, organisationID, clientID string) *time.Time {
	var days *float64
	err := s.d.DB.Q(ctx).QueryRow(ctx, `select case when jsonb_typeof(retention_policy->'evidenceDays') = 'number'
  then (retention_policy->>'evidenceDays')::float8 end
from clients where id = $1 and organisation_id = $2 and deleted_at is null limit 1`, clientID, organisationID).Scan(&days)
	if err != nil || days == nil || math.IsNaN(*days) || math.IsInf(*days, 0) || *days <= 0 || *days > 36500 {
		return nil
	}
	t := time.Now().Add(time.Duration(*days * float64(24*time.Hour)))
	return &t
}

// storage mirrors storage() in src/lib/storage/index.ts. d.Storage is the
// real provider (integrations-ops). Without it only the local provider can
// be built here; s3/minio/r2/azure fail closed (never divert evidence to
// local disk) and unknown names throw like the TS selector.
// integrationsops.Provide always installs d.Storage in the server; the
// fallback serves package tests that build Deps without it.
func (s *service) storage() (storage.Provider, error) {
	if s.d.Storage != nil {
		return s.d.Storage, nil
	}
	// An empty value is treated as unset (os.Getenv cannot tell them apart).
	switch name := s.d.Config.GetDefault("STORAGE_PROVIDER", "local"); name {
	case "local":
		return &localStorage{root: s.d.Config.GetDefault("LOCAL_STORAGE_ROOT", "./storage/data")}, nil
	case "s3", "minio", "r2", "azure", "azure-blob":
		return nil, apperr.ServerFault("Storage provider " + name + " is not available")
	default:
		return nil, apperr.ServerFault("Unknown storage provider " + name)
	}
}

// localStorage mirrors LocalStorageProvider.put/delete for the fallback.
type localStorage struct{ root string }

var storageKeyPattern = regexp.MustCompile(`^[a-zA-Z0-9/_.-]+$`)

func (l *localStorage) Name() string { return "local" }

func (l *localStorage) pathFor(key string) (string, error) {
	root, err := filepath.Abs(l.root)
	if err != nil {
		return "", err
	}
	if key == "" || strings.HasPrefix(key, "/") || !storageKeyPattern.MatchString(key) {
		return "", errors.New("Invalid storage key")
	}
	for _, segment := range strings.Split(key, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return "", errors.New("Invalid storage key")
		}
	}
	path := filepath.Join(root, key)
	if !strings.HasPrefix(path, root+string(filepath.Separator)) {
		return "", errors.New("Storage key escapes configured root")
	}
	return path, nil
}

func (l *localStorage) checkNoSymlinks(root, key string) error {
	cur := root
	for _, seg := range strings.Split(key, "/") {
		cur = filepath.Join(cur, seg)
		st, err := os.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return errors.New("Storage path must not traverse symbolic links")
		}
	}
	return nil
}

func (l *localStorage) Put(_ context.Context, in storage.PutInput) (storage.StoredObject, error) {
	path, err := l.pathFor(in.Key)
	if err != nil {
		return storage.StoredObject{}, err
	}
	root, err := filepath.Abs(l.root)
	if err != nil {
		return storage.StoredObject{}, err
	}
	if err := l.checkNoSymlinks(root, in.Key); err != nil {
		return storage.StoredObject{}, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return storage.StoredObject{}, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return storage.StoredObject{}, err
	}
	hash := sha256.New()
	src := in.Body
	if in.ExpectedSize >= 0 && in.ExpectedSize < math.MaxInt64 {
		src = io.LimitReader(in.Body, in.ExpectedSize+1)
	}
	size, err := io.Copy(io.MultiWriter(f, hash), src)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && in.ExpectedSize >= 0 && in.ExpectedSize != size {
		err = errors.New("Uploaded size does not match declared size")
	}
	if err != nil {
		_ = os.Remove(path)
		return storage.StoredObject{}, err
	}
	return storage.StoredObject{Key: in.Key, Size: size, SHA256: hex.EncodeToString(hash.Sum(nil)), MediaType: in.MediaType}, nil
}

func (l *localStorage) Get(_ context.Context, key string) (io.ReadCloser, error) {
	path, err := l.pathFor(key)
	if err != nil {
		return nil, err
	}
	root, err := filepath.Abs(l.root)
	if err != nil {
		return nil, err
	}
	if err := l.checkNoSymlinks(root, key); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if info.IsDir() {
		_ = f.Close()
		return nil, fs.ErrNotExist
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("Storage path is not a regular file")
	}
	return f, nil
}

func (l *localStorage) Delete(_ context.Context, key string) error {
	path, err := l.pathFor(key)
	if err != nil {
		return err
	}
	root, err := filepath.Abs(l.root)
	if err != nil {
		return err
	}
	if err := l.checkNoSymlinks(root, key); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (l *localStorage) Exists(_ context.Context, key string) (bool, error) {
	path, err := l.pathFor(key)
	if err != nil {
		return false, err
	}
	root, err := filepath.Abs(l.root)
	if err != nil {
		return false, err
	}
	if err := l.checkNoSymlinks(root, key); err != nil {
		return false, nil
	}
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular(), nil
}

func (l *localStorage) HealthCheck(context.Context) error { return os.MkdirAll(l.root, 0o700) }
