package reports

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/app"
	"dingodocs/internal/db"
	"dingodocs/internal/jobs"
	"dingodocs/internal/logx"
	"dingodocs/internal/storage"
)

// Everything in this file is used only when d.Storage / the Jobs port are
// nil (package tests); the server always has both from integrationsops.

var storageKeyPattern = regexp.MustCompile(`^[a-zA-Z0-9/_.-]+$`)

// localStore mirrors LocalStorageProvider (same root, key rules, sha256).
type localStore struct{ root string }

func newLocalStore(root string) (*localStore, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	return &localStore{root: abs}, nil
}

func (l *localStore) pathFor(key string) (string, error) {
	if key == "" || strings.HasPrefix(key, "/") || !storageKeyPattern.MatchString(key) {
		return "", errors.New("Invalid storage key")
	}
	for _, seg := range strings.Split(key, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", errors.New("Invalid storage key")
		}
	}
	p := filepath.Join(l.root, filepath.FromSlash(key))
	if !strings.HasPrefix(p, l.root+string(os.PathSeparator)) {
		return "", errors.New("Storage key escapes configured root")
	}
	return p, nil
}

func (l *localStore) checkNoSymlinks(key string) error {
	cur := l.root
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

func (l *localStore) Name() string { return "local" }

func (l *localStore) Put(_ context.Context, in storage.PutInput) (storage.StoredObject, error) {
	p, err := l.pathFor(in.Key)
	if err != nil {
		return storage.StoredObject{}, err
	}
	if err := l.checkNoSymlinks(in.Key); err != nil {
		return storage.StoredObject{}, err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return storage.StoredObject{}, err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return storage.StoredObject{}, err
	}
	h := sha256.New()
	src := in.Body
	if in.ExpectedSize >= 0 && in.ExpectedSize < math.MaxInt64 {
		src = io.LimitReader(in.Body, in.ExpectedSize+1)
	}
	n, err := io.Copy(io.MultiWriter(f, h), src)
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil && in.ExpectedSize >= 0 && in.ExpectedSize != n {
		err = errors.New("Uploaded size does not match declared size")
	}
	if err != nil {
		_ = os.Remove(p)
		return storage.StoredObject{}, err
	}
	return storage.StoredObject{Key: in.Key, Size: n, SHA256: hex.EncodeToString(h.Sum(nil)), MediaType: in.MediaType}, nil
}

func (l *localStore) Get(_ context.Context, key string) (io.ReadCloser, error) {
	p, err := l.pathFor(key)
	if err != nil {
		return nil, err
	}
	if err := l.checkNoSymlinks(key); err != nil {
		return nil, err
	}
	f, err := os.Open(p)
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

func (l *localStore) Delete(_ context.Context, key string) error {
	p, err := l.pathFor(key)
	if err != nil {
		return err
	}
	if err := l.checkNoSymlinks(key); err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (l *localStore) Exists(_ context.Context, key string) (bool, error) {
	p, err := l.pathFor(key)
	if err != nil {
		return false, err
	}
	if err := l.checkNoSymlinks(key); err != nil {
		return false, nil
	}
	info, err := os.Lstat(p)
	if err != nil {
		return false, nil
	}
	return info.Mode().IsRegular(), nil
}

func (l *localStore) HealthCheck(context.Context) error {
	if err := os.MkdirAll(l.root, 0o700); err != nil {
		return err
	}
	_, err := os.Stat(l.root)
	return err
}

// storageFor returns d.Storage, or the local fallback for STORAGE_PROVIDER
// local (the default) when integrations-ops has not provided one.
func storageFor(d *app.Deps) func() storage.Provider {
	var fallback storage.Provider
	return func() storage.Provider {
		if d.Storage != nil {
			return d.Storage
		}
		if fallback != nil {
			return fallback
		}
		if p := d.Config.GetDefault("STORAGE_PROVIDER", "local"); p != "local" {
			return nil
		}
		l, err := newLocalStore(d.Config.GetDefault("LOCAL_STORAGE_ROOT", "./storage/data"))
		if err != nil {
			return nil
		}
		fallback = l
		return fallback
	}
}

// runQueuedJobInline is the fallback worker used only when no Jobs port
// exists. After the queueing transaction commits it drains report.generate
// jobs through the same fenced queue functions the Go dispatcher uses
// (jobs.Claim / Complete / Fail), so attempts, max_attempts, retry backoff
// (min(3600, 2^attempts*15)s) and dead-lettering match
// src/lib/jobs/service.ts. A retried job is picked up again by a timer
// after its backoff. background_jobs has no RLS: system path.
func (s *Service) runQueuedJobInline(string) {
	pool := s.DB.Pool
	if pool == nil {
		return
	}
	go s.drainReportJobs(pool)
}

var reportJobFilter = jobs.TypeFilter{Types: []string{"report.generate"}}

func (s *Service) drainReportJobs(pool *pgxpool.Pool) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(jobs.LeaseSeconds())*time.Second)
	defer cancel()
	ctx = db.WithoutScope(ctx)
	for {
		claimed, err := jobs.Claim(ctx, pool, reportJobFilter, 4)
		if err != nil {
			logx.Error("job.claim_failed", map[string]any{"lane": "reports-inline", "errorType": fmt.Sprintf("%T", err)})
			return
		}
		if len(claimed) == 0 {
			return
		}
		for _, job := range claimed {
			s.runReportJob(ctx, pool, job)
		}
	}
}

func (s *Service) runReportJob(ctx context.Context, pool *pgxpool.Pool, job jobs.Job) {
	err := func() (err error) {
		defer func() {
			if recovered := recover(); recovered != nil {
				err = fmt.Errorf("job panicked: %v", recovered)
			}
		}()
		return s.HandleJobForOrg(ctx, job.OrganisationID, job.Payload)
	}()
	if err == nil {
		if _, cerr := jobs.Complete(ctx, pool, job); cerr != nil {
			logx.Error("job.complete_failed", map[string]any{"jobId": job.ID, "jobType": job.Type})
		}
		logx.Info("job.completed", map[string]any{"jobId": job.ID, "jobType": job.Type, "attempt": job.Attempts, "lane": "reports-inline"})
		return
	}
	terminal, applied, ferr := jobs.Fail(ctx, pool, job, err.Error())
	logx.Error("job.failed", map[string]any{"jobId": job.ID, "jobType": job.Type, "attempt": job.Attempts, "terminal": terminal, "fenced": !applied, "lane": "reports-inline"})
	if ferr == nil && applied && !terminal {
		delay := s.retryDelay(job.Attempts)
		time.AfterFunc(delay, func() { s.drainReportJobs(pool) })
	}
}

// retryDelay is jobs.RetryDelay unless a test overrides it.
func (s *Service) retryDelay(attempts int) time.Duration {
	if s.RetryDelay != nil {
		return s.RetryDelay(attempts)
	}
	return jobs.RetryDelay(attempts)
}

// HandleJob validates a report.generate payload (src/lib/jobs/service.ts)
// and runs generateReportJob.
func (s *Service) HandleJob(ctx context.Context, payload map[string]any) error {
	return s.HandleJobForOrg(ctx, "", payload)
}

// HandleJobForOrg validates a report.generate payload and scopes execution to
// organisationID when provided by the job dispatcher.
func (s *Service) HandleJobForOrg(ctx context.Context, organisationID string, payload map[string]any) error {
	versionID, ok := payload["reportVersionId"].(string)
	raw, isList := payload["formats"].([]any)
	if !ok || !isList || len(raw) == 0 || (organisationID != "" && !db.IsUUID(organisationID)) {
		return errors.New("Report generation job payload is invalid")
	}
	formats := make([]string, 0, len(raw))
	for _, f := range raw {
		str, _ := f.(string)
		if !IsFormat(str) {
			return errors.New("Report generation job payload is invalid")
		}
		formats = append(formats, str)
	}
	renderToken, _ := payload["renderToken"].(string)
	return s.generateJobFenced(ctx, organisationID, versionID, renderToken, renderToken == "", formats)
}
