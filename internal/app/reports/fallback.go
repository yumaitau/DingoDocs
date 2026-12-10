package reports

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"dingodocs/internal/app"
	"dingodocs/internal/db"
	"dingodocs/internal/logx"
	"dingodocs/internal/storage"
)

// TODO(integrations-ops): everything in this file is a stop-gap used only
// while d.Storage / the Jobs port are nil on the parallel reports branch.
// Once integrations-ops provides them, the real implementations are used
// and these paths are dead code (the integrator may delete the file).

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
	p := filepath.Join(l.root, key)
	if p != l.root && !strings.HasPrefix(p, l.root+string(os.PathSeparator)) {
		return "", errors.New("Storage key escapes configured root")
	}
	return p, nil
}

func (l *localStore) Name() string { return "local" }

func (l *localStore) Put(_ context.Context, in storage.PutInput) (storage.StoredObject, error) {
	p, err := l.pathFor(in.Key)
	if err != nil {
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
	n, err := io.Copy(io.MultiWriter(f, h), in.Body)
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
	return os.Open(p)
}

func (l *localStore) Delete(_ context.Context, key string) error {
	p, err := l.pathFor(key)
	if err != nil {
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
	_, err = os.Stat(p)
	return err == nil, nil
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
// exists: after the queueing transaction commits it claims the job rows for
// the version (status queued → running, same columns the Go dispatcher
// writes) and runs the report.generate handler in a goroutine.
// background_jobs has no RLS: system path.
func (s *Service) runQueuedJobInline(versionID string) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		ctx = db.WithoutScope(ctx)
		rows, err := s.DB.System().Query(ctx, `update background_jobs set status = 'running', locked_at = now(), attempts = attempts + 1
where type = 'report.generate' and status = 'queued' and payload->>'reportVersionId' = $1 returning id::text, payload`, versionID)
		if err != nil {
			logx.Error("job.claim_failed", map[string]any{"lane": "reports-inline", "errorMessage": err.Error()})
			return
		}
		type job struct {
			id      string
			payload map[string]any
		}
		var jobs []job
		for rows.Next() {
			var j job
			if err := rows.Scan(&j.id, &j.payload); err == nil {
				jobs = append(jobs, j)
			}
		}
		rows.Close()
		for _, j := range jobs {
			err := s.HandleJob(ctx, j.payload)
			if err == nil {
				_, _ = s.DB.System().Exec(ctx, `update background_jobs set status = 'completed', completed_at = now(), locked_at = null where id = $1`, j.id)
				logx.Info("job.completed", map[string]any{"jobId": j.id, "jobType": "report.generate"})
				continue
			}
			_, _ = s.DB.System().Exec(ctx, `update background_jobs set status = 'dead_letter', failed_at = now(), locked_at = null, last_error = left($2, 2000) where id = $1`, j.id, err.Error())
			logx.Error("job.failed", map[string]any{"jobId": j.id, "jobType": "report.generate", "errorMessage": err.Error()})
		}
	}()
}

// HandleJob validates a report.generate payload (src/lib/jobs/service.ts)
// and runs generateReportJob.
func (s *Service) HandleJob(ctx context.Context, payload map[string]any) error {
	versionID, ok := payload["reportVersionId"].(string)
	raw, isList := payload["formats"].([]any)
	if !ok || !isList {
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
	return s.GenerateJob(ctx, versionID, formats)
}
