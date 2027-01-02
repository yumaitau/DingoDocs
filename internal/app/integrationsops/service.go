package integrationsops

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/integrationcrypto"
	"dingodocs/internal/outbound"
)

// Service holds the integrations-ops domain logic (ports of
// src/server/services/{webhooks,notifications,domain-events,ai,jira,ado,
// github-issues,servicenow}.ts and src/lib/api/authentication.ts
// credential management). Handlers, the events emitter and the job
// handlers all call into it.
type Service struct {
	D *app.Deps
	// Lookup overrides DNS resolution for outbound checks (tests).
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	// HTTPClient overrides the DNS-pinned outbound client (tests).
	HTTPClient *http.Client
	// PlainHTTPClient is used for the operator-trusted Ollama origin.
	PlainHTTPClient *http.Client
	Now             func() time.Time
	// AllowLoopbackHTTPForTests lets other domains' tests (via ServiceFor)
	// point Jira and friends at an httptest server on http://127.0.0.1.
	// Never set in production code.
	AllowLoopbackHTTPForTests bool

	keyOnce sync.Once
	key     []byte
	keyErr  error
}

// NewService builds the service for d.
func NewService(d *app.Deps) *Service { return &Service{D: d, Now: time.Now} }

func (s *Service) env(name string) string { return s.D.Config.Get(name) }

func (s *Service) production() bool { return s.env("NODE_ENV") == "production" }

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// encryptionKey mirrors encryptionKey(): resolved lazily so a missing
// production key fails the operation (as in TS), not startup.
func (s *Service) encryptionKey() ([]byte, error) {
	s.keyOnce.Do(func() {
		material, err := integrationcrypto.KeyMaterial(s.env)
		if err != nil {
			s.keyErr = apperr.Domain(err.Error())
			return
		}
		s.key = integrationcrypto.KeyFromMaterial(material)
	})
	return s.key, s.keyErr
}

func (s *Service) encrypt(plaintext string) (string, error) {
	k, err := s.encryptionKey()
	if err != nil {
		return "", err
	}
	return integrationcrypto.EncryptWithKey(k, plaintext)
}

func (s *Service) decrypt(value string) (string, error) {
	k, err := s.encryptionKey()
	if err != nil {
		return "", err
	}
	out, err := integrationcrypto.DecryptWithKey(k, value)
	if err != nil {
		return "", apperr.Domain("Encrypted integration value is invalid")
	}
	return out, nil
}

// auditRaw inserts an audit row exactly like the services' direct
// `db.insert(auditEvents)` calls: no request metadata and no redaction
// (e.g. integration.jira.issue_created keeps metadata.jiraKey). It uses
// Q(ctx) so it commits with the caller's transaction.
func (s *Service) auditRaw(ctx context.Context, organisationID, actorID, action, targetType, targetID string, metadata any) error {
	metadata = audit.ApplyImpersonationAny(ctx, &actorID, metadata)
	var meta []byte
	if metadata == nil {
		meta = []byte("{}")
	} else {
		var err error
		if meta, err = marshalJS(metadata); err != nil {
			return err
		}
	}
	_, err := s.D.DB.Q(ctx).Exec(ctx, `insert into audit_events
(organisation_id, actor_id, action, target_type, target_id, metadata)
values ($1, $2, $3, $4, $5, $6)`, nullable(organisationID), nullable(actorID), action, targetType, nullable(targetID), meta)
	return err
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// marshalJS encodes like JSON.stringify (no HTML escaping).
func marshalJS(v any) ([]byte, error) {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return []byte(strings.TrimSuffix(b.String(), "\n")), nil
}

// domainURLError turns a refused outbound URL into a user-facing domain
// error (the TS OutboundUrlError message reached the UI via
// userFacingError; on /api/v1 it is a 500 either way).
func domainURLError(err error) error {
	var urlErr *outbound.URLError
	if errors.As(err, &urlErr) {
		return apperr.Domain(urlErr.Message).WithCause(err)
	}
	return err
}

// IsSafeInternalPath mirrors src/lib/security/internal-path.ts.
func IsSafeInternalPath(value string) bool {
	if !strings.HasPrefix(value, "/") || len(value) > 2048 {
		return false
	}
	if strings.Contains(value, "\\") || strings.Contains(value, "://") {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	u, err := url.Parse("https://dingodocs.invalid" + value)
	if err != nil || u.Host != "dingodocs.invalid" || u.User != nil {
		return false
	}
	return strings.HasPrefix(u.Path, "/") && !strings.HasPrefix(u.Path, "//") && !strings.HasPrefix(value, "//")
}
