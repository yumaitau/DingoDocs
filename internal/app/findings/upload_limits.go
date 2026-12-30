package findings

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"dingodocs/internal/apperr"
)

const (
	// DefaultMaxEvidenceBytesPerOrg is the default per-organisation active
	// evidence storage quota (10 GiB). Operators can raise it or set
	// MAX_EVIDENCE_BYTES_PER_ORG=0 to disable the quota.
	DefaultMaxEvidenceBytesPerOrg int64 = 10 * 1024 * 1024 * 1024
	maxEvidenceQuotaCapBytes      int64 = 9_007_199_254_740_991

	// DefaultMaxEvidenceUploadsPerMinute is the default per-actor evidence
	// upload rate limit within a 60-second window. Setting
	// MAX_EVIDENCE_UPLOADS_PER_MINUTE=0 disables upload rate limiting.
	DefaultMaxEvidenceUploadsPerMinute = 60
	maxEvidenceUploadsPerMinuteCap     = 10_000
	uploadRateWindowSeconds            = 60
	maxUploadRateEntries               = 50_000
)

// StorageQuotaExceededError returns a 413 error when an evidence upload would
// exceed the organisation's configured storage quota. Client-facing callers
// receive a generic message without internal configuration details.
func StorageQuotaExceededError(limitBytes int64, clientFacing bool) *apperr.Error {
	msg := fmt.Sprintf("Organisation evidence storage quota exceeded (%s limit). Ask an administrator to purge expired evidence or raise MAX_EVIDENCE_BYTES_PER_ORG.", formatQuotaBytes(limitBytes))
	if clientFacing {
		msg = "Evidence storage quota has been reached. Please contact the assessment team."
	}
	return &apperr.Error{
		Status:  413,
		Code:    "storage_quota_exceeded",
		Message: msg,
		Name:    "StorageQuotaExceededError",
	}
}

func formatQuotaBytes(n int64) string {
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
	)
	switch {
	case n >= gib && n%gib == 0:
		return fmt.Sprintf("%d GiB", n/gib)
	case n >= mib && n%mib == 0:
		return fmt.Sprintf("%d MiB", n/mib)
	case n >= kib && n%kib == 0:
		return fmt.Sprintf("%d KiB", n/kib)
	default:
		return fmt.Sprintf("%d bytes", n)
	}
}

// MaxEvidenceBytesPerOrg parses MAX_EVIDENCE_BYTES_PER_ORG.
// Empty returns DefaultMaxEvidenceBytesPerOrg; "0" disables the quota.
func MaxEvidenceBytesPerOrg(getenv func(string) string) (int64, error) {
	raw := strings.TrimSpace(getenv("MAX_EVIDENCE_BYTES_PER_ORG"))
	if raw == "" {
		return DefaultMaxEvidenceBytesPerOrg, nil
	}
	if !digits.MatchString(raw) {
		return 0, errors.New("MAX_EVIDENCE_BYTES_PER_ORG is invalid")
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 || n > maxEvidenceQuotaCapBytes {
		return 0, errors.New("MAX_EVIDENCE_BYTES_PER_ORG is invalid")
	}
	return n, nil
}

// MaxEvidenceUploadsPerMinute parses MAX_EVIDENCE_UPLOADS_PER_MINUTE.
// Empty returns DefaultMaxEvidenceUploadsPerMinute; "0" disables rate limiting.
func MaxEvidenceUploadsPerMinute(getenv func(string) string) (int, error) {
	raw := strings.TrimSpace(getenv("MAX_EVIDENCE_UPLOADS_PER_MINUTE"))
	if raw == "" {
		return DefaultMaxEvidenceUploadsPerMinute, nil
	}
	if !digits.MatchString(raw) {
		return 0, errors.New("MAX_EVIDENCE_UPLOADS_PER_MINUTE is invalid")
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || n > maxEvidenceUploadsPerMinuteCap {
		return 0, errors.New("MAX_EVIDENCE_UPLOADS_PER_MINUTE is invalid")
	}
	return n, nil
}

type uploadRateEntry struct {
	count       int
	windowStart int64 // ms
	expiresAt   int64 // ms
}

type uploadRateLimiter struct {
	mu         sync.Mutex
	entries    map[string]uploadRateEntry
	lastPrune  int64 // ms
	now        func() time.Time
	maxEntries int
}

func newUploadRateLimiter() *uploadRateLimiter {
	return &uploadRateLimiter{
		entries:    map[string]uploadRateEntry{},
		now:        time.Now,
		maxEntries: maxUploadRateEntries,
	}
}

func (l *uploadRateLimiter) pruneLocked(now int64) {
	if (len(l.entries) > l.maxEntries/2 && now-l.lastPrune >= 10_000) || len(l.entries) >= l.maxEntries {
		l.lastPrune = now
		for k, e := range l.entries {
			if now >= e.expiresAt {
				delete(l.entries, k)
			}
		}
	}
}

// peek reports whether at least 1 upload slot is currently available for key
// without consuming any quota.
func (l *uploadRateLimiter) peek(key string, limit int) (allowed bool, retryAfter int) {
	if limit <= 0 {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now().UnixMilli()
	e, ok := l.entries[key]
	if !ok || now >= e.expiresAt {
		if !ok && len(l.entries) >= l.maxEntries {
			l.pruneLocked(now)
			if len(l.entries) >= l.maxEntries {
				return false, uploadRateWindowSeconds
			}
		}
		return true, 0
	}
	if e.count >= limit {
		retry := int(math.Ceil(float64(e.expiresAt-now) / 1000))
		if retry < 1 {
			retry = 1
		}
		return false, retry
	}
	return true, 0
}

// consume reserves count upload slots in the current 60-second window.
// When the remaining capacity is smaller than count, nothing is consumed and
// (false, retryAfterSeconds) is returned.
func (l *uploadRateLimiter) consume(key string, count, limit int) (allowed bool, retryAfter int) {
	if limit <= 0 || count <= 0 {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now().UnixMilli()
	l.pruneLocked(now)
	windowMs := int64(uploadRateWindowSeconds) * 1000
	e, ok := l.entries[key]
	if ok && now >= e.expiresAt {
		ok = false
	}
	if !ok {
		if len(l.entries) >= l.maxEntries {
			return false, uploadRateWindowSeconds
		}
		if count > limit {
			return false, uploadRateWindowSeconds
		}
		l.entries[key] = uploadRateEntry{
			count:       count,
			windowStart: now,
			expiresAt:   now + windowMs,
		}
		return true, 0
	}
	if e.count+count > limit {
		retry := int(math.Ceil(float64(e.expiresAt-now) / 1000))
		if retry < 1 {
			retry = 1
		}
		return false, retry
	}
	e.count += count
	l.entries[key] = e
	return true, 0
}

func (s *EvidenceService) rateLimiter() *uploadRateLimiter {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	if s.uploadLimiter == nil {
		s.uploadLimiter = newUploadRateLimiter()
	}
	return s.uploadLimiter
}

func uploadRateKey(organisationID, actorKey string) string {
	return organisationID + "|" + actorKey
}

// PeekUploadRateLimit reports whether the actor has at least one evidence
// upload slot available in the current window without consuming quota.
func (s *EvidenceService) PeekUploadRateLimit(organisationID, actorKey string) (bool, int, error) {
	limit, err := MaxEvidenceUploadsPerMinute(s.getenv)
	if err != nil {
		return false, 0, apperr.ServerFault(err.Error())
	}
	ok, retry := s.rateLimiter().peek(uploadRateKey(organisationID, actorKey), limit)
	return ok, retry, nil
}

// ConsumeUploadRateLimit reserves count evidence upload slots for the actor
// in the current 60-second window.
func (s *EvidenceService) ConsumeUploadRateLimit(organisationID, actorKey string, count int) (bool, int, error) {
	limit, err := MaxEvidenceUploadsPerMinute(s.getenv)
	if err != nil {
		return false, 0, apperr.ServerFault(err.Error())
	}
	ok, retry := s.rateLimiter().consume(uploadRateKey(organisationID, actorKey), count, limit)
	return ok, retry, nil
}

// UploadRateLimitedError builds the standard 429 response for upload bursts.
func UploadRateLimitedError(retryAfter int) *apperr.Error {
	return apperr.TooManyRequests("upload_rate_limited", "Too many evidence uploads. Please wait before uploading more files.", retryAfter)
}
