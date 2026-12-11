package httpx

import (
	"context"
	"net/http"
	"sync"
	"time"
)

// WriteBarrier gives one browser session read-your-writes ordering on the
// /api/app/* JSON endpoints: a GET waits for that session's writes that
// were already in flight when it arrived.
//
// Why: a Next page rendered on the server after the action's POST had been
// handled, but the SPA reloads (or opens another page) while the action is
// still running. The write commits anyway (mutations are detached from the
// client connection), yet the new page's data request can read the old row
// first, e.g. a task Status select changed and the page reloaded straight
// after. Waiting here closes that window without changing any response.
//
// The wait is bounded: a GET waits for a write at most until MaxWait after
// that write started, so a long-running mutation (an import, AI assistance)
// delays the session's reads only during its first MaxWait, and never by
// more than MaxWait in total. A cancelled GET stops waiting at once.
type WriteBarrier struct {
	// Key identifies the session (e.g. the raw session cookie value);
	// requests with an empty key bypass the barrier.
	Key     func(*http.Request) string
	MaxWait time.Duration
	// Now is for tests; defaults to time.Now.
	Now func() time.Time

	mu     sync.Mutex
	writes map[string]map[*pendingWrite]struct{}
}

type pendingWrite struct {
	started time.Time
	done    chan struct{}
}

// DefaultWriteBarrierWait bounds how long a read waits for earlier writes.
const DefaultWriteBarrierWait = 3 * time.Second

func (b *WriteBarrier) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

// Middleware tracks non-safe requests as writes and holds safe ones
// (GET/HEAD) until the session's earlier writes finish.
func (b *WriteBarrier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := ""
		if b.Key != nil {
			key = b.Key(r)
		}
		if key == "" {
			next.ServeHTTP(w, r)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			b.Wait(r.Context(), key)
		case http.MethodOptions:
		default:
			defer b.Begin(key)()
		}
		next.ServeHTTP(w, r)
	})
}

// Begin registers an in-flight write for key; call the result when the
// write has finished (committed or failed).
func (b *WriteBarrier) Begin(key string) func() {
	p := &pendingWrite{started: b.now(), done: make(chan struct{})}
	b.mu.Lock()
	if b.writes == nil {
		b.writes = map[string]map[*pendingWrite]struct{}{}
	}
	set := b.writes[key]
	if set == nil {
		set = map[*pendingWrite]struct{}{}
		b.writes[key] = set
	}
	set[p] = struct{}{}
	b.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			b.mu.Lock()
			if set := b.writes[key]; set != nil {
				delete(set, p)
				if len(set) == 0 {
					delete(b.writes, key)
				}
			}
			b.mu.Unlock()
			close(p.done)
		})
	}
}

// Wait blocks until every write for key that is in flight now has
// finished, its MaxWait budget has elapsed, or ctx is done.
func (b *WriteBarrier) Wait(ctx context.Context, key string) {
	b.mu.Lock()
	pending := make([]*pendingWrite, 0, len(b.writes[key]))
	for p := range b.writes[key] {
		pending = append(pending, p)
	}
	b.mu.Unlock()
	maxWait := b.MaxWait
	if maxWait <= 0 {
		maxWait = DefaultWriteBarrierWait
	}
	for _, p := range pending {
		remaining := p.started.Add(maxWait).Sub(b.now())
		if remaining <= 0 {
			continue
		}
		timer := time.NewTimer(remaining)
		select {
		case <-p.done:
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return
		}
		timer.Stop()
	}
}
