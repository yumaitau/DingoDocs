package httpx

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func barrierFor(maxWait time.Duration) *WriteBarrier {
	return &WriteBarrier{
		Key: func(r *http.Request) string {
			if c, err := r.Cookie("sid"); err == nil {
				return c.Value
			}
			return ""
		},
		MaxWait: maxWait,
	}
}

func withSID(r *http.Request, sid string) *http.Request {
	if sid != "" {
		r.AddCookie(&http.Cookie{Name: "sid", Value: sid})
	}
	return r
}

// A reload right after a Status change must read the committed value: the
// GET waits for the session's in-flight POST.
func TestWriteBarrierReadWaitsForInFlightWrite(t *testing.T) {
	b := barrierFor(5 * time.Second)
	release := make(chan struct{})
	var committed atomic.Bool
	h := b.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			<-release
			committed.Store(true)
			return
		}
		if committed.Load() {
			_, _ = w.Write([]byte("blocked"))
		} else {
			_, _ = w.Write([]byte("in_progress"))
		}
	}))
	writeDone := make(chan struct{})
	go func() {
		h.ServeHTTP(httptest.NewRecorder(), withSID(httptest.NewRequest("POST", "/api/app/x", nil), "s1"))
		close(writeDone)
	}()
	// Let the POST register before the GET arrives.
	deadline := time.Now().Add(time.Second)
	for {
		b.mu.Lock()
		n := len(b.writes["s1"])
		b.mu.Unlock()
		if n == 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	got := make(chan string)
	go func() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, withSID(httptest.NewRequest("GET", "/api/app/y", nil), "s1"))
		got <- rec.Body.String()
	}()
	select {
	case body := <-got:
		t.Fatalf("GET returned %q before the write finished", body)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if body := <-got; body != "blocked" {
		t.Fatalf("GET read %q, want the committed value", body)
	}
	<-writeDone
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.writes) != 0 {
		t.Fatalf("finished writes must be forgotten, have %d keys", len(b.writes))
	}
}

// Other sessions, anonymous requests and later writes are not held.
func TestWriteBarrierScope(t *testing.T) {
	b := barrierFor(5 * time.Second)
	done := b.Begin("s1")
	defer done()
	h := b.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	for _, r := range []*http.Request{
		withSID(httptest.NewRequest("GET", "/api/app/y", nil), "s2"),
		withSID(httptest.NewRequest("GET", "/api/app/y", nil), ""),
		withSID(httptest.NewRequest("POST", "/api/app/z", nil), "s1"),
		withSID(httptest.NewRequest("OPTIONS", "/api/app/z", nil), "s1"),
	} {
		finished := make(chan struct{})
		go func() { h.ServeHTTP(httptest.NewRecorder(), r); close(finished) }()
		select {
		case <-finished:
		case <-time.After(time.Second):
			t.Fatalf("%s %s (cookie %q) was held by another session's write", r.Method, r.URL.Path, r.Header.Get("Cookie"))
		}
	}
}

// A long write delays reads by at most MaxWait from when it started, and a
// cancelled read stops waiting.
func TestWriteBarrierBounded(t *testing.T) {
	b := barrierFor(80 * time.Millisecond)
	done := b.Begin("s1")
	defer done()
	start := time.Now()
	b.Wait(context.Background(), "s1")
	if waited := time.Since(start); waited < 60*time.Millisecond || waited > time.Second {
		t.Fatalf("waited %v, want about MaxWait", waited)
	}
	// Budget already spent: no further wait.
	start = time.Now()
	b.Wait(context.Background(), "s1")
	if waited := time.Since(start); waited > 30*time.Millisecond {
		t.Fatalf("second read waited %v after the budget was spent", waited)
	}

	b2 := barrierFor(5 * time.Second)
	done2 := b2.Begin("s1")
	defer done2()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start = time.Now()
	b2.Wait(ctx, "s1")
	if waited := time.Since(start); waited > time.Second {
		t.Fatalf("cancelled read waited %v", waited)
	}
}

func TestWriteBarrierDoneIsIdempotent(t *testing.T) {
	b := barrierFor(time.Second)
	done := b.Begin("s1")
	done()
	done()
	b.Wait(context.Background(), "s1")
}
