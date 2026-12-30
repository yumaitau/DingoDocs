package findings

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestEvidenceLimitParsersAndLimiter(t *testing.T) {
	env := map[string]string{}
	getenv := func(k string) string { return env[k] }

	quota, err := MaxEvidenceBytesPerOrg(getenv)
	if err != nil || quota != DefaultMaxEvidenceBytesPerOrg {
		t.Fatalf("default quota = %d, %v", quota, err)
	}
	env["MAX_EVIDENCE_BYTES_PER_ORG"] = "0"
	if quota, err := MaxEvidenceBytesPerOrg(getenv); err != nil || quota != 0 {
		t.Fatalf("zero quota = %d, %v", quota, err)
	}
	env["MAX_EVIDENCE_BYTES_PER_ORG"] = "-5"
	if _, err := MaxEvidenceBytesPerOrg(getenv); err == nil {
		t.Fatal("expected error for negative MAX_EVIDENCE_BYTES_PER_ORG")
	}
	env["MAX_EVIDENCE_BYTES_PER_ORG"] = "10gb"
	if _, err := MaxEvidenceBytesPerOrg(getenv); err == nil {
		t.Fatal("expected error for non-numeric MAX_EVIDENCE_BYTES_PER_ORG")
	}
	delete(env, "MAX_EVIDENCE_BYTES_PER_ORG")

	rate, err := MaxEvidenceUploadsPerMinute(getenv)
	if err != nil || rate != DefaultMaxEvidenceUploadsPerMinute {
		t.Fatalf("default rate = %d, %v", rate, err)
	}
	env["MAX_EVIDENCE_UPLOADS_PER_MINUTE"] = "0"
	if rate, err := MaxEvidenceUploadsPerMinute(getenv); err != nil || rate != 0 {
		t.Fatalf("zero rate = %d, %v", rate, err)
	}
	env["MAX_EVIDENCE_UPLOADS_PER_MINUTE"] = "99999"
	if _, err := MaxEvidenceUploadsPerMinute(getenv); err == nil {
		t.Fatal("expected error for out-of-range MAX_EVIDENCE_UPLOADS_PER_MINUTE")
	}

	// Unit test sliding window and atomic batch reservation.
	now := time.Unix(1_700_000_000, 0)
	lim := newUploadRateLimiter()
	lim.now = func() time.Time { return now }

	if ok, _ := lim.consume("org|user:1", 2, 3); !ok {
		t.Fatal("expected first 2 slots to succeed")
	}
	// Requesting 2 when only 1 remains must fail without consuming the remaining slot.
	if ok, retry := lim.consume("org|user:1", 2, 3); ok || retry < 1 || retry > 60 {
		t.Fatalf("expected batch > remaining to fail, got ok=%v retry=%d", ok, retry)
	}
	if ok, _ := lim.peek("org|user:1", 3); !ok {
		t.Fatal("expected 1 slot to remain after failed batch")
	}
	if ok, _ := lim.consume("org|user:1", 1, 3); !ok {
		t.Fatal("expected final 1 slot to succeed")
	}
	if ok, retry := lim.peek("org|user:1", 3); ok || retry < 1 {
		t.Fatalf("expected peek to reject at cap, got ok=%v retry=%d", ok, retry)
	}
	// Different actor is isolated.
	if ok, _ := lim.consume("org|user:2", 3, 3); !ok {
		t.Fatal("expected isolated actor bucket to succeed")
	}
	// Window resets after 60 seconds.
	now = now.Add(61 * time.Second)
	if ok, _ := lim.consume("org|user:1", 3, 3); !ok {
		t.Fatal("expected window reset after 60s")
	}
}

func countFilesUnder(t *testing.T, root string) int {
	t.Helper()
	n := 0
	err := filepath.WalkDir(root, func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if !d.IsDir() {
			n++
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func postEvidenceMultipart(t *testing.T, handler http.Handler, engagementID, cookie, filename, contentType string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	h := make(textproto.MIMEHeader)
	h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="files"; filename="%s"`, filename))
	h.Set("Content-Type", contentType)
	part, err := mw.CreatePart(h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://localhost:3000/api/v1/engagements/"+engagementID+"/evidence", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Cookie", cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestEvidenceOrgQuotaAndRateLimitDB(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	orgID := f.org("Quota Test Org")
	userA := f.user("Quota A")
	userB := f.user("Quota B")
	f.member(orgID, userA, "consultant")
	f.member(orgID, userB, "consultant")
	clientID := f.client(orgID)
	engID := f.engagement(orgID, clientID)
	f.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'consultant')`, orgID, engID, userA)
	f.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'consultant')`, orgID, engID, userB)
	cookieA := f.session(userA) + "; dingodocs_active_organisation=" + orgID
	cookieB := f.session(userB) + "; dingodocs_active_organisation=" + orgID

	// 1. Quota enforcement + zero orphan files + recovery after retention destroy.
	f.env["MAX_EVIDENCE_BYTES_PER_ORG"] = "100"
	f.env["MAX_EVIDENCE_UPLOADS_PER_MINUTE"] = "0"

	rec := postEvidenceMultipart(t, f.handler, engID, cookieA, "first.txt", "text/plain", bytes.Repeat([]byte("a"), 60))
	if rec.Code != http.StatusCreated {
		t.Fatalf("first upload under quota: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var firstResp struct {
		Results []struct {
			OK bool   `json:"ok"`
			ID string `json:"id"`
		} `json:"results"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &firstResp); err != nil || len(firstResp.Results) != 1 || !firstResp.Results[0].OK {
		t.Fatalf("unexpected first upload response: %s", rec.Body.String())
	}
	firstID := firstResp.Results[0].ID

	// Second 60-byte upload pushes total to 120 > 100: must fail with 413 and leak no file.
	beforeFiles := countFilesUnder(t, f.env["LOCAL_STORAGE_ROOT"])
	rec = postEvidenceMultipart(t, f.handler, engID, cookieA, "second.txt", "text/plain", bytes.Repeat([]byte("b"), 60))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("over-quota upload: status=%d want 413 body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "MAX_EVIDENCE_BYTES_PER_ORG") {
		t.Fatalf("expected staff quota message, got %s", rec.Body.String())
	}
	if afterFiles := countFilesUnder(t, f.env["LOCAL_STORAGE_ROOT"]); afterFiles != beforeFiles {
		t.Fatalf("over-quota upload leaked storage file: before=%d after=%d", beforeFiles, afterFiles)
	}

	// Client-facing quota error hides internal env var names.
	_, err := f.ev.UploadBytes(ctx, EvidenceActor{
		OrganisationID: orgID, UserID: userA, ClientIDs: []string{clientID},
	}, UploadInput{
		EngagementID: engID, Filename: "portal.txt", MediaType: "text/plain",
		Bytes: bytes.Repeat([]byte("c"), 60), Classification: "client_visible",
	}, nil)
	if err == nil {
		t.Fatal("expected client-facing upload to fail quota")
	}
	if strings.Contains(err.Error(), "MAX_EVIDENCE_BYTES_PER_ORG") {
		t.Fatalf("client-facing error leaked env var name: %q", err.Error())
	}

	// Once the first row is destroyed by retention, quota space is freed.
	f.exec(`update evidence set retention_status = 'destroyed', deleted_at = now() where id = $1`, firstID)
	rec = postEvidenceMultipart(t, f.handler, engID, cookieA, "after-purge.txt", "text/plain", bytes.Repeat([]byte("d"), 60))
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload after retention destroy failed: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 2. Concurrent uploads racing against the remaining 40 bytes (100 - 60):
	// at most 1 of 4 parallel 35-byte uploads may succeed and none may leak files.
	beforeRaceFiles := countFilesUnder(t, f.env["LOCAL_STORAGE_ROOT"])
	var wg sync.WaitGroup
	var mu sync.Mutex
	okCount, quotaFailCount := 0, 0
	for i := range 4 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := append([]byte(fmt.Sprintf("race-%d-", idx)), bytes.Repeat([]byte("z"), 28)...)
			r := postEvidenceMultipart(t, f.handler, engID, cookieA, fmt.Sprintf("race-%d.txt", idx), "text/plain", payload)
			mu.Lock()
			defer mu.Unlock()
			switch r.Code {
			case http.StatusCreated:
				okCount++
			case http.StatusRequestEntityTooLarge:
				quotaFailCount++
			default:
				t.Errorf("unexpected concurrent status %d: %s", r.Code, r.Body.String())
			}
		}(i)
	}
	wg.Wait()
	if okCount != 1 || quotaFailCount != 3 {
		t.Fatalf("concurrent quota race: ok=%d quotaFail=%d (want 1 and 3)", okCount, quotaFailCount)
	}
	if afterRaceFiles := countFilesUnder(t, f.env["LOCAL_STORAGE_ROOT"]); afterRaceFiles != beforeRaceFiles+1 {
		t.Fatalf("concurrent rejected uploads leaked files: before=%d after=%d want %d", beforeRaceFiles, afterRaceFiles, beforeRaceFiles+1)
	}

	// 3. Per-actor upload rate limit: 2 files/min on userA does not block userB.
	f.env["MAX_EVIDENCE_BYTES_PER_ORG"] = "0"
	f.env["MAX_EVIDENCE_UPLOADS_PER_MINUTE"] = "2"

	for i := range 2 {
		r := postEvidenceMultipart(t, f.handler, engID, cookieA, fmt.Sprintf("rl-%d.txt", i), "text/plain", []byte(fmt.Sprintf("rate-%d", i)))
		if r.Code != http.StatusCreated {
			t.Fatalf("upload %d under rate limit failed: status=%d body=%s", i, r.Code, r.Body.String())
		}
	}
	rLimited := postEvidenceMultipart(t, f.handler, engID, cookieA, "rl-over.txt", "text/plain", []byte("rate-over"))
	if rLimited.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 3rd upload, got %d body=%s", rLimited.Code, rLimited.Body.String())
	}
	retryAfter, err := strconv.Atoi(rLimited.Header().Get("Retry-After"))
	if err != nil || retryAfter < 1 || retryAfter > 60 {
		t.Fatalf("invalid Retry-After header %q", rLimited.Header().Get("Retry-After"))
	}

	// Another actor in the same org still has their own rate-limit bucket.
	rOther := postEvidenceMultipart(t, f.handler, engID, cookieB, "rl-userb.txt", "text/plain", []byte("rate-user-b"))
	if rOther.Code != http.StatusCreated {
		t.Fatalf("userB should not be blocked by userA rate limit: status=%d body=%s", rOther.Code, rOther.Body.String())
	}
}
