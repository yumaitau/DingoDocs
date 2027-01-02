package findings

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

const (
	vector40  = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" // 9.3
	vector40P = "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" // 7.7
)

func TestStoredCvssScores(t *testing.T) {
	f := newFixture(t)
	org := f.org("Score Tenant")
	owner, consultant, readOnly := f.user("Owner"), f.user("Consultant"), f.user("Read Only")
	f.member(org, owner, "organisation_owner")
	f.member(org, consultant, "consultant")
	f.member(org, readOnly, "read_only")
	engagement := f.engagement(org, f.client(org))
	f.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1,$2,$3,'consultant')`, org, engagement, consultant)
	author := Actor{OrganisationID: org, UserID: consultant}
	cookie, reader := f.session(consultant), f.session(readOnly)

	create := func(identifier string, in NarrativeInput) Finding {
		t.Helper()
		in.Title, in.Severity = "Score check", "high"
		return must(tenant(f, org, func(ctx context.Context) (Finding, error) {
			return f.svc.CreateDraft(ctx, author, DraftInput{EngagementID: engagement, Identifier: identifier, NarrativeInput: in})
		}))
	}
	// stored gives a finding the score an earlier version has calculated.
	stored := func(id, score string) {
		f.exec(`update findings set cvss_score = $2::text::numeric where id = $1`, id, score)
	}
	row := func(id string) (score string, version int) {
		t.Helper()
		if err := f.pool.QueryRow(context.Background(), `select coalesce(cvss_score::text, ''), version from findings where id = $1`, id).Scan(&score, &version); err != nil {
			t.Fatal(err)
		}
		return score, version
	}
	check := func(id string) *CvssCheck {
		t.Helper()
		rec := f.get("/api/app/findings/engagements/"+engagement+"/findings", cookie)
		var data struct {
			Findings []struct {
				ID        string     `json:"id"`
				CvssCheck *CvssCheck `json:"cvssCheck"`
			} `json:"findings"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &data); rec.Code != 200 || err != nil {
			t.Fatal(rec.Code, err, rec.Body.String())
		}
		for _, item := range data.Findings {
			if item.ID == id {
				return item.CvssCheck
			}
		}
		t.Fatal("finding not listed")
		return nil
	}
	save := func(id string, in NarrativeInput) error {
		in.Title, in.Severity = "Score check", "high"
		_, err := tenant(f, org, func(ctx context.Context) (Finding, error) {
			return f.svc.UpdateNarrative(ctx, author, id, in, "Saved")
		})
		return err
	}
	patch := func(id string, p NarrativePatch) error {
		_, err := tenant(f, org, func(ctx context.Context) (Finding, error) {
			return f.svc.PatchNarrative(ctx, author, id, p, "Patched")
		})
		return err
	}

	official := create("S-1", NarrativeInput{CvssVector: strp(vector40)})
	if score, _ := row(official.ID); score != "9.3" || check(official.ID) != nil {
		t.Fatalf("new finding: score %s, check %+v; want 9.3 and none", score, check(official.ID))
	}

	t.Run("an earlier score stays until somebody accepts the new one", func(t *testing.T) {
		stored(official.ID, "8.5")
		if got := check(official.ID); got == nil || deref(got.StoredScore) != "8.5" || got.CalculatedScore != "9.3" || got.Rating != "Critical" {
			t.Fatalf("check = %+v, want 8.5 stored, 9.3 (Critical) calculated", got)
		}
		// Saving other text with the same score and vector leaves the score.
		if err := save(official.ID, NarrativeInput{CvssVector: strp(vector40), CvssScore: strp("8.5"), ExecutiveSummary: strp("Edited")}); err != nil {
			t.Fatal(err)
		}
		for _, p := range []NarrativePatch{{Remediation: strp("Edited")}, {CvssVector: strp(vector40)}} {
			if err := patch(official.ID, p); err != nil {
				t.Fatal(err)
			}
		}
		score, version := row(official.ID)
		if score != "8.5" {
			t.Fatalf("score changed to %s by saving other text", score)
		}

		path := "/api/app/findings/findings/" + official.ID + "/accept-cvss-score"
		body := func(version int, score string) map[string]any {
			return map[string]any{"engagementId": engagement, "expectedVersion": strconv.Itoa(version), "calculatedScore": score}
		}
		wantAction(t, f.act(path, "", body(version, "9.3")), 401, "authentication_required", "")
		wantAction(t, f.act(path, reader, body(version, "9.3")), 403, "permission_denied", "")
		wantAction(t, f.act(path, cookie, body(version, "x")), 400, "validation_error", "")
		for name, b := range map[string]map[string]any{"older version": body(version-1, "9.3"), "another score": body(version, "9.9")} {
			if rec := f.act(path, cookie, b); rec.Code == 200 {
				t.Errorf("%s was accepted: %s", name, rec.Body.String())
			}
		}
		f.exec(`update findings set status = 'published' where id = $1`, official.ID)
		if rec := f.act(path, cookie, body(version, "9.3")); rec.Code == 200 {
			t.Error("the score of a published finding was changed")
		}
		f.exec(`update findings set status = 'changes_requested' where id = $1`, official.ID)
		if score, v := row(official.ID); score != "8.5" || v != version {
			t.Fatalf("refused requests changed the finding: %s, version %d", score, v)
		}

		wantOK(t, f.act(path, cookie, body(version, "9.3")))
		if score, v := row(official.ID); score != "9.3" || v != version+1 || check(official.ID) != nil {
			t.Errorf("accepted: score %s, version %d, check %+v", score, v, check(official.ID))
		}
		var previous, now, actor, severity string
		if err := f.pool.QueryRow(context.Background(), `select a.metadata->>'previousScore', a.metadata->>'score', a.actor_id::text, f.severity::text
from audit_events a join findings f on f.id::text = a.target_id where a.action = 'finding.cvss_score_accepted' and a.target_id = $1`, official.ID).Scan(&previous, &now, &actor, &severity); err != nil || previous != "8.5" || now != "9.3" || actor != consultant || severity != "high" {
			t.Errorf("audit entry %s -> %s by %s, severity %s, %v", previous, now, actor, severity, err)
		}
		if f.count(`select count(*) from finding_versions where finding_id = $1 and version = $2 and snapshot->>'cvssScore' = '8.5'`, official.ID, version) != 1 {
			t.Error("the version with the earlier score is missing")
		}
	})

	t.Run("a new vector calculates the score again", func(t *testing.T) {
		// The form sends the score it was opened with.
		if err := save(official.ID, NarrativeInput{CvssVector: strp(vector40P), CvssScore: strp("9.3")}); err != nil {
			t.Fatal(err)
		}
		if score, _ := row(official.ID); score != "7.7" {
			t.Errorf("after a new vector the score is %s, want 7.7", score)
		}
		if err := patch(official.ID, NarrativePatch{CvssVector: strp(vector40)}); err != nil {
			t.Fatal(err)
		}
		if score, _ := row(official.ID); score != "9.3" {
			t.Errorf("after a patch with a new vector the score is %s, want 9.3", score)
		}
		// A patch that names neither leaves an empty score empty.
		f.exec(`update findings set cvss_score = null where id = $1`, official.ID)
		if err := patch(official.ID, NarrativePatch{Remediation: strp("Only this")}); err != nil {
			t.Fatal(err)
		}
		if score, _ := row(official.ID); score != "" {
			t.Errorf("a patch of other text stored the score %s", score)
		}
		// One with the same vector fills it in.
		if err := patch(official.ID, NarrativePatch{CvssVector: strp(vector40)}); err != nil {
			t.Fatal(err)
		}
		if score, _ := row(official.ID); score != "9.3" {
			t.Errorf("a patch with the vector stored %q, want 9.3", score)
		}
		// A score given with the vector counts, also when it is the earlier one.
		if err := patch(official.ID, NarrativePatch{CvssVector: strp(vector40P), CvssScore: strp("9.3")}); err != nil {
			t.Fatal(err)
		}
		if score, _ := row(official.ID); score != "9.3" {
			t.Errorf("the score sent with a new vector became %s", score)
		}
		if err := save(official.ID, NarrativeInput{CvssVector: strp(vector40), CvssScore: strp("5.0")}); err != nil {
			t.Fatal(err)
		}
		if score, _ := row(official.ID); score != "5.0" {
			t.Errorf("the score given with the vector became %s", score)
		}
	})

	t.Run("an invalid vector is refused, one already stored stays editable", func(t *testing.T) {
		if err := save(official.ID, NarrativeInput{CvssVector: strp(vector40 + "/XX:Y")}); err == nil || !strings.Contains(err.Error(), "Unknown CVSS metric: XX") {
			t.Fatal(err)
		}
		unordered := "CVSS:4.0/AC:L/AV:N/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
		f.exec(`update findings set cvss_vector = $2, cvss_score = 8.5 where id = $1`, official.ID, unordered)
		if err := save(official.ID, NarrativeInput{CvssVector: strp(unordered), CvssScore: strp("8.5"), Remediation: strp("Later")}); err != nil {
			t.Fatal(err)
		}
		if got := check(official.ID); got == nil || !strings.Contains(got.Problem, "Use "+vector40) {
			t.Errorf("check = %+v, want the vector in the right order", got)
		}
	})

	t.Run("check-cvss-scores lists what differs", func(t *testing.T) {
		create("S-2", NarrativeInput{CvssVector: strp(vector40)})
		third := create("S-3", NarrativeInput{CvssVector: strp(vector40)})
		stored(third.ID, "8.5")
		create("S-4", NarrativeInput{CvssScore: strp("4.0")})
		var out bytes.Buffer
		list, err := CheckCvssScores(context.Background(), f.deps.DB, CheckCvssOptions{OrganisationID: strings.ToUpper(org)}, &out)
		if err != nil || len(list) != 2 {
			t.Fatal(list, err)
		}
		for _, want := range []string{`"S-1" (changes_requested): stored 8.5, calculated vector not valid`, `"S-3" (draft): stored 8.5, calculated 9.3`, "3 finding(s) with a vector checked, 2 to look at"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%q is missing in\n%s", want, out.String())
			}
		}
		if score, _ := row(third.ID); score != "8.5" {
			t.Errorf("the list changed a score to %s", score)
		}
		f.exec(`update findings set cvss_vector = $2 where id = $1`, third.ID, vector40+"/Z\x1b[2J:Y")
		out.Reset()
		if _, err := CheckCvssScores(context.Background(), f.deps.DB, CheckCvssOptions{OrganisationID: org}, &out); err != nil || strings.Contains(out.String(), "\x1b") || !strings.Contains(out.String(), `Z\x1b[2J is not part`) {
			t.Errorf("control characters reach the terminal: %q, %v", out.String(), err)
		}
		f.exec(`update findings set cvss_vector = $2 where id = $1`, third.ID, vector40)
		out.Reset()
		if _, err := CheckCvssScores(context.Background(), f.deps.DB, CheckCvssOptions{OrganisationID: org, JSON: true}, &out); err != nil || !json.Valid(out.Bytes()) || !strings.Contains(out.String(), `"calculatedScore": "9.3"`) {
			t.Error(err, out.String())
		}
	})
}

func TestParseCheckCvssArgs(t *testing.T) {
	const org = "00000000-0000-4000-8000-000000000001"
	for _, args := range [][]string{{"--org", org, "--json"}, {"--json", "--org=" + org}} {
		if opts, help, err := ParseCheckCvssArgs(args); err != nil || help || !opts.JSON || opts.OrganisationID != org {
			t.Error(args, opts, help, err)
		}
	}
	for _, args := range [][]string{{"--org"}, {"--org", "x"}, {"--org", ""}, {"--org="}, {"--fix"}} {
		if _, _, err := ParseCheckCvssArgs(args); err == nil {
			t.Errorf("%v was accepted", args)
		}
	}
	if _, help, _ := ParseCheckCvssArgs([]string{"--help"}); !help {
		t.Error("no help")
	}
}
