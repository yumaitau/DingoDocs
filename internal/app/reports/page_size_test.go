package reports

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"dingodocs/internal/audit"
)

var pdfMediaBoxPattern = regexp.MustCompile(`/MediaBox\s*\[\s*0\s+0\s+([0-9.]+)\s+([0-9.]+)\s*\]`)

func assertPDFPageSize(t *testing.T, pdf []byte, wantW, wantH string) {
	t.Helper()
	m := pdfMediaBoxPattern.FindSubmatch(pdf)
	if m == nil {
		t.Fatalf("PDF missing /MediaBox")
	}
	if string(m[1]) != wantW || string(m[2]) != wantH {
		t.Fatalf("PDF /MediaBox = [%s %s], want [%s %s]", m[1], m[2], wantW, wantH)
	}
}

func assertDOCXPageSize(t *testing.T, docx []byte, wantW, wantH string) {
	t.Helper()
	files := assertValidZipXML(t, docx)
	doc := files["word/document.xml"]
	want := `<w:pgSz w:w="` + wantW + `" w:h="` + wantH + `" w:orient="portrait"/>`
	if !strings.Contains(doc, want) {
		t.Fatalf("DOCX word/document.xml missing %s", want)
	}
}

func assertHTMLPageSize(t *testing.T, html string, wantRule string) {
	t.Helper()
	styleStart := strings.Index(html, "<style>")
	styleEnd := strings.Index(html, "</style>")
	if styleStart < 0 || styleEnd < styleStart {
		t.Fatalf("HTML missing <style> block")
	}
	style := html[styleStart:styleEnd]
	if !strings.Contains(style, wantRule) {
		t.Fatalf("HTML <style> missing %s", wantRule)
	}
}

func TestReportPageSizePDFAndDOCXDimensions(t *testing.T) {
	t.Run("A4 renders 595.28x841.89pt PDF, 11906x16838 twips DOCX, and @page{size:A4} HTML", func(t *testing.T) {
		m := fixtureModel()
		m.Theme.PageSize = ptr("A4")
		m.Theme.CustomCSS = ptr(".custom-override{color:#123456}")
		assertPDFPageSize(t, mustRender(t, m, "pdf"), "595.28", "841.89")
		assertDOCXPageSize(t, mustRender(t, m, "docx"), "11906", "16838")
		html := RenderHTML(m)
		assertHTMLPageSize(t, html, "@page{size:A4}")
		if strings.Index(html, "@page{size:A4}") > strings.Index(html, ".custom-override") {
			t.Fatalf("expected built-in @page rule before customCSS")
		}
	})

	t.Run("LETTER renders 612x792pt PDF, 12240x15840 twips DOCX, and @page{size:letter} HTML", func(t *testing.T) {
		m := fixtureModel()
		m.Theme.PageSize = ptr("LETTER")
		assertPDFPageSize(t, mustRender(t, m, "pdf"), "612.00", "792.00")
		assertDOCXPageSize(t, mustRender(t, m, "docx"), "12240", "15840")
		assertHTMLPageSize(t, RenderHTML(m), "@page{size:letter}")
	})

	t.Run("legacy stored model with omitted or empty pageSize preserves US Letter fallback", func(t *testing.T) {
		for _, size := range []*string{nil, ptr("")} {
			m := fixtureModel()
			m.Theme.PageSize = size
			assertPDFPageSize(t, mustRender(t, m, "pdf"), "612.00", "792.00")
			assertDOCXPageSize(t, mustRender(t, m, "docx"), "12240", "15840")
			assertHTMLPageSize(t, RenderHTML(m), "@page{size:letter}")
		}
	})
}

func TestValidateTemplatePageSize(t *testing.T) {
	for _, tc := range []struct {
		name     string
		pageSize *string
		want     *string
		wantErr  bool
	}{
		{name: "unset", pageSize: nil, want: nil},
		{name: "empty normalised to nil", pageSize: ptr(""), want: nil},
		{name: "A4", pageSize: ptr("A4"), want: ptr("A4")},
		{name: "LETTER", pageSize: ptr("LETTER"), want: ptr("LETTER")},
		{name: "invalid", pageSize: ptr("A3"), wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			def := ProfessionalPentestTemplate()
			def.Typography.PageSize = tc.pageSize
			raw, err := json.Marshal(def)
			if err != nil {
				t.Fatal(err)
			}
			got, err := ValidateTemplate(raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for pageSize %q", deref(tc.pageSize))
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if deref(got.Typography.PageSize) != deref(tc.want) || (got.Typography.PageSize == nil) != (tc.want == nil) {
				t.Fatalf("Typography.PageSize = %v, want %v", got.Typography.PageSize, tc.want)
			}
		})
	}
}

func TestLayoutFromReportPreservesPageSize(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   *string
		want string
	}{
		{name: "A4", in: ptr("A4"), want: "A4"},
		{name: "LETTER", in: ptr("LETTER"), want: "LETTER"},
		{name: "legacy nil falls back to LETTER", in: nil, want: "LETTER"},
		{name: "legacy empty string falls back to LETTER", in: ptr(""), want: "LETTER"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := fixtureModel()
			m.Theme.PageSize = tc.in
			got := LayoutFromReport(m)
			if deref(got.Typography.PageSize) != tc.want {
				t.Fatalf("LayoutFromReport PageSize = %q, want %q", deref(got.Typography.PageSize), tc.want)
			}
		})
	}
}

func TestApplyClientPreferencesHandlesLegacyEmptyPageSize(t *testing.T) {
	def := ProfessionalPentestTemplate()
	def.Typography.PageSize = ptr("")
	applyClientPreferences(&def, map[string]any{"pageSize": "LETTER"})
	if deref(def.Typography.PageSize) != "LETTER" {
		t.Fatalf("applyClientPreferences on empty-string pageSize = %q, want LETTER", deref(def.Typography.PageSize))
	}
}

func TestNewReportsDefaultToA4WhilePreservingExistingLetterReportsAndTemplates(t *testing.T) {
	f := newFixture(t)
	meta := audit.RequestMeta{}
	author := f.actor(f.author)
	approver := f.actor(f.approver)

	t.Run("new reports from built-in starters default to A4 in model, PDF, and DOCX", func(t *testing.T) {
		starters := []struct {
			name string
			def  TemplateDefinition
		}{
			{"Pentest A4 Default", ProfessionalPentestTemplate()},
			{"Red Team A4 Default", RedTeamReportTemplate()},
			{"Purple Team A4 Default", PurpleTeamReportTemplate()},
			{"Essential Eight A4 Default", EssentialEightReportTemplate()},
		}
		for _, st := range starters {
			var created *Created
			if err := f.in(f.orgA, func(ctx context.Context) error {
				tpl, err := f.svc.CreateTemplate(ctx, meta, author, st.name, "", mustJSON(st.def), nil)
				if err != nil {
					return err
				}
				created, err = f.svc.CreateReport(ctx, meta, author, f.engagement, tpl.ID, st.name+" Report", "")
				return err
			}); err != nil {
				t.Fatalf("%s: %v", st.name, err)
			}
			if deref(created.Model.Theme.PageSize) != "A4" {
				t.Fatalf("%s: new report Theme.PageSize = %q, want A4", st.name, deref(created.Model.Theme.PageSize))
			}
			pdf, err := RenderPDF(created.Model)
			if err != nil {
				t.Fatalf("%s RenderPDF: %v", st.name, err)
			}
			assertPDFPageSize(t, pdf, "595.28", "841.89")
			docx, err := RenderDOCX(created.Model)
			if err != nil {
				t.Fatalf("%s RenderDOCX: %v", st.name, err)
			}
			assertDOCXPageSize(t, docx, "11906", "16838")
		}
	})

	t.Run("saved template configured as US Letter stays US Letter even when client prefers A4", func(t *testing.T) {
		clientID := uuid.NewString()
		engID := uuid.NewString()
		f.exec(`insert into clients (id, organisation_id, name, report_preferences) values ($1, $2, 'A4 Pref Client', '{"pageSize":"A4"}'::jsonb)`, clientID, f.orgA)
		f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, status)
values ($1, $2, $3, 'Pinned Letter Eng', 'ENG-LTR-01', 'Web Application Assessment', 'reporting')`, engID, f.orgA, clientID)

		def := ProfessionalPentestTemplate()
		def.Typography.PageSize = ptr("LETTER")
		var tpl *TemplateRow
		var created *Created
		if err := f.in(f.orgA, func(ctx context.Context) error {
			var err error
			tpl, err = f.svc.CreateTemplate(ctx, meta, author, "US Letter Pinned Template", "", mustJSON(def), nil)
			if err != nil {
				return err
			}
			created, err = f.svc.CreateReport(ctx, meta, author, engID, tpl.ID, "Pinned US Letter Report", "")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if deref(created.Model.Theme.PageSize) != "LETTER" {
			t.Fatalf("pinned Letter template produced Theme.PageSize = %q, want LETTER", deref(created.Model.Theme.PageSize))
		}
		pdf, err := RenderPDF(created.Model)
		if err != nil {
			t.Fatal(err)
		}
		assertPDFPageSize(t, pdf, "612.00", "792.00")
		docx, err := RenderDOCX(created.Model)
		if err != nil {
			t.Fatal(err)
		}
		assertDOCXPageSize(t, docx, "12240", "15840")
	})

	t.Run("client US Letter preference overrides default template and renders US Letter", func(t *testing.T) {
		clientID := uuid.NewString()
		engID := uuid.NewString()
		f.exec(`insert into clients (id, organisation_id, name, report_preferences) values ($1, $2, 'US Client', '{"pageSize":"LETTER"}'::jsonb)`, clientID, f.orgA)
		f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, status)
values ($1, $2, $3, 'US Client Eng', 'ENG-US-01', 'Web Application Assessment', 'reporting')`, engID, f.orgA, clientID)

		var created *Created
		if err := f.in(f.orgA, func(ctx context.Context) error {
			tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Starter For US Client", "", mustJSON(ProfessionalPentestTemplate()), nil)
			if err != nil {
				return err
			}
			created, err = f.svc.CreateReport(ctx, meta, author, engID, tpl.ID, "US Client Report", "")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if deref(created.Model.Theme.PageSize) != "LETTER" {
			t.Fatalf("client Letter preference produced Theme.PageSize = %q, want LETTER", deref(created.Model.Theme.PageSize))
		}
		pdf, err := RenderPDF(created.Model)
		if err != nil {
			t.Fatal(err)
		}
		assertPDFPageSize(t, pdf, "612.00", "792.00")
		docx, err := RenderDOCX(created.Model)
		if err != nil {
			t.Fatal(err)
		}
		assertDOCXPageSize(t, docx, "12240", "15840")
		assertHTMLPageSize(t, RenderHTML(created.Model), "@page{size:letter}")

		// Legacy/imported template row with explicit empty string pageSize:"" must also honour client Letter preference.
		var emptySizeTplID string
		if err := f.in(f.orgA, func(ctx context.Context) error {
			tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Legacy Empty PageSize Tpl", "", mustJSON(ProfessionalPentestTemplate()), nil)
			if err != nil {
				return err
			}
			emptySizeTplID = tpl.ID
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		legacyDef := ProfessionalPentestTemplate()
		legacyDef.Typography.PageSize = ptr("")
		f.exec(`update report_templates set definition = $1 where id = $2`, mustJSON(legacyDef), emptySizeTplID)
		var fromEmptyTpl *Created
		if err := f.in(f.orgA, func(ctx context.Context) error {
			var err error
			fromEmptyTpl, err = f.svc.CreateReport(ctx, meta, author, engID, emptySizeTplID, "US Client Legacy Template Report", "")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if deref(fromEmptyTpl.Model.Theme.PageSize) != "LETTER" {
			t.Fatalf("legacy empty-string template produced Theme.PageSize = %q, want LETTER", deref(fromEmptyTpl.Model.Theme.PageSize))
		}
	})

	t.Run("existing stored Letter, nil, and empty-string pageSize reports keep US Letter across refresh, draft save, and revision", func(t *testing.T) {
		var tplID string
		if err := f.in(f.orgA, func(ctx context.Context) error {
			tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Unpinned Template For Legacy Check", "", mustJSON(ProfessionalPentestTemplate()), nil)
			if err != nil {
				return err
			}
			tplID = tpl.ID
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		for _, tc := range []struct {
			name       string
			storedSize *string
		}{
			{name: "explicit stored LETTER", storedSize: ptr("LETTER")},
			{name: "legacy omitted pageSize", storedSize: nil},
			{name: "legacy empty-string pageSize", storedSize: ptr("")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var created *Created
				if err := f.in(f.orgA, func(ctx context.Context) error {
					var err error
					created, err = f.svc.CreateReport(ctx, meta, author, f.engagement, tplID, "Existing "+tc.name, "")
					return err
				}); err != nil {
					t.Fatal(err)
				}

				// Overwrite stored report_versions.content to simulate a pre-upgrade report.
				legacy := created.Model.clone()
				legacy.Theme.PageSize = tc.storedSize
				legacy.EditRevision = nil
				rawLegacy, err := json.Marshal(legacy)
				if err != nil {
					t.Fatal(err)
				}
				f.exec(`update report_versions set content = $1 where id = $2`, rawLegacy, created.Version.ID)

				// 1. Direct render preserves US Letter.
				var storedRaw []byte
				if err := f.pool.QueryRow(context.Background(), `select content from report_versions where id = $1`, created.Version.ID).Scan(&storedRaw); err != nil {
					t.Fatal(err)
				}
				storedModel, err := parseModel(storedRaw)
				if err != nil {
					t.Fatal(err)
				}
				pdf, err := RenderPDF(storedModel)
				if err != nil {
					t.Fatal(err)
				}
				assertPDFPageSize(t, pdf, "612.00", "792.00")
				docx, err := RenderDOCX(storedModel)
				if err != nil {
					t.Fatal(err)
				}
				assertDOCXPageSize(t, docx, "12240", "15840")

				// 2. RefreshFindings preserves US Letter.
				var refreshed *DocumentModel
				if err := f.in(f.orgA, func(ctx context.Context) error {
					var err error
					refreshed, err = f.svc.RefreshFindings(ctx, meta, author, created.Report.ID)
					return err
				}); err != nil {
					t.Fatal(err)
				}
				pdf, err = RenderPDF(refreshed)
				if err != nil {
					t.Fatal(err)
				}
				assertPDFPageSize(t, pdf, "612.00", "792.00")
				docx, err = RenderDOCX(refreshed)
				if err != nil {
					t.Fatal(err)
				}
				assertDOCXPageSize(t, docx, "12240", "15840")

				// 3. Round-tripping through LayoutFromReport + SaveDraft preserves US Letter.
				layout := LayoutFromReport(refreshed)
				if deref(layout.Typography.PageSize) != "LETTER" {
					t.Fatalf("LayoutFromReport PageSize = %q, want LETTER", deref(layout.Typography.PageSize))
				}
				var saved *DocumentModel
				if err := f.in(f.orgA, func(ctx context.Context) error {
					var err error
					saved, err = f.svc.SaveDraft(ctx, meta, author, created.Report.ID, created.Version.ID, *refreshed.EditRevision, mustJSON(layout), nil, nil)
					return err
				}); err != nil {
					t.Fatal(err)
				}
				if deref(saved.Theme.PageSize) != "LETTER" {
					t.Fatalf("SaveDraft changed PageSize to %q, want LETTER", deref(saved.Theme.PageSize))
				}

				// 4. CreateRevision after publishing (even with EditRevision == nil) preserves US Letter.
				f.exec(`update report_versions set content = $1, status = 'published', immutable = true where id = $2`, rawLegacy, created.Version.ID)
				f.exec(`update reports set status = 'published' where id = $1`, created.Report.ID)
				var rev *VersionRow
				if err := f.in(f.orgA, func(ctx context.Context) error {
					var err error
					rev, err = f.svc.CreateRevision(ctx, meta, approver, created.Report.ID)
					return err
				}); err != nil {
					t.Fatal(err)
				}
				revModel, err := parseModel(rev.Content)
				if err != nil {
					t.Fatal(err)
				}
				if deref(revModel.Theme.PageSize) != "LETTER" {
					t.Fatalf("CreateRevision changed existing Letter report to %q, want LETTER", deref(revModel.Theme.PageSize))
				}
				pdf, err = RenderPDF(revModel)
				if err != nil {
					t.Fatal(err)
				}
				assertPDFPageSize(t, pdf, "612.00", "792.00")
				docx, err = RenderDOCX(revModel)
				if err != nil {
					t.Fatal(err)
				}
				assertDOCXPageSize(t, docx, "12240", "15840")
			})
		}
	})

	t.Run("changing the template keeps the draft's page size unless the template names one", func(t *testing.T) {
		withSize := func(size string) TemplateDefinition {
			def := ProfessionalPentestTemplate()
			if size != "" {
				def.Typography.PageSize = ptr(size)
			}
			return def
		}
		for _, tc := range []struct{ name, stored, template, want string }{
			{"Letter draft, no size in the template", "LETTER", "", "LETTER"},
			{"older draft without a size", "", "", "LETTER"},
			{"A4 draft, no size in the template", "A4", "", "A4"},
			{"Letter draft, template names A4", "LETTER", "A4", "A4"},
			{"A4 draft, template names Letter", "A4", "LETTER", "LETTER"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var created *Created
				var revised *TemplateRow
				if err := f.in(f.orgA, func(ctx context.Context) error {
					tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Switch "+tc.name, "", mustJSON(withSize("")), nil)
					if err != nil {
						return err
					}
					if created, err = f.svc.CreateReport(ctx, meta, author, f.engagement, tpl.ID, "Switch "+tc.name, ""); err != nil {
						return err
					}
					revised, err = f.svc.ReviseTemplate(ctx, meta, author, tpl.ID, mustJSON(withSize(tc.template)), nil)
					return err
				}); err != nil {
					t.Fatal(err)
				}
				stored := created.Model.clone()
				stored.Theme.PageSize = nil
				if tc.stored != "" {
					stored.Theme.PageSize = ptr(tc.stored)
				}
				f.exec(`update report_versions set content = $1 where id = $2`, mustJSON(stored), created.Version.ID)

				var preview *TemplateSwitchPreview
				var switched *DocumentModel
				if err := f.in(f.orgA, func(ctx context.Context) error {
					var err error
					if preview, err = f.svc.PreviewTemplateSwitch(ctx, author, created.Report.ID, revised.ID); err != nil {
						return err
					}
					switched, err = f.svc.SwitchTemplate(ctx, meta, author, created.Report.ID, revised.ID, or(stored.EditRevision, "initial"))
					return err
				}); err != nil {
					t.Fatal(err)
				}
				if got := deref(switched.Theme.PageSize); got != tc.want {
					t.Errorf("page size after the switch = %q, want %q", got, tc.want)
				}
				announced := slices.ContainsFunc(preview.StyleChanges, func(change string) bool { return strings.HasPrefix(change, "Page size: ") })
				if changes := orDefault(tc.stored, "LETTER") != tc.want; announced != changes {
					t.Errorf("preview announces a page size change: %v, want %v (%v)", announced, changes, preview.StyleChanges)
				}
			})
		}
	})

	t.Run("SaveDraft allows changing page size between A4 and LETTER", func(t *testing.T) {
		var created *Created
		if err := f.in(f.orgA, func(ctx context.Context) error {
			tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Switchable Page Size Tpl", "", mustJSON(ProfessionalPentestTemplate()), nil)
			if err != nil {
				return err
			}
			created, err = f.svc.CreateReport(ctx, meta, author, f.engagement, tpl.ID, "Switchable Page Size Report", "")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if deref(created.Model.Theme.PageSize) != "A4" {
			t.Fatalf("initial PageSize = %q, want A4", deref(created.Model.Theme.PageSize))
		}
		layout := LayoutFromReport(created.Model)
		layout.Typography.PageSize = ptr("LETTER")
		var saved *DocumentModel
		if err := f.in(f.orgA, func(ctx context.Context) error {
			var err error
			saved, err = f.svc.SaveDraft(ctx, meta, author, created.Report.ID, created.Version.ID, or(created.Model.EditRevision, "initial"), mustJSON(layout), nil, nil)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if deref(saved.Theme.PageSize) != "LETTER" {
			t.Fatalf("updated PageSize = %q, want LETTER", deref(saved.Theme.PageSize))
		}
		pdf, err := RenderPDF(saved)
		if err != nil {
			t.Fatal(err)
		}
		assertPDFPageSize(t, pdf, "612.00", "792.00")
		docx, err := RenderDOCX(saved)
		if err != nil {
			t.Fatal(err)
		}
		assertDOCXPageSize(t, docx, "12240", "15840")
	})
}
