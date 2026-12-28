package portal

// Port of src/lib/reports/portal-sheet.ts: minimal CSV and stored-ZIP XLSX
// helpers for portal finding exports. The ZIP is hand-built exactly like the
// TS version (no data descriptors, zero timestamps) so output is
// byte-identical.

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"regexp"
	"strings"
	"unicode/utf16"
)

// SheetRow mirrors PortalSheetRow.
type SheetRow struct {
	Identifier        string
	Title             string
	Severity          string
	Status            string
	ClientOwner       string
	DueAt             string
	RetestStatus      string
	RemediationStatus string
	AffectedAssets    []string
}

var sheetHeaders = []string{
	"identifier",
	"title",
	"severity",
	"status",
	"clientOwner",
	"dueAt",
	"retestStatus",
	"remediationStatus",
	"affectedAssets",
}

func (r SheetRow) cells() []string {
	return []string{r.Identifier, r.Title, r.Severity, r.Status, r.ClientOwner, r.DueAt, r.RetestStatus, r.RemediationStatus, assetCell(r.AffectedAssets)}
}

// maxCellText is under the 32,767 characters a spreadsheet cell can hold.
const maxCellText = 32_000

func assetCell(names []string) string {
	var out strings.Builder
	length := 0
	for i, name := range names {
		length += len(utf16.Encode([]rune(name))) + 2
		if length > maxCellText {
			return out.String() + "; " + itoa(len(names)-i) + " more"
		}
		if i > 0 {
			out.WriteString("; ")
		}
		out.WriteString(name)
	}
	return out.String()
}

// FindingsToCSV mirrors findingsToCsv.
func FindingsToCSV(rows []SheetRow) string {
	lines := []string{strings.Join(sheetHeaders, ",")}
	for _, row := range rows {
		cells := row.cells()
		for i, c := range cells {
			cells[i] = csvEscape(c)
		}
		lines = append(lines, strings.Join(cells, ","))
	}
	return strings.Join(lines, "\n") + "\n"
}

var (
	formulaLead = regexp.MustCompile(`^([=+\-@\t\r\n]|[ \t\r\n]+[=+\-@])`)
	needsQuote  = regexp.MustCompile(`[",\n\r]`)
)

func guardSpreadsheetFormula(value string) string {
	if formulaLead.MatchString(value) {
		return "'" + value
	}
	return value
}

func csvEscape(value string) string {
	// Neutralise spreadsheet formula injection (matches the audit CSV export).
	text := guardSpreadsheetFormula(value)
	if needsQuote.MatchString(text) {
		return `"` + strings.ReplaceAll(text, `"`, `""`) + `"`
	}
	return text
}

// FindingsToXLSX mirrors findingsToXlsx.
func FindingsToXLSX(rows []SheetRow) []byte {
	sheetRows := [][]string{append([]string(nil), sheetHeaders...)}
	for _, row := range rows {
		sheetRows = append(sheetRows, row.cells())
	}
	files := []zipFile{
		{"[Content_Types].xml", []byte(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>`)},
		{"_rels/.rels", []byte(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>`)},
		{"xl/workbook.xml", []byte(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="Findings" sheetId="1" r:id="rId1"/>
  </sheets>
</workbook>`)},
		{"xl/_rels/workbook.xml.rels", []byte(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>`)},
		{"xl/worksheets/sheet1.xml", []byte(worksheetXML(sheetRows))},
	}
	return buildStoredZip(files)
}

func worksheetXML(rows [][]string) string {
	var body strings.Builder
	for rowIndex, row := range rows {
		r := itoa(rowIndex + 1)
		body.WriteString(`<row r="` + r + `">`)
		for colIndex, value := range row {
			ref := columnName(colIndex) + r
			body.WriteString(`<c r="` + ref + `" t="inlineStr"><is><t>` + escapeXML(guardSpreadsheetFormula(value)) + `</t></is></c>`)
		}
		body.WriteString(`</row>`)
	}
	return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>` + body.String() + `</sheetData></worksheet>`
}

func columnName(index int) string {
	n := index
	name := ""
	for {
		name = string(rune('A'+n%26)) + name
		n = n/26 - 1
		if n < 0 {
			return name
		}
	}
}

// stripInvalidXML drops control characters forbidden by XML 1.0 so exported
// spreadsheets stay readable even when finding text contains control bytes.
func stripInvalidXML(v string) string {
	return strings.Map(func(r rune) rune {
		if r == 0x9 || r == 0xA || r == 0xD || (r >= 0x20 && r <= 0xD7FF) || (r >= 0xE000 && r <= 0xFFFD) || r >= 0x10000 {
			return r
		}
		return -1
	}, v)
}

func escapeXML(value string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;").Replace(stripInvalidXML(value))
}

type zipFile struct {
	name string
	data []byte
}

func buildStoredZip(files []zipFile) []byte {
	var locals, centrals bytes.Buffer
	le := binary.LittleEndian
	u16 := func(b *bytes.Buffer, v uint16) { _ = binary.Write(b, le, v) }
	u32 := func(b *bytes.Buffer, v uint32) { _ = binary.Write(b, le, v) }
	for _, f := range files {
		name := []byte(f.name)
		crc := crc32.ChecksumIEEE(f.data)
		size := uint32(len(f.data))
		offset := uint32(locals.Len())

		u32(&locals, 0x04034b50)
		u16(&locals, 20)
		u16(&locals, 0)
		u16(&locals, 0)
		u16(&locals, 0)
		u16(&locals, 0)
		u32(&locals, crc)
		u32(&locals, size)
		u32(&locals, size)
		u16(&locals, uint16(len(name)))
		u16(&locals, 0)
		locals.Write(name)
		locals.Write(f.data)

		u32(&centrals, 0x02014b50)
		u16(&centrals, 20)
		u16(&centrals, 20)
		u16(&centrals, 0)
		u16(&centrals, 0)
		u16(&centrals, 0)
		u16(&centrals, 0)
		u32(&centrals, crc)
		u32(&centrals, size)
		u32(&centrals, size)
		u16(&centrals, uint16(len(name)))
		u16(&centrals, 0)
		u16(&centrals, 0)
		u16(&centrals, 0)
		u16(&centrals, 0)
		u32(&centrals, 0)
		u32(&centrals, offset)
		centrals.Write(name)
	}
	var out bytes.Buffer
	out.Write(locals.Bytes())
	out.Write(centrals.Bytes())
	u32(&out, 0x06054b50)
	u16(&out, 0)
	u16(&out, 0)
	u16(&out, uint16(len(files)))
	u16(&out, uint16(len(files)))
	u32(&out, uint32(centrals.Len()))
	u32(&out, uint32(locals.Len()))
	u16(&out, 0)
	return out.Bytes()
}
