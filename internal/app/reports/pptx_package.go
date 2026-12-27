package reports

import (
	"fmt"
	"strings"
)

// The fixed parts of a PowerPoint package. PowerPoint offers to repair a file
// whose slides have no layout, master and theme behind them.

const (
	pptxNamespaces = `xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"`
	pptxRelType    = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"
	pptxPartType   = "application/vnd.openxmlformats-officedocument.presentationml."
	pptxGroup      = `<p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>`
	pptxTitlePh    = `<p:ph type="title"/>`
	pptxBodyPh     = `<p:ph type="body" idx="1"/>`
)

// pptxShape is a title or body placeholder with its position and paragraphs.
func pptxShape(id int, name, placeholder string, top, height int, paragraphs string) string {
	return fmt.Sprintf(`<p:sp><p:nvSpPr><p:cNvPr id="%d" name="%s"/><p:cNvSpPr><a:spLocks noGrp="1"/></p:cNvSpPr><p:nvPr>%s</p:nvPr></p:nvSpPr>
<p:spPr><a:xfrm><a:off x="457200" y="%d"/><a:ext cx="8229600" cy="%d"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></p:spPr>
<p:txBody><a:bodyPr/><a:lstStyle/>%s</p:txBody></p:sp>`, id, name, placeholder, top, height, paragraphs)
}

// pptxPlaceholders are the shapes the master and its layout share.
func pptxPlaceholders() string {
	prompt := func(text string) string { return `<a:p><a:r><a:rPr lang="en-AU"/><a:t>` + text + `</a:t></a:r></a:p>` }
	return pptxGroup +
		pptxShape(2, "Title", pptxTitlePh, 274320, 914400, prompt("Click to edit the title")) +
		pptxShape(3, "Body", pptxBodyPh, 1371600, pptxSlideHeight-1371600-457200, prompt("Click to edit the text"))
}

func pptxRels(targets ...[2]string) string {
	var b strings.Builder
	for i, t := range targets {
		fmt.Fprintf(&b, `<Relationship Id="rId%d" Type="%s%s" Target="%s"/>`, i+1, pptxRelType, t[0], t[1])
	}
	return xmlHeader + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` + b.String() + `</Relationships>`
}

func pptxTheme(t Theme) string {
	rgb := func(name, hex string) string {
		return `<a:` + name + `><a:srgbClr val="` + hex + `"/></a:` + name + `>`
	}
	font := func(name, face string) string {
		return `<a:` + name + `><a:latin typeface="` + escapeXML(safeFont(face)) + `"/><a:ea typeface=""/><a:cs typeface=""/></a:` + name + `>`
	}
	primary, accent := safeHex(t.PrimaryColour, "174B6B"), safeHex(t.AccentColour, "D59B2D")
	// The format scheme needs three of everything, even when nothing uses it.
	fill := `<a:solidFill><a:schemeClr val="phClr"/></a:solidFill>`
	line := func(w int) string {
		return fmt.Sprintf(`<a:ln w="%d" cap="flat" cmpd="sng" algn="ctr">%s<a:prstDash val="solid"/></a:ln>`, w, fill)
	}
	return xmlHeader + `<a:theme xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" name="Report"><a:themeElements>` +
		`<a:clrScheme name="Report">` + rgb("dk1", "000000") + rgb("lt1", "FFFFFF") + rgb("dk2", "263746") + rgb("lt2", "EEF3F6") +
		rgb("accent1", primary) + rgb("accent2", accent) + rgb("accent3", "53616D") + rgb("accent4", "8A9BA8") + rgb("accent5", "B5C2CB") + rgb("accent6", "D7DBE2") +
		rgb("hlink", primary) + rgb("folHlink", "53616D") + `</a:clrScheme>` +
		`<a:fontScheme name="Report">` + font("majorFont", t.HeadingFont) + font("minorFont", t.BodyFont) + `</a:fontScheme>` +
		`<a:fmtScheme name="Report"><a:fillStyleLst>` + strings.Repeat(fill, 3) + `</a:fillStyleLst><a:lnStyleLst>` + line(6350) + line(12700) + line(19050) + `</a:lnStyleLst>` +
		`<a:effectStyleLst>` + strings.Repeat(`<a:effectStyle><a:effectLst/></a:effectStyle>`, 3) + `</a:effectStyleLst><a:bgFillStyleLst>` + strings.Repeat(fill, 3) + `</a:bgFillStyleLst></a:fmtScheme>` +
		`</a:themeElements></a:theme>`
}

func pptxMaster() string {
	style := func(name, font string, size int, bold string) string {
		return fmt.Sprintf(`<p:%s><a:lvl1pPr marL="0" indent="0" algn="l"><a:buNone/><a:defRPr sz="%d"%s><a:solidFill><a:schemeClr val="tx1"/></a:solidFill><a:latin typeface="%s"/></a:defRPr></a:lvl1pPr></p:%s>`, name, size, bold, font, name)
	}
	return xmlHeader + `<p:sldMaster ` + pptxNamespaces + `><p:cSld><p:bg><p:bgPr><a:solidFill><a:schemeClr val="bg1"/></a:solidFill><a:effectLst/></p:bgPr></p:bg><p:spTree>` + pptxPlaceholders() + `</p:spTree></p:cSld>` +
		`<p:clrMap bg1="lt1" tx1="dk1" bg2="lt2" tx2="dk2" accent1="accent1" accent2="accent2" accent3="accent3" accent4="accent4" accent5="accent5" accent6="accent6" hlink="hlink" folHlink="folHlink"/>` +
		`<p:sldLayoutIdLst><p:sldLayoutId id="2147483649" r:id="rId1"/></p:sldLayoutIdLst>` +
		`<p:txStyles>` + style("titleStyle", "+mj-lt", 3200, ` b="1"`) + style("bodyStyle", "+mn-lt", 1800, "") + style("otherStyle", "+mn-lt", 1800, "") + `</p:txStyles></p:sldMaster>`
}

func pptxLayout() string {
	return xmlHeader + `<p:sldLayout ` + pptxNamespaces + ` type="obj" preserve="1"><p:cSld name="Title and text"><p:spTree>` + pptxPlaceholders() + `</p:spTree></p:cSld><p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:sldLayout>`
}

// pptxPackage assembles slides into a presentation.
func pptxPackage(slides []string, theme Theme) []byte {
	override := func(part, contentType string) string {
		return `<Override PartName="/ppt/` + part + `" ContentType="` + contentType + `"/>`
	}
	types := override("presentation.xml", pptxPartType+"presentation.main+xml") +
		override("slideMasters/slideMaster1.xml", pptxPartType+"slideMaster+xml") +
		override("slideLayouts/slideLayout1.xml", pptxPartType+"slideLayout+xml") +
		override("theme/theme1.xml", "application/vnd.openxmlformats-officedocument.theme+xml")
	var ids strings.Builder
	rels := [][2]string{{"slideMaster", "slideMasters/slideMaster1.xml"}}
	for i := range slides {
		name := fmt.Sprintf("slides/slide%d.xml", i+1)
		rels = append(rels, [2]string{"slide", name})
		fmt.Fprintf(&ids, `<p:sldId id="%d" r:id="rId%d"/>`, 256+i, len(rels))
		types += override(name, pptxPartType+"slide+xml")
	}
	rels = append(rels, [2]string{"theme", "theme/theme1.xml"})
	entries := []zipEntry{
		{"[Content_Types].xml", []byte(xmlHeader + `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
` + types + `
</Types>`)},
		{"_rels/.rels", []byte(pptxRels([2]string{"officeDocument", "ppt/presentation.xml"}))},
		{"ppt/presentation.xml", []byte(xmlHeader + `<p:presentation ` + pptxNamespaces + `>
<p:sldMasterIdLst><p:sldMasterId id="2147483648" r:id="rId1"/></p:sldMasterIdLst>
<p:sldIdLst>` + ids.String() + `</p:sldIdLst>
<p:sldSz cx="9144000" cy="6858000" type="screen4x3"/><p:notesSz cx="6858000" cy="9144000"/>
</p:presentation>`)},
		{"ppt/_rels/presentation.xml.rels", []byte(pptxRels(rels...))},
		{"ppt/slideMasters/slideMaster1.xml", []byte(pptxMaster())},
		{"ppt/slideMasters/_rels/slideMaster1.xml.rels", []byte(pptxRels([2]string{"slideLayout", "../slideLayouts/slideLayout1.xml"}, [2]string{"theme", "../theme/theme1.xml"}))},
		{"ppt/slideLayouts/slideLayout1.xml", []byte(pptxLayout())},
		{"ppt/slideLayouts/_rels/slideLayout1.xml.rels", []byte(pptxRels([2]string{"slideMaster", "../slideMasters/slideMaster1.xml"}))},
		{"ppt/theme/theme1.xml", []byte(pptxTheme(theme))},
	}
	for i, s := range slides {
		entries = append(entries,
			zipEntry{fmt.Sprintf("ppt/slides/slide%d.xml", i+1), []byte(s)},
			zipEntry{fmt.Sprintf("ppt/slides/_rels/slide%d.xml.rels", i+1), []byte(pptxRels([2]string{"slideLayout", "../slideLayouts/slideLayout1.xml"}))})
	}
	return createStoredZip(entries)
}
