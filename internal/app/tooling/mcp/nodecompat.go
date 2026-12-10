package mcp

import (
	"bytes"
	"fmt"
	"mime/multipart"
	"net/textproto"
	"strings"
	"unicode/utf8"
)

// decodeUTF8 mirrors Node's Buffer#toString("utf8") / readFile(path,
// "utf8"): the WHATWG UTF-8 decoder, which emits one U+FFFD per maximal
// invalid subsequence (0xFF 0xFF gives two, a truncated 0xE2 0x82 gives
// one). strings.ToValidUTF8 collapses whole runs into one U+FFFD and Go's
// utf8.DecodeRune splits truncated sequences byte by byte, so neither
// matches. A leading BOM is kept, as in Node.
func decodeUTF8(data []byte) string {
	if utf8.Valid(data) {
		return string(data)
	}
	var b strings.Builder
	b.Grow(len(data) + 8)
	needed, seen := 0, 0
	lower, upper := byte(0x80), byte(0xBF)
	start := 0
	for i := 0; i < len(data); i++ {
		c := data[i]
		if needed == 0 {
			start = i
			switch {
			case c <= 0x7F:
				b.WriteByte(c)
			case c >= 0xC2 && c <= 0xDF:
				needed = 1
			case c >= 0xE0 && c <= 0xEF:
				if c == 0xE0 {
					lower = 0xA0
				}
				if c == 0xED {
					upper = 0x9F
				}
				needed = 2
			case c >= 0xF0 && c <= 0xF4:
				if c == 0xF0 {
					lower = 0x90
				}
				if c == 0xF4 {
					upper = 0x8F
				}
				needed = 3
			default:
				b.WriteRune(utf8.RuneError)
			}
			continue
		}
		if c < lower || c > upper {
			// Error for the bytes so far; reprocess this byte.
			needed, seen, lower, upper = 0, 0, 0x80, 0xBF
			b.WriteRune(utf8.RuneError)
			i--
			continue
		}
		lower, upper = 0x80, 0xBF
		seen++
		if seen == needed {
			b.Write(data[start : i+1])
			needed, seen = 0, 0
		}
	}
	if needed != 0 {
		b.WriteRune(utf8.RuneError)
	}
	return b.String()
}

// fileType mirrors the File constructor's `type` handling: a type with any
// character outside U+0020..U+007E becomes "", anything else is
// lower-cased. undici then sends "" as application/octet-stream.
func fileType(mediaType string) string {
	for _, r := range mediaType {
		if r < 0x20 || r > 0x7E {
			return "application/octet-stream"
		}
	}
	if mediaType == "" {
		return "application/octet-stream"
	}
	return strings.ToLower(mediaType)
}

// formdataEscape mirrors undici's multipart encoder (formdata-polyfill):
// only LF, CR and `"` are percent-encoded; backslashes and other bytes are
// sent raw.
func formdataEscape(s string) string {
	return strings.NewReplacer("\n", "%0A", "\r", "%0D", `"`, "%22").Replace(s)
}

// normalizeLinefeeds mirrors undici: string field values use CRLF.
func normalizeLinefeeds(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
}

// undiciForm writes multipart/form-data the way undici encodes a FormData
// body (header text and escaping; the boundary is random in both).
type undiciForm struct {
	buf bytes.Buffer
	mw  *multipart.Writer
}

func newUndiciForm() *undiciForm {
	f := &undiciForm{}
	f.mw = multipart.NewWriter(&f.buf)
	return f
}

func (f *undiciForm) file(name, filename, mediaType string, data []byte) error {
	header := textproto.MIMEHeader{}
	disposition := fmt.Sprintf(`form-data; name="%s"`, formdataEscape(normalizeLinefeeds(name)))
	if filename != "" {
		disposition += fmt.Sprintf(`; filename="%s"`, formdataEscape(filename))
	}
	header["Content-Disposition"] = []string{disposition}
	header["Content-Type"] = []string{fileType(mediaType)}
	part, err := f.mw.CreatePart(header)
	if err != nil {
		return err
	}
	_, err = part.Write(data)
	return err
}

func (f *undiciForm) field(name, value string) error {
	header := textproto.MIMEHeader{}
	header["Content-Disposition"] = []string{fmt.Sprintf(`form-data; name="%s"`, formdataEscape(normalizeLinefeeds(name)))}
	part, err := f.mw.CreatePart(header)
	if err != nil {
		return err
	}
	_, err = part.Write([]byte(normalizeLinefeeds(value)))
	return err
}

func (f *undiciForm) close() ([]byte, string, error) {
	if err := f.mw.Close(); err != nil {
		return nil, "", err
	}
	return f.buf.Bytes(), f.mw.FormDataContentType(), nil
}
