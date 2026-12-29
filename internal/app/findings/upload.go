package findings

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"dingodocs/internal/httpx"
)

// Ports src/lib/security/upload.ts and the upload part of request-body.ts.

var allowedMediaTypes = map[string]bool{
	"image/png": true, "image/jpeg": true, "image/webp": true, "video/mp4": true,
	"text/plain": true, "text/csv": true, "application/json": true, "application/xml": true,
	"application/pdf": true, "application/zip": true,
	"application/vnd.openxmlformats-officedocument.wordprocessingml.document": true,
	"application/vnd.tcpdump.pcap":                                            true, "application/yaml": true,
}

const (
	defaultMaxUploadBytes  int64 = 104_857_600
	absoluteMaxUploadBytes int64 = 1_073_741_824
	multipartOverheadBytes int64 = 1_048_576
)

var digits = regexp.MustCompile(`^[0-9]+$`)

// MaxUploadBytes mirrors maxUploadBytes (getenv = config lookup).
func MaxUploadBytes(getenv func(string) string) (int64, error) {
	raw := getenv("MAX_UPLOAD_BYTES")
	if raw == "" {
		return defaultMaxUploadBytes, nil
	}
	if !digits.MatchString(raw) {
		return 0, errors.New("MAX_UPLOAD_BYTES is invalid")
	}
	max, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || max < 1 || max > absoluteMaxUploadBytes {
		return 0, errors.New("MAX_UPLOAD_BYTES is invalid")
	}
	return max, nil
}

// MaxUploadRequestBytes mirrors maxUploadRequestBytes.
func MaxUploadRequestBytes(getenv func(string) string) (int64, error) {
	raw := getenv("MAX_UPLOAD_REQUEST_BYTES")
	if raw == "" {
		max, err := MaxUploadBytes(getenv)
		return max + multipartOverheadBytes, err
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if !digits.MatchString(raw) || err != nil || n < 1 || n > 9007199254740991 {
		return 0, errors.New("MAX_UPLOAD_REQUEST_BYTES is invalid")
	}
	return n, nil
}

var unsafeFilename = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// SafeUploadFilename mirrors safeUploadFilename (slice on UTF-16 units is
// equivalent here: the result is ASCII only).
func SafeUploadFilename(filename string) string {
	s := unsafeFilename.ReplaceAllString(norm.NFKC.String(filename), "-")
	if len(s) > 120 {
		s = s[:120]
	}
	if s == "" {
		return "evidence"
	}
	return s
}

// ValidatedUpload mirrors validateUpload's result.
type ValidatedUpload struct {
	SafeName, StorageKey string
}

// ValidateUpload mirrors validateUpload.
func ValidateUpload(getenv func(string) string, size int64, mediaType, filename string) (ValidatedUpload, error) {
	max, err := MaxUploadBytes(getenv)
	if err != nil {
		return ValidatedUpload{}, err
	}
	if size <= 0 || size > max {
		return ValidatedUpload{}, fmt.Errorf("File must be between 1 byte and %d bytes", max)
	}
	if !allowedMediaTypes[strings.ToLower(mediaType)] {
		return ValidatedUpload{}, errors.New("File type is not permitted")
	}
	safe := SafeUploadFilename(filename)
	return ValidatedUpload{
		SafeName:   safe,
		StorageKey: time.Now().UTC().Format("2006-01-02") + "/" + httpx.NewUUID() + "-" + safe,
	}, nil
}

// ValidateContentSignature mirrors validateContentSignature.
func ValidateContentSignature(b []byte, declaredMediaType string) (string, error) {
	declared := strings.ToLower(declaredMediaType)
	detected := DetectMediaType(b)
	compatible := detected == declared ||
		(detected == "application/zip" && (declared == "application/zip" ||
			declared == "application/vnd.openxmlformats-officedocument.wordprocessingml.document")) ||
		(detected == "text/plain" && (declared == "text/plain" || declared == "text/csv" || declared == "application/yaml"))
	if !compatible {
		return "", fmt.Errorf("File content does not match declared media type %s", declaredMediaType)
	}
	return detected, nil
}

func hasPrefix(b []byte, sig ...byte) bool { return bytes.HasPrefix(b, sig) }

func asciiAt(b []byte, start, end int) string {
	if start >= len(b) {
		return ""
	}
	if end > len(b) {
		end = len(b)
	}
	return string(b[start:end])
}

// DetectMediaType mirrors detectMediaType.
func DetectMediaType(b []byte) string {
	switch {
	case hasPrefix(b, 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a):
		return "image/png"
	case hasPrefix(b, 0xff, 0xd8, 0xff):
		return "image/jpeg"
	case asciiAt(b, 0, 4) == "RIFF" && asciiAt(b, 8, 12) == "WEBP":
		return "image/webp"
	case asciiAt(b, 0, 4) == "%PDF":
		return "application/pdf"
	case hasPrefix(b, 0x50, 0x4b, 0x03, 0x04):
		return "application/zip"
	case asciiAt(b, 4, 8) == "ftyp":
		return "video/mp4"
	case hasPrefix(b, 0xd4, 0xc3, 0xb2, 0xa1), hasPrefix(b, 0xa1, 0xb2, 0xc3, 0xd4), hasPrefix(b, 0x0a, 0x0d, 0x0d, 0x0a):
		return "application/vnd.tcpdump.pcap"
	}
	if bytes.IndexByte(b, 0) >= 0 || !utf8.Valid(b) {
		return "application/octet-stream"
	}
	decoded := strings.TrimPrefix(string(b), "\ufeff")
	trimmed := strings.TrimLeftFunc(decoded, func(r rune) bool { return unicode.IsSpace(r) || r == 0xfeff })
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		if json.Valid([]byte(decoded)) {
			return "application/json"
		}
		return "text/plain"
	}
	if strings.HasPrefix(trimmed, "<") {
		return "application/xml"
	}
	return "text/plain"
}

var inlinePreviewTypes = map[string]bool{
	"image/png": true, "image/jpeg": true, "image/webp": true,
}

// PreviewContentType mirrors previewContentType for safe inline media types.
func PreviewContentType(mediaType string) string {
	if inlinePreviewTypes[mediaType] {
		return mediaType
	}
	return "text/plain; charset=utf-8"
}

// IsSafeInlinePreview reports whether an evidence media type is safe to render
// inline inside a sandboxed preview tab. Active formats (PDF), Office documents
// (DOCX), video (MP4), and binary archives (ZIP, PCAP, octet-stream) download
// as attachments instead.
func IsSafeInlinePreview(mediaType string) bool {
	switch mediaType {
	case "image/png", "image/jpeg", "image/webp",
		"text/plain", "text/csv", "application/json", "application/xml", "application/yaml":
		return true
	default:
		return false
	}
}

// ---- src/lib/storage/s3.ts formatDisposition ----------------------------

var nonPrintable = regexp.MustCompile(`[^\x20-\x7e]+`)

func utf16Slice(s string, n int) string {
	units := 0
	for i, r := range s {
		w := 1
		if r > 0xffff {
			w = 2
		}
		if units+w > n {
			return s[:i]
		}
		units += w
	}
	return s
}

func formatDisposition(kind, filename string) string {
	name := strings.TrimSpace(norm.NFC.String(filename))
	if name == "" {
		return kind
	}
	fallback := strings.NewReplacer(`"`, "_", `\`, "_", "/", "_").Replace(nonPrintable.ReplaceAllString(name, "_"))
	fallback = utf16Slice(fallback, 200)
	if fallback == "" {
		fallback = "download"
	}
	encoded := strings.NewReplacer("'", "%27", "(", "%28", ")", "%29", "*", "%2A").Replace(encodeURIComponent(utf16Slice(name, 200)))
	return fmt.Sprintf(`%s; filename="%s"; filename*=UTF-8''%s`, kind, fallback, encoded)
}

// AttachmentDisposition mirrors attachmentDisposition.
func AttachmentDisposition(filename string) string { return formatDisposition("attachment", filename) }

// InlineDisposition mirrors inlineDisposition.
func InlineDisposition(filename string) string { return formatDisposition("inline", filename) }
