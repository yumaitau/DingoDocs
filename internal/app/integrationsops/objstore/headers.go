// Package objstore implements the storage.Provider contract
// (src/lib/storage/*): local filesystem, S3-compatible (s3/minio/r2) and
// Azure Blob, selected by STORAGE_PROVIDER with the same env vars and key
// layout so existing evidence stays readable.
package objstore

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"math"
	"net/url"
	"strings"

	"golang.org/x/text/unicode/norm"
)

// passiveDownloadTypes may be served with their own Content-Type from a
// bucket origin (no script can run there).
var passiveDownloadTypes = map[string]bool{
	"image/png": true, "image/jpeg": true, "image/gif": true, "image/webp": true,
}

// DownloadContentType mirrors downloadContentType.
func DownloadContentType(contentType string) string {
	t := strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]))
	if passiveDownloadTypes[t] {
		return t
	}
	return "application/octet-stream"
}

// AttachmentDisposition mirrors attachmentDisposition.
func AttachmentDisposition(filename string) string { return formatDisposition("attachment", filename) }

// InlineDisposition mirrors inlineDisposition.
func InlineDisposition(filename string) string { return formatDisposition("inline", filename) }

func formatDisposition(kind, filename string) string {
	name := strings.TrimSpace(norm.NFC.String(filename))
	if name == "" {
		return kind
	}
	fallback := asciiFallback(name)
	if fallback == "" {
		fallback = "download"
	}
	return fmt.Sprintf(`%s; filename="%s"; filename*=UTF-8''%s`, kind, fallback, encodeRFC5987(sliceUTF16(name, 200)))
}

// asciiFallback: runs of non-printable-ASCII become "_", quote, backslash
// and slash become "_", then cut to 200 UTF-16 units (all ASCII here).
func asciiFallback(name string) string {
	var b strings.Builder
	inRun := false
	for _, r := range name {
		if r < 0x20 || r > 0x7e {
			if !inRun {
				b.WriteByte('_')
				inRun = true
			}
			continue
		}
		inRun = false
		if r == '"' || r == '\\' || r == '/' {
			b.WriteByte('_')
		} else {
			b.WriteRune(r)
		}
	}
	s := b.String()
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// sliceUTF16 mirrors String.prototype.slice(0, n) (UTF-16 code units),
// never splitting a surrogate pair mid-rune in Go terms.
func sliceUTF16(s string, n int) string {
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

// encodeRFC5987 mirrors encodeURIComponent plus escaping ' ( ) *.
func encodeRFC5987(s string) string {
	const unreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.!~"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if strings.IndexByte(unreserved, c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// meter hashes and counts bytes passing through a reader.
type meter struct {
	r    io.Reader
	h    hash.Hash
	size int64
}

func newMeter(r io.Reader) *meter { return &meter{r: r, h: sha256.New()} }

func (m *meter) Read(p []byte) (int, error) {
	n, err := m.r.Read(p)
	if n > 0 {
		m.h.Write(p[:n])
		m.size += int64(n)
	}
	return n, err
}

func (m *meter) sum() string { return hex.EncodeToString(m.h.Sum(nil)) }

// limitExpectedReader caps reads at expected+1 bytes when a caller declares
// ExpectedSize >= 0 so oversized streams trigger ErrSizeMismatch immediately
// without spooling unbounded data to disk or object storage.
func limitExpectedReader(r io.Reader, expected int64) io.Reader {
	if expected < 0 || expected == math.MaxInt64 {
		return r
	}
	return io.LimitReader(r, expected+1)
}

// ErrSizeMismatch mirrors "Uploaded size does not match declared size".
var ErrSizeMismatch = fmt.Errorf("Uploaded size does not match declared size")

// queryValue extracts a query parameter (test helper shared by providers).
func queryValue(raw, key string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Query().Get(key)
}
