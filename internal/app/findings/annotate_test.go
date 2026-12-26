package findings

import (
	"bytes"
	"hash/crc32"
	"image"
	"image/color"
	"image/png"
	"math"
	"runtime"
	"testing"
	"time"
)

func testPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, color.NRGBA{255, 255, 255, 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func f64(v float64) *float64 { return &v }

func TestApplyAnnotationOperations(t *testing.T) {
	src := testPNG(t, 64, 48)
	ops := []AnnotationOperation{
		{Type: "redaction", Left: f64(1), Top: f64(1), Width: f64(10), Height: f64(10)},
		{Type: "highlight", Left: f64(12), Top: f64(1), Width: f64(10), Height: f64(10), Colour: strp("#ffff00")},
		{Type: "rectangle", Left: f64(24), Top: f64(1), Width: f64(10), Height: f64(10)},
		{Type: "ellipse", Left: f64(36), Top: f64(1), Width: f64(10), Height: f64(10)},
		{Type: "drawing", Points: []Point{{1, 20}, {30, 30}}},
		{Type: "text", X: f64(2), Y: f64(44), Text: strp("Hi")},
		{Type: "callout", X: f64(50), Y: f64(30), Number: f64(3)},
		{Type: "blur", Left: f64(0), Top: f64(0), Width: f64(20), Height: f64(20), Sigma: f64(2)},
		{Type: "blur", Sigma: f64(0.5)},
		{Type: "crop", Left: f64(0), Top: f64(0), Width: f64(32), Height: f64(24)},
	}
	out, err := ApplyAnnotationOperations(src, ops)
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	if b := img.Bounds(); b.Dx() != 32 || b.Dy() != 24 {
		t.Fatal(b)
	}
	if DetectMediaType(out) != "image/png" {
		t.Fatal("not png")
	}
	// Redaction darkens the top-left area (before blur blends it).
	if r, _, _, _ := img.At(5, 5).RGBA(); r>>8 > 200 {
		t.Fatal("redaction not applied", r>>8)
	}
}

func TestAnnotationErrors(t *testing.T) {
	src := testPNG(t, 8, 8)
	if _, err := ApplyAnnotationOperations(src, []AnnotationOperation{{Type: "crop", Left: f64(0), Top: f64(0), Width: f64(0), Height: f64(1)}}); err == nil {
		t.Fatal("zero width must fail")
	}
	if _, err := ApplyAnnotationOperations(src, []AnnotationOperation{{Type: "crop", Left: f64(0), Top: f64(0), Width: f64(20), Height: f64(1)}}); err == nil {
		t.Fatal("out of bounds crop must fail")
	}
	if _, err := ApplyAnnotationOperations([]byte("not an image"), []AnnotationOperation{{Type: "blur"}}); err == nil {
		t.Fatal("invalid image must fail")
	}
}

func TestParseAnnotationForm(t *testing.T) {
	op, err := parseAnnotation(form{"type": "drawing", "points": "10,10 30,25", "colour": "#00ff00"})
	if err != nil || len(op.Points) != 2 || *op.Colour != "#00ff00" {
		t.Fatal(op, err)
	}
	if _, err := parseAnnotation(form{"type": "crop", "left": "0", "top": "0", "width": "0", "height": "5"}); err == nil {
		t.Fatal("width must be positive")
	}
	if _, err := parseAnnotation(form{"type": "callout", "x": "1", "y": "1", "number": "1000"}); err == nil {
		t.Fatal("callout number max 999")
	}
	op, err = parseAnnotation(form{"type": "blur", "left": "", "top": "", "width": "", "height": "", "sigma": ""})
	if err != nil || op.Left != nil || op.Sigma != nil {
		t.Fatal(op, err)
	}
}

// pngHeaderOnly builds a valid PNG signature + IHDR claiming w x h pixels
// (no image data): DecodeConfig must reject it before any allocation.
func pngHeaderOnly(w, h uint32) []byte {
	var buf bytes.Buffer
	buf.Write([]byte("\x89PNG\r\n\x1a\n"))
	ihdr := []byte{byte(w >> 24), byte(w >> 16), byte(w >> 8), byte(w), byte(h >> 24), byte(h >> 16), byte(h >> 8), byte(h), 8, 6, 0, 0, 0}
	chunk := append([]byte("IHDR"), ihdr...)
	buf.Write([]byte{0, 0, 0, 13})
	buf.Write(chunk)
	crc := crc32.ChecksumIEEE(chunk)
	buf.Write([]byte{byte(crc >> 24), byte(crc >> 16), byte(crc >> 8), byte(crc)})
	return buf.Bytes()
}

func TestAnnotationRejectsOversizedImagesBeforeDecoding(t *testing.T) {
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := ApplyAnnotationOperations(pngHeaderOnly(100_000, 100_000), []AnnotationOperation{{Type: "blur"}})
	if err == nil || err.Error() != "Input image exceeds pixel limit" {
		t.Fatalf("err = %v", err)
	}
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 8<<20 {
		t.Fatalf("allocated %d bytes before rejecting", grew)
	}
	// Exactly at sharp's limit passes the header check (then fails on the
	// missing pixel data, not on the limit).
	_, err = ApplyAnnotationOperations(pngHeaderOnly(0x3FFF, 0x3FFF), []AnnotationOperation{{Type: "blur"}})
	if err == nil || err.Error() == "Input image exceeds pixel limit" {
		t.Fatalf("at-limit err = %v", err)
	}
}

func TestLargeSigmaBlurIsBoundedAndSmooth(t *testing.T) {
	img := image.NewNRGBA(image.Rect(0, 0, 400, 300))
	for y := 0; y < 300; y++ {
		for x := 0; x < 400; x++ {
			v := uint8(0)
			if x >= 200 {
				v = 255
			}
			img.SetNRGBA(x, y, color.NRGBA{v, v, v, 255})
		}
	}
	start := time.Now()
	out := gaussianBlur(img, 100) // radius 300 -> box approximation
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("sigma 100 blur took %s", d)
	}
	l, m, r := out.NRGBAAt(5, 150).R, out.NRGBAAt(200, 150).R, out.NRGBAAt(395, 150).R
	if !(l < m && m < r) || m < 90 || m > 165 {
		t.Fatalf("edge not smoothed: %d %d %d", l, m, r)
	}
	// Small sigma still uses the exact kernel and matches the box path closely.
	exact, approx := gaussianBlur(img, 6), boxBlur3(img, 6)
	for _, x := range []int{180, 195, 200, 205, 220} {
		a, b := int(exact.NRGBAAt(x, 150).R), int(approx.NRGBAAt(x, 150).R)
		if a-b > 12 || b-a > 12 {
			t.Fatalf("x=%d exact %d box %d", x, a, b)
		}
	}
}

func TestAnnotationTextUsesScalableFace(t *testing.T) {
	src := testPNG(t, 200, 60)
	out, err := ApplyAnnotationOperations(src, []AnnotationOperation{{Type: "text", X: f64(4), Y: f64(40), Text: strp("Admin")}, {Type: "callout", X: f64(170), Y: f64(30), Number: f64(12)}})
	if err != nil {
		t.Fatal(err)
	}
	img, _ := png.Decode(bytes.NewReader(out))
	// 24px text: ink reaches ~17px above the baseline (cap height), far more
	// than the old 13px bitmap at y-ascent.
	inked := func(y int) bool {
		for x := 4; x < 120; x++ {
			if r, g, b, _ := img.At(x, y).RGBA(); r>>8 < 250 || g>>8 < 200 || b>>8 < 200 {
				return true
			}
		}
		return false
	}
	if !inked(25) || !inked(38) || inked(50) {
		t.Fatal("text glyph extent does not match a 24px face")
	}
	// The callout is a red disc with white digit strokes inside it.
	red, white := 0, 0
	for y := 12; y <= 48; y++ {
		for x := 152; x <= 188; x++ {
			if (x-170)*(x-170)+(y-30)*(y-30) > 14*14 {
				continue
			}
			r, g, b, _ := img.At(x, y).RGBA()
			switch {
			case r>>8 > 240 && g>>8 > 240 && b>>8 > 240:
				white++
			case r>>8 > 180 && g>>8 < 80 && b>>8 < 80:
				red++
			}
		}
	}
	if red < 100 || white < 15 {
		t.Fatalf("callout red=%d white=%d", red, white)
	}
}

func TestAnnotationHugeCoordinatesAreClampedAndRejectInfNaN(t *testing.T) {
	src := testPNG(t, 16, 16)
	start := time.Now()
	out, err := ApplyAnnotationOperations(src, []AnnotationOperation{
		{Type: "redaction", Left: f64(-1e9), Top: f64(-1e9), Width: f64(2e9), Height: f64(2e9)},
		{Type: "drawing", Points: []Point{{0, 0}, {1e9, 1e9}}},
		{Type: "callout", X: f64(1e9), Y: f64(1e9), Number: f64(1)},
	})
	if err != nil {
		t.Fatalf("clamped huge coords failed: %v", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("huge coordinates took too long: %s", d)
	}
	img, err := png.Decode(bytes.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	if r, _, _, _ := img.At(1, 14).RGBA(); r>>8 > 40 {
		t.Fatalf("expected redacted dark pixel off diagonal, got r=%d", r>>8)
	}
	if r, g, _, _ := img.At(8, 8).RGBA(); r>>8 < 180 || g>>8 > 80 {
		t.Fatalf("expected red diagonal drawing stroke at (8,8), got r=%d g=%d", r>>8, g>>8)
	}
	// NaN and Inf coordinates must be rejected for text, callout, and blur too.
	for _, op := range []AnnotationOperation{
		{Type: "text", X: f64(math.NaN()), Y: f64(5), Text: strp("hi")},
		{Type: "text", X: f64(math.Inf(1)), Y: f64(5), Text: strp("hi")},
		{Type: "callout", X: f64(math.Inf(-1)), Y: f64(5), Number: f64(1)},
		{Type: "blur", Sigma: f64(math.NaN())},
		{Type: "blur", Sigma: f64(math.Inf(1))},
		{Type: "drawing", Points: []Point{{0, 0}, {1e20, 1e20}}},
	} {
		if _, err := ApplyAnnotationOperations(src, []AnnotationOperation{op}); err == nil {
			t.Fatalf("expected rejection for %+v", op)
		}
	}

	// Off-screen huge finite coordinates and non-positive shape dimensions must
	// not overflow int conversions or hang.
	start = time.Now()
	if _, err := ApplyAnnotationOperations(src, []AnnotationOperation{
		{Type: "redaction", Left: f64(1e20), Top: f64(1e20), Width: f64(10), Height: f64(10)},
		{Type: "rectangle", Left: f64(1e20), Top: f64(1e20), Width: f64(10), Height: f64(10)},
		{Type: "ellipse", Left: f64(1), Top: f64(1), Width: f64(-4), Height: f64(-4)},
		{Type: "callout", X: f64(1e20), Y: f64(1e20), Number: f64(1)},
		{Type: "text", X: f64(1e20), Y: f64(1e20), Text: strp("offscreen")},
	}); err != nil {
		t.Fatalf("off-screen/degenerate shapes failed: %v", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("off-screen shapes took too long: %s", d)
	}
}
