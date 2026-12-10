package findings

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"testing"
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
