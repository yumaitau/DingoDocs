package findings

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/draw"
	_ "image/jpeg" // decoder registration
	"image/png"
	"math"
	"regexp"
	"strconv"
	"sync"

	"golang.org/x/image/font"
	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/gofont/gomedium"
	"golang.org/x/image/font/opentype"
	"golang.org/x/image/math/fixed"
	_ "golang.org/x/image/webp" // decoder registration
)

// Ports applyAnnotationOperations (src/server/services/evidence.ts). The TS
// version composited SVG through sharp; this draws the same shapes with the
// standard library. Output is always PNG. Pixel output is not byte-identical
// to sharp/librsvg (anti-aliasing and the font face differ: Go Medium/Bold at
// the SVG's 24px/20px sizes stand in for librsvg's sans-serif 600/700);
// geometry, colours, opacity and stroke widths match.
//
// Resource limits: sharp refused inputs over limitInputPixels (default
// 0x3FFF*0x3FFF = 268,402,689 pixels) with "Input image exceeds pixel
// limit". The same limit is checked from the image header (DecodeConfig)
// BEFORE any pixel buffer is allocated, annotation runs are serialised so
// one process never holds more than one decoded image, and large-sigma
// blurs use a radius-independent three-pass box approximation.

// Point is a drawing vertex.
type Point struct {
	X float64 `json:"x"`
	Y float64 `json:"y"`
}

// AnnotationOperation mirrors the AnnotationOperation union. Pointer
// fields distinguish "absent" (blur region, colour).
type AnnotationOperation struct {
	Type   string   `json:"type"`
	Left   *float64 `json:"left,omitempty"`
	Top    *float64 `json:"top,omitempty"`
	Width  *float64 `json:"width,omitempty"`
	Height *float64 `json:"height,omitempty"`
	Sigma  *float64 `json:"sigma,omitempty"`
	Colour *string  `json:"colour,omitempty"`
	Points []Point  `json:"points,omitempty"`
	X      *float64 `json:"x,omitempty"`
	Y      *float64 `json:"y,omitempty"`
	Text   *string  `json:"text,omitempty"`
	Number *float64 `json:"number,omitempty"`
}

const maxAnnotationCoordinate = float64(1 << 40)

func coordinate(v float64) (int, error) {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > maxAnnotationCoordinate {
		return 0, errors.New("Invalid annotation coordinate")
	}
	return int(jsRound(v)), nil
}

func positive(v float64) (int, error) {
	n, err := coordinate(v)
	if err == nil && n == 0 {
		return 0, errors.New("Annotation dimensions must be positive")
	}
	return n, err
}

func val(p *float64) float64 {
	if p == nil {
		return math.NaN()
	}
	return *p
}

var colourPattern = regexp.MustCompile(`(?i)^#[0-9a-f]{6}$`)

func safeColour(p *string) color.NRGBA {
	value := "#dc2626"
	if p != nil && colourPattern.MatchString(*p) {
		value = *p
	}
	n, _ := strconv.ParseUint(value[1:], 16, 32)
	return color.NRGBA{uint8(n >> 16), uint8(n >> 8), uint8(n), 255}
}

// MaxAnnotationPixels mirrors sharp's default limitInputPixels.
const MaxAnnotationPixels = 0x3FFF * 0x3FFF

// annotationSlots serialises decoding/drawing (bounded memory per process).
var annotationSlots = make(chan struct{}, 1)

func toRGBA(img image.Image) *image.NRGBA {
	if n, ok := img.(*image.NRGBA); ok && n.Rect.Min == (image.Point{}) && n.Stride == 4*n.Rect.Dx() {
		return n
	}
	b := img.Bounds()
	out := image.NewNRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
	draw.Draw(out, out.Bounds(), img, b.Min, draw.Src)
	return out
}

func region(op AnnotationOperation, bounds image.Rectangle) (image.Rectangle, error) {
	l, err := coordinate(val(op.Left))
	if err != nil {
		return image.Rectangle{}, err
	}
	t, err := coordinate(val(op.Top))
	if err != nil {
		return image.Rectangle{}, err
	}
	w, err := positive(val(op.Width))
	if err != nil {
		return image.Rectangle{}, err
	}
	h, err := positive(val(op.Height))
	if err != nil {
		return image.Rectangle{}, err
	}
	r := image.Rect(l, t, l+w, t+h)
	if !r.In(bounds) {
		return r, errors.New("extract_area: bad extract area")
	}
	return r, nil
}

// ApplyAnnotationOperations mirrors applyAnnotationOperations.
func ApplyAnnotationOperations(input []byte, ops []AnnotationOperation) ([]byte, error) {
	cfg, _, err := image.DecodeConfig(bytes.NewReader(input))
	if err != nil {
		return nil, errors.New("Input buffer contains unsupported image format")
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || int64(cfg.Width) > MaxAnnotationPixels/int64(cfg.Height) {
		return nil, errors.New("Input image exceeds pixel limit")
	}
	annotationSlots <- struct{}{}
	defer func() { <-annotationSlots }()
	decoded, _, err := image.Decode(bytes.NewReader(input))
	if err != nil {
		return nil, errors.New("Input buffer contains unsupported image format")
	}
	b := decoded.Bounds()
	if b.Dx() <= 0 || b.Dy() <= 0 || int64(b.Dx()) > MaxAnnotationPixels/int64(b.Dy()) {
		return nil, errors.New("Input image exceeds pixel limit")
	}
	current := toRGBA(decoded)
	for _, op := range ops {
		switch op.Type {
		case "crop":
			r, err := region(op, current.Bounds())
			if err != nil {
				return nil, err
			}
			current = toRGBA(current.SubImage(r))
		case "blur":
			sigma := 12.0
			if op.Sigma != nil {
				if math.IsNaN(*op.Sigma) || math.IsInf(*op.Sigma, 0) {
					return nil, errors.New("Invalid annotation coordinate")
				}
				sigma = *op.Sigma
			}
			sigma = math.Min(100, math.Max(0.3, sigma))
			if op.Left == nil || op.Top == nil || op.Width == nil || op.Height == nil {
				current = gaussianBlur(current, sigma)
				continue
			}
			r, err := region(op, current.Bounds())
			if err != nil {
				return nil, err
			}
			blurred := gaussianBlur(toRGBA(current.SubImage(r)), sigma)
			draw.Draw(current, r, blurred, image.Point{}, draw.Src)
		default:
			if err := drawOverlay(current, op); err != nil {
				return nil, err
			}
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, current); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func drawOverlay(img *image.NRGBA, op AnnotationOperation) error {
	colour := safeColour(op.Colour)
	switch op.Type {
	case "redaction", "highlight", "rectangle", "ellipse":
		l, t, w, h := val(op.Left), val(op.Top), val(op.Width), val(op.Height)
		for _, v := range []float64{l, t, w, h} {
			if math.IsNaN(v) || math.IsInf(v, 0) {
				return errors.New("Invalid annotation coordinate")
			}
		}
		switch op.Type {
		case "redaction":
			fillRect(img, l, t, w, h, color.NRGBA{0x11, 0x18, 0x27, 255})
		case "highlight":
			c := colour
			c.A = uint8(math.Round(0.28 * 255))
			fillRect(img, l, t, w, h, c)
			strokeRect(img, l, t, w, h, 3, colour)
		case "rectangle":
			strokeRect(img, l, t, w, h, 4, colour)
		case "ellipse":
			strokeEllipse(img, l+w/2, t+h/2, w/2, h/2, 4, colour)
		}
	case "drawing":
		pts := make([]Point, len(op.Points))
		for i, p := range op.Points {
			x, err := coordinate(p.X)
			if err != nil {
				return err
			}
			y, err := coordinate(p.Y)
			if err != nil {
				return err
			}
			pts[i] = Point{float64(x), float64(y)}
		}
		for i := 1; i < len(pts); i++ {
			strokeLine(img, pts[i-1], pts[i], 4, colour)
		}
	case "text":
		tx, ty := val(op.X), val(op.Y)
		if math.IsNaN(tx) || math.IsInf(tx, 0) || math.IsNaN(ty) || math.IsInf(ty, 0) {
			return errors.New("Invalid annotation coordinate")
		}
		text := ""
		if op.Text != nil {
			text = utf16Slice(*op.Text, 500)
		}
		drawText(img, tx, ty, text, colour, textFace(), false)
	case "callout":
		n, err := coordinate(val(op.Number))
		if err != nil {
			return err
		}
		cx, cy := val(op.X), val(op.Y)
		if math.IsNaN(cx) || math.IsInf(cx, 0) || math.IsNaN(cy) || math.IsInf(cy, 0) {
			return errors.New("Invalid annotation coordinate")
		}
		fillCircle(img, cx, cy, 18, colour)
		drawText(img, cx, cy+7, strconv.Itoa(n), color.NRGBA{255, 255, 255, 255}, calloutFace(), true)
	default:
		return errors.New("Unsupported annotation operation")
	}
	return nil
}

func blendPixel(img *image.NRGBA, x, y int, c color.NRGBA) {
	if !(image.Point{x, y}).In(img.Bounds()) {
		return
	}
	i := img.PixOffset(x, y)
	a := float64(c.A) / 255
	da := float64(img.Pix[i+3]) / 255
	outA := a + da*(1-a)
	if outA == 0 {
		return
	}
	for k, sc := range []uint8{c.R, c.G, c.B} {
		dc := float64(img.Pix[i+k])
		img.Pix[i+k] = uint8(math.Round((float64(sc)*a + dc*da*(1-a)) / outA))
	}
	img.Pix[i+3] = uint8(math.Round(outA * 255))
}

func fillRect(img *image.NRGBA, l, t, w, h float64, c color.NRGBA) {
	if w <= 0 || h <= 0 {
		return
	}
	b := img.Bounds()
	minY := math.Max(float64(b.Min.Y), math.Floor(t))
	maxY := math.Min(float64(b.Max.Y), math.Ceil(t+h))
	minX := math.Max(float64(b.Min.X), math.Floor(l))
	maxX := math.Min(float64(b.Max.X), math.Ceil(l+w))
	if !(minX < maxX && minY < maxY) {
		return
	}
	for y := int(minY); y < int(maxY); y++ {
		for x := int(minX); x < int(maxX); x++ {
			blendPixel(img, x, y, c)
		}
	}
}

// strokeRect draws an SVG-style stroke centred on the rectangle edge.
func strokeRect(img *image.NRGBA, l, t, w, h, width float64, c color.NRGBA) {
	if w <= 0 || h <= 0 || width <= 0 {
		return
	}
	half := width / 2
	b := img.Bounds()
	minY := math.Max(float64(b.Min.Y), math.Floor(t-half))
	maxY := math.Min(float64(b.Max.Y), math.Ceil(t+h+half))
	minX := math.Max(float64(b.Min.X), math.Floor(l-half))
	maxX := math.Min(float64(b.Max.X), math.Ceil(l+w+half))
	if !(minX < maxX && minY < maxY) {
		return
	}
	for y := int(minY); y < int(maxY); y++ {
		for x := int(minX); x < int(maxX); x++ {
			px, py := float64(x)+0.5, float64(y)+0.5
			inOuter := px >= l-half && px <= l+w+half && py >= t-half && py <= t+h+half
			inInner := px > l+half && px < l+w-half && py > t+half && py < t+h-half
			if inOuter && !inInner {
				blendPixel(img, x, y, c)
			}
		}
	}
}

func strokeEllipse(img *image.NRGBA, cx, cy, rx, ry, width float64, c color.NRGBA) {
	if rx <= 0 || ry <= 0 || width <= 0 {
		return
	}
	half := width / 2
	b := img.Bounds()
	minY := math.Max(float64(b.Min.Y), math.Floor(cy-ry-half))
	maxY := math.Min(float64(b.Max.Y), math.Ceil(cy+ry+half))
	minX := math.Max(float64(b.Min.X), math.Floor(cx-rx-half))
	maxX := math.Min(float64(b.Max.X), math.Ceil(cx+rx+half))
	if !(minX < maxX && minY < maxY) {
		return
	}
	for y := int(minY); y < int(maxY); y++ {
		for x := int(minX); x < int(maxX); x++ {
			dx, dy := float64(x)+0.5-cx, float64(y)+0.5-cy
			outer := sq(dx/(rx+half)) + sq(dy/(ry+half))
			inner := 2.0
			if rx-half > 0 && ry-half > 0 {
				inner = sq(dx/(rx-half)) + sq(dy/(ry-half))
			}
			if outer <= 1 && inner >= 1 {
				blendPixel(img, x, y, c)
			}
		}
	}
}

func sq(v float64) float64 { return v * v }

func fillCircle(img *image.NRGBA, cx, cy, r float64, c color.NRGBA) {
	if r <= 0 {
		return
	}
	b := img.Bounds()
	minY := math.Max(float64(b.Min.Y), math.Floor(cy-r))
	maxY := math.Min(float64(b.Max.Y-1), math.Ceil(cy+r))
	minX := math.Max(float64(b.Min.X), math.Floor(cx-r))
	maxX := math.Min(float64(b.Max.X-1), math.Ceil(cx+r))
	if !(minX <= maxX && minY <= maxY) {
		return
	}
	for y := int(minY); y <= int(maxY); y++ {
		for x := int(minX); x <= int(maxX); x++ {
			if sq(float64(x)+0.5-cx)+sq(float64(y)+0.5-cy) <= r*r {
				blendPixel(img, x, y, c)
			}
		}
	}
}

// strokeLine draws a round-capped segment (stroke-linecap/linejoin round).
func strokeLine(img *image.NRGBA, a, b Point, width float64, c color.NRGBA) {
	if width <= 0 {
		return
	}
	half := width / 2
	bounds := img.Bounds()
	minX := math.Max(float64(bounds.Min.X), math.Floor(math.Min(a.X, b.X)-half))
	maxX := math.Min(float64(bounds.Max.X-1), math.Ceil(math.Max(a.X, b.X)+half))
	minY := math.Max(float64(bounds.Min.Y), math.Floor(math.Min(a.Y, b.Y)-half))
	maxY := math.Min(float64(bounds.Max.Y-1), math.Ceil(math.Max(a.Y, b.Y)+half))
	if !(minX <= maxX && minY <= maxY) {
		return
	}
	dx, dy := b.X-a.X, b.Y-a.Y
	length := dx*dx + dy*dy
	for y := int(minY); y <= int(maxY); y++ {
		for x := int(minX); x <= int(maxX); x++ {
			px, py := float64(x)+0.5, float64(y)+0.5
			t := 0.0
			if length > 0 {
				t = math.Max(0, math.Min(1, ((px-a.X)*dx+(py-a.Y)*dy)/length))
			}
			if sq(px-(a.X+t*dx))+sq(py-(a.Y+t*dy)) <= half*half {
				blendPixel(img, x, y, c)
			}
		}
	}
}

var (
	faceOnce            sync.Once
	textFont, calloutFn font.Face
)

func loadFaces() {
	load := func(ttf []byte, size float64) font.Face {
		f, err := opentype.Parse(ttf)
		if err != nil {
			panic(err)
		}
		face, err := opentype.NewFace(f, &opentype.FaceOptions{Size: size, DPI: 72, Hinting: font.HintingNone})
		if err != nil {
			panic(err)
		}
		return face
	}
	// SVG: font-size="24" font-weight="600" / font-size="20" font-weight="700".
	textFont, calloutFn = load(gomedium.TTF, 24), load(gobold.TTF, 20)
}

func textFace() font.Face    { faceOnce.Do(loadFaces); return textFont }
func calloutFace() font.Face { faceOnce.Do(loadFaces); return calloutFn }

// drawText renders anti-aliased text. (x, y) is the SVG text anchor on the
// baseline: start, or middle when centred (text-anchor="middle").
func drawText(img *image.NRGBA, x, y float64, text string, c color.NRGBA, face font.Face, centred bool) {
	if text == "" || math.IsNaN(x) || math.IsInf(x, 0) || math.IsNaN(y) || math.IsInf(y, 0) {
		return
	}
	width := font.MeasureString(face, text)
	ascent, descent := face.Metrics().Ascent.Ceil(), face.Metrics().Descent.Ceil()
	w := width.Ceil() + 2
	h := ascent + descent
	fx := math.Round(x) - 1
	if centred {
		fx = math.Round(x-float64(width)/64/2) - 1
	}
	fy := math.Round(y) - float64(ascent)
	b := img.Bounds()
	if !(fx+float64(w) > float64(b.Min.X) && fx < float64(b.Max.X) && fy+float64(h) > float64(b.Min.Y) && fy < float64(b.Max.Y)) {
		return
	}
	mask := image.NewAlpha(image.Rect(0, 0, w, h))
	d := font.Drawer{Dst: mask, Src: image.Opaque, Face: face, Dot: fixed.P(1, ascent)}
	d.DrawString(text)
	originX, originY := int(fx), int(fy)
	for my := 0; my < mask.Rect.Dy(); my++ {
		for mx := 0; mx < mask.Rect.Dx(); mx++ {
			alpha := mask.AlphaAt(mx, my).A
			if alpha == 0 {
				continue
			}
			pc := c
			pc.A = uint8(uint16(c.A) * uint16(alpha) / 255)
			blendPixel(img, originX+mx, originY+my, pc)
		}
	}
}

// gaussianBlur is a separable Gaussian blur with clamped edges.
func gaussianBlur(src *image.NRGBA, sigma float64) *image.NRGBA {
	radius := int(math.Ceil(sigma * 3))
	if radius > exactBlurMaxRadius {
		return boxBlur3(src, sigma)
	}
	kernel := make([]float64, 2*radius+1)
	sum := 0.0
	for i := range kernel {
		d := float64(i - radius)
		kernel[i] = math.Exp(-(d * d) / (2 * sigma * sigma))
		sum += kernel[i]
	}
	for i := range kernel {
		kernel[i] /= sum
	}
	w, h := src.Rect.Dx(), src.Rect.Dy()
	pass := func(in *image.NRGBA, horizontal bool) *image.NRGBA {
		out := image.NewNRGBA(image.Rect(0, 0, w, h))
		for y := 0; y < h; y++ {
			for x := 0; x < w; x++ {
				var acc [4]float64
				for k, weight := range kernel {
					sx, sy := x, y
					if horizontal {
						sx = min(max(x+k-radius, 0), w-1)
					} else {
						sy = min(max(y+k-radius, 0), h-1)
					}
					i := in.PixOffset(sx, sy)
					for c := 0; c < 4; c++ {
						acc[c] += float64(in.Pix[i+c]) * weight
					}
				}
				o := out.PixOffset(x, y)
				for c := 0; c < 4; c++ {
					out.Pix[o+c] = uint8(math.Round(math.Min(255, math.Max(0, acc[c]))))
				}
			}
		}
		return out
	}
	return pass(pass(src, true), false)
}

// exactBlurMaxRadius bounds the O(w*h*radius) exact kernel; larger sigmas
// use boxBlur3, whose cost does not depend on sigma.
const exactBlurMaxRadius = 24

// boxBlur3 approximates a Gaussian with three box blurs per axis (sizes from
// the standard "boxes for Gauss" construction), each pass a running sum
// with clamped edges: O(w*h) regardless of sigma.
func boxBlur3(src *image.NRGBA, sigma float64) *image.NRGBA {
	const n = 3
	wIdeal := math.Sqrt(12*sigma*sigma/n + 1)
	wl := int(math.Floor(wIdeal))
	if wl%2 == 0 {
		wl--
	}
	wu := wl + 2
	m := int(math.Round((12*sigma*sigma - float64(n*wl*wl) - float64(4*n*wl) - float64(3*n)) / float64(-4*wl-4)))
	w, h := src.Rect.Dx(), src.Rect.Dy()
	a := image.NewNRGBA(image.Rect(0, 0, w, h))
	copy(a.Pix, src.Pix)
	b := image.NewNRGBA(image.Rect(0, 0, w, h))
	for i := 0; i < n; i++ {
		size := wu
		if i < m {
			size = wl
		}
		r := (size - 1) / 2
		boxPass(a, b, w, h, r, true)
		boxPass(b, a, w, h, r, false)
	}
	return a
}

func boxPass(in, out *image.NRGBA, w, h, r int, horizontal bool) {
	lines, length := h, w
	if !horizontal {
		lines, length = w, h
	}
	at := func(line, i int) int {
		i = min(max(i, 0), length-1)
		if horizontal {
			return in.PixOffset(i, line)
		}
		return in.PixOffset(line, i)
	}
	scale := 1 / float64(2*r+1)
	for line := 0; line < lines; line++ {
		var acc [4]float64
		for i := -r; i <= r; i++ {
			o := at(line, i)
			for c := 0; c < 4; c++ {
				acc[c] += float64(in.Pix[o+c])
			}
		}
		for i := 0; i < length; i++ {
			var o int
			if horizontal {
				o = out.PixOffset(i, line)
			} else {
				o = out.PixOffset(line, i)
			}
			for c := 0; c < 4; c++ {
				out.Pix[o+c] = uint8(math.Round(math.Min(255, math.Max(0, acc[c]*scale))))
			}
			add, sub := at(line, i+r+1), at(line, i-r)
			for c := 0; c < 4; c++ {
				acc[c] += float64(in.Pix[add+c]) - float64(in.Pix[sub+c])
			}
		}
	}
}
