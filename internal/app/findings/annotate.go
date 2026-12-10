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

	"golang.org/x/image/font"
	"golang.org/x/image/font/basicfont"
	"golang.org/x/image/math/fixed"
	_ "golang.org/x/image/webp" // decoder registration
)

// Ports applyAnnotationOperations (src/server/services/evidence.ts). The TS
// version composited SVG through sharp; this draws the same shapes with the
// standard library. Output is always PNG. Pixel output is not byte-identical
// to sharp/librsvg (anti-aliasing and the text font differ); geometry,
// colours, opacity and stroke widths match.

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

func coordinate(v float64) (int, error) {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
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

func toRGBA(img image.Image) *image.NRGBA {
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
	decoded, _, err := image.Decode(bytes.NewReader(input))
	if err != nil {
		return nil, errors.New("Input buffer contains unsupported image format")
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
		text := ""
		if op.Text != nil {
			text = utf16Slice(*op.Text, 500)
		}
		drawText(img, val(op.X), val(op.Y), text, colour, 2, false)
	case "callout":
		n, err := coordinate(val(op.Number))
		if err != nil {
			return err
		}
		cx, cy := val(op.X), val(op.Y)
		fillCircle(img, cx, cy, 18, colour)
		drawText(img, cx, cy+7, strconv.Itoa(n), color.NRGBA{255, 255, 255, 255}, 2, true)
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
	for y := int(math.Floor(t)); y < int(math.Ceil(t+h)); y++ {
		for x := int(math.Floor(l)); x < int(math.Ceil(l+w)); x++ {
			blendPixel(img, x, y, c)
		}
	}
}

// strokeRect draws an SVG-style stroke centred on the rectangle edge.
func strokeRect(img *image.NRGBA, l, t, w, h, width float64, c color.NRGBA) {
	half := width / 2
	b := img.Bounds()
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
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
	half := width / 2
	b := img.Bounds()
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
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
	for y := int(math.Floor(cy - r)); y <= int(math.Ceil(cy+r)); y++ {
		for x := int(math.Floor(cx - r)); x <= int(math.Ceil(cx+r)); x++ {
			if sq(float64(x)+0.5-cx)+sq(float64(y)+0.5-cy) <= r*r {
				blendPixel(img, x, y, c)
			}
		}
	}
}

// strokeLine draws a round-capped segment (stroke-linecap/linejoin round).
func strokeLine(img *image.NRGBA, a, b Point, width float64, c color.NRGBA) {
	half := width / 2
	minX, maxX := math.Min(a.X, b.X)-half, math.Max(a.X, b.X)+half
	minY, maxY := math.Min(a.Y, b.Y)-half, math.Max(a.Y, b.Y)+half
	dx, dy := b.X-a.X, b.Y-a.Y
	length := dx*dx + dy*dy
	for y := int(math.Floor(minY)); y <= int(math.Ceil(maxY)); y++ {
		for x := int(math.Floor(minX)); x <= int(math.Ceil(maxX)); x++ {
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

// drawText renders with the 7x13 bitmap face scaled up (the SVG used a
// 24px sans-serif). (x, y) is the baseline start, or centre when centred.
func drawText(img *image.NRGBA, x, y float64, text string, c color.NRGBA, scale int, centred bool) {
	if text == "" || math.IsNaN(x) || math.IsNaN(y) {
		return
	}
	face := basicfont.Face7x13
	width := font.MeasureString(face, text).Ceil()
	ascent, descent := face.Metrics().Ascent.Ceil(), face.Metrics().Descent.Ceil()
	mask := image.NewAlpha(image.Rect(0, 0, width, ascent+descent))
	d := font.Drawer{Dst: mask, Src: image.Opaque, Face: face, Dot: fixed.P(0, ascent)}
	d.DrawString(text)
	originX := int(math.Round(x))
	if centred {
		originX -= width * scale / 2
	}
	originY := int(math.Round(y)) - ascent*scale
	for my := 0; my < mask.Rect.Dy(); my++ {
		for mx := 0; mx < mask.Rect.Dx(); mx++ {
			alpha := mask.AlphaAt(mx, my).A
			if alpha == 0 {
				continue
			}
			pc := c
			pc.A = uint8(uint16(c.A) * uint16(alpha) / 255)
			for sy := 0; sy < scale; sy++ {
				for sx := 0; sx < scale; sx++ {
					blendPixel(img, originX+mx*scale+sx, originY+my*scale+sy, pc)
				}
			}
		}
	}
}

// gaussianBlur is a separable Gaussian blur with clamped edges.
func gaussianBlur(src *image.NRGBA, sigma float64) *image.NRGBA {
	radius := int(math.Ceil(sigma * 3))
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
