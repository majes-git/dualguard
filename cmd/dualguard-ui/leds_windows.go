package main

import (
	"image"
	"image/color"
	"math"

	"github.com/lxn/walk"
	"github.com/lxn/win"
)

// createLEDs draws the signs for the state of a profile, in the size that the
// screen needs, because Windows makes them blurred when it scales them.
func (a *app) createLEDs() error {
	dpi := 96
	if dc := win.GetDC(0); dc != 0 {
		dpi = int(win.GetDeviceCaps(dc, win.LOGPIXELSX))
		win.ReleaseDC(0, dc)
	}
	for name, sign := range signs {
		icon, err := walk.NewIconFromImageForDPI(draw(sign, ledSize*dpi/96), dpi)
		if err != nil {
			return err
		}
		a.leds[name] = icon
	}
	return nil
}

const ledSize = 16

// A sign returns the color at a point, both from 0 to ledSize. It is
// transparent outside of the sign.
type sign func(x, y float64) color.NRGBA

var signs = map[string]sign{
	"green":  shield,
	"orange": circle(color.NRGBA{250, 176, 50, 255}, color.NRGBA{205, 125, 10, 255}, true),
	"grey":   circle(color.NRGBA{222, 222, 222, 255}, color.NRGBA{165, 165, 165, 255}, false),
}

var white = color.NRGBA{255, 255, 255, 255}

// shield is green with a white check mark.
func shield(x, y float64) color.NRGBA {
	inside := func(x, y float64) bool {
		side := math.Abs(x - 8)
		top := 1.0 + 1.8*math.Pow(min(side/6.3, 1), 1.5)
		width := 6.3
		if y > 7 {
			width *= math.Sqrt(max(1-math.Pow((y-7)/8.2, 1.8), 0))
		}
		return y >= top && side <= width
	}
	switch {
	case !inside(x, y):
		return color.NRGBA{}
	case toLine(x, y, 4.9, 8, 7.2, 10.3) < 0.95 || toLine(x, y, 7.2, 10.3, 11.3, 5.5) < 0.95:
		return white
	case !inside(8+(x-8)/0.86, 8+(y-8)/0.86):
		return color.NRGBA{38, 115, 36, 255}
	}
	light := (x + y) / 32 // from the top left
	mix := func(from, to float64) uint8 { return uint8(from + (to-from)*light) }
	return color.NRGBA{mix(110, 35), mix(195, 125), mix(80, 35), 255}
}

// circle has a border, and three dots if something is going on.
func circle(fill, border color.NRGBA, dots bool) sign {
	return func(x, y float64) color.NRGBA {
		switch r := math.Hypot(x-8, y-8); {
		case r > 6.6:
			return color.NRGBA{}
		case r > 5.6:
			return border
		}
		for _, dot := range []float64{5, 8, 11} {
			if dots && math.Hypot(x-dot, y-8) < 1 {
				return white
			}
		}
		return fill
	}
}

// toLine returns the distance of a point to the line from a to b.
func toLine(x, y, ax, ay, bx, by float64) float64 {
	dx, dy := bx-ax, by-ay
	t := min(max(((x-ax)*dx+(y-ay)*dy)/(dx*dx+dy*dy), 0), 1)
	return math.Hypot(x-ax-t*dx, y-ay-t*dy)
}

// draw returns the sign with smooth edges.
func draw(s sign, size int) *image.NRGBA {
	const samples = 8 // of a pixel, in both directions
	im := image.NewNRGBA(image.Rect(0, 0, size, size))
	step := ledSize / float64(size*samples)
	for py := range size {
		for px := range size {
			var r, g, b, n float64
			for i := range samples * samples {
				x, y := float64(px*samples+i%samples)+0.5, float64(py*samples+i/samples)+0.5
				if c := s(x*step, y*step); c.A != 0 {
					r, g, b, n = r+float64(c.R), g+float64(c.G), b+float64(c.B), n+1
				}
			}
			if n > 0 {
				im.SetNRGBA(px, py, color.NRGBA{uint8(r / n), uint8(g / n), uint8(b / n), uint8(255 * n / (samples * samples))})
			}
		}
	}
	return im
}
