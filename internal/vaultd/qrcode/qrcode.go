// Package qrcode draws vaultd's pairing code as a QR code: a PNG for the Paseo plugin's screen and text for a
// terminal. It wraps rsc.io/qr (pure Go, BSD-3-Clause, vendored): error correction M, a quiet zone of 4 modules.
package qrcode

import (
	"strings"

	"rsc.io/qr"
)

// Scale is the PNG's pixels per module.
const Scale = 8

// quiet is the quiet zone around the code, in modules.
const quiet = 4

// PNG is text as a QR code in a PNG: black on white, Scale pixels per module, the quiet zone included.
func PNG(text string) ([]byte, error) {
	c, err := qr.Encode(text, qr.M)
	if err != nil {
		return nil, err
	}
	c.Scale = Scale
	return c.PNG(), nil
}

// ANSI colours of the terminal drawing: foreground and background, black and white.
const (
	fgBlack, fgWhite = "\x1b[30m", "\x1b[97m"
	bgBlack, bgWhite = "\x1b[40m", "\x1b[107m"
	reset            = "\x1b[0m"
)

// Text is text as a QR code for a terminal: each character holds two modules, upper and lower half block, with
// explicit colours so that it reads the same on a dark and a light theme. Lines end with "\n".
func Text(text string) (string, error) {
	c, err := qr.Encode(text, qr.M)
	if err != nil {
		return "", err
	}
	black := func(x, y int) bool { return c.Black(x, y) } // false outside the code: the quiet zone
	var b strings.Builder
	for y := -quiet; y < c.Size+quiet; y += 2 {
		for x := -quiet; x < c.Size+quiet; x++ {
			fg, bg := fgWhite, bgWhite
			if black(x, y) {
				fg = fgBlack
			}
			if black(x, y+1) {
				bg = bgBlack
			}
			b.WriteString(fg + bg + "▀")
		}
		b.WriteString(reset + "\n")
	}
	return b.String(), nil
}
