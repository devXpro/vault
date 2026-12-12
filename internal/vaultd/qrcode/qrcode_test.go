package qrcode_test

import (
	"bytes"
	"image/png"
	"strings"
	"testing"

	"rsc.io/qr"

	"github.com/devXpro/vault/internal/vaultd/qrcode"
)

const code = "YEKPZFYQ5X32FGLV"

// The PNG is the code at level M with a white quiet zone of 4 modules and Scale pixels per module.
func TestPNG(t *testing.T) {
	data, err := qrcode.PNG(code)
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	ref, err := qr.Encode(code, qr.M)
	if err != nil {
		t.Fatal(err)
	}
	if ref.Size != 21 {
		t.Fatalf("version: %d modules, want 21 (version 1)", ref.Size)
	}
	side := (ref.Size + 8) * qrcode.Scale
	if b := img.Bounds(); b.Dx() != side || b.Dy() != side {
		t.Fatalf("size %v, want %d", b, side)
	}
	black := 0
	for my := -4; my < ref.Size+4; my++ {
		for mx := -4; mx < ref.Size+4; mx++ {
			want := ref.Black(mx, my)
			for _, d := range [][2]int{{0, 0}, {qrcode.Scale - 1, qrcode.Scale - 1}} {
				px, py := (mx+4)*qrcode.Scale+d[0], (my+4)*qrcode.Scale+d[1]
				r, _, _, _ := img.At(px, py).RGBA()
				if got := r == 0; got != want {
					t.Fatalf("module (%d,%d): black %t, want %t", mx, my, got, want)
				}
			}
			if want {
				black++
			}
		}
	}
	if black == 0 {
		t.Fatal("an empty code")
	}
}

func TestText(t *testing.T) {
	s, err := qrcode.Text(code)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	if len(lines) != (21+8+1)/2 {
		t.Fatalf("%d lines", len(lines))
	}
	for _, l := range lines {
		if n := strings.Count(l, "▀"); n != 21+8 {
			t.Fatalf("a line of %d modules", n)
		}
	}
}
