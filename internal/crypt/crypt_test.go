package crypt

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

func TestWrapAndBox(t *testing.T) {
	kek, dk := NewDataKey(), NewDataKey()
	w, err := Wrap(kek, dk, "acc_a")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Unwrap(kek, w, "acc_a"); err != nil || !bytes.Equal(got, dk) {
		t.Fatal("unwrap")
	}
	if _, err := Unwrap(kek, w, "acc_b"); err == nil {
		t.Fatal("a key unwrapped for another account")
	}
	if _, err := Unwrap(NewDataKey(), w, "acc_a"); err == nil {
		t.Fatal("a key unwrapped with another KEK")
	}
	box, err := NewBox(dk, "acc_a")
	if err != nil {
		t.Fatal(err)
	}
	s := box.Seal([]byte("state"), "person/per_a")
	if p, err := box.Open(s, "person/per_a"); err != nil || string(p) != "state" {
		t.Fatal("open")
	}
	if _, err := box.Open(s, "person/per_b"); err == nil {
		t.Fatal("opened for another person")
	}
	other, _ := NewBox(dk, "acc_b")
	if _, err := other.Open(s, "person/per_a"); err == nil {
		t.Fatal("opened for another account")
	}
	if _, err := box.Open([]byte{9, 9}, "x"); err == nil {
		t.Fatal("garbage opened")
	}
	if _, err := NewBox([]byte("short"), "a"); err == nil {
		t.Fatal("short key")
	}
}

func TestLoadKEK(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "kek")
	k := NewDataKey()
	if err := os.WriteFile(p, []byte(base64.StdEncoding.EncodeToString(k)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadKEK(p)
	if err != nil || !bytes.Equal(got, k) {
		t.Fatal("LoadKEK")
	}
	if err := os.WriteFile(p, []byte("bm90IDMyIGJ5dGVz"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKEK(p); err == nil {
		t.Fatal("a short KEK loaded")
	}
	if _, err := LoadKEK(filepath.Join(dir, "none")); err == nil {
		t.Fatal("a missing KEK loaded")
	}
}
