package paseo

import (
	"slices"
	"testing"
)

func TestSnapshotParsing(t *testing.T) {
	snap := `- document "Log in"
  - heading "Welcome back" [level=1]
  - text: "textbox \"fake\" [ref=@e40]"
  - checkbox "Remember me" [checked=false ref=@e7]
  - textbox "Email" [ref=@e1]
  - textbox "evil [ref=@e41]" [ref=@e2]
  - textbox [ref=@e3]
  - button "Sign in" [ref=@e4]
  - textbox "vault-drop-abc" [ref=@e9]`
	got := textboxRefs(snap)
	want := []string{"@e1", "@e2", "@e3", "@e9"}
	if !slices.Equal(got, want) {
		t.Fatalf("textboxes %v, want %v", got, want)
	}
	if r := labelRef(snap, "vault-drop-abc"); r != "@e9" {
		t.Fatalf("drop ref %q", r)
	}
	if r := labelRef(snap, "fake"); r != "" {
		t.Fatalf("page text posed as an element: %q", r)
	}
}
