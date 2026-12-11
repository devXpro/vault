package origin_test

import (
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/devXpro/vault/internal/vaultd/origin"
)

type vectors struct {
	Parse []struct {
		Site    string   `json:"site"`
		Origins []string `json:"origins"`
		Error   bool     `json:"error"`
	} `json:"parse"`
	Allowed []struct {
		URL     string   `json:"url"`
		Origins []string `json:"origins"`
		Allowed bool     `json:"allowed"`
	} `json:"allowed"`
}

func TestVectors(t *testing.T) {
	data, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Parse {
		got, err := origin.Parse(c.Site)
		if c.Error {
			if err == nil {
				t.Errorf("Parse(%q) = %v, want an error", c.Site, got)
			}
			continue
		}
		if err != nil || !slices.Equal(got, c.Origins) {
			t.Errorf("Parse(%q) = %v, %v; want %v", c.Site, got, err, c.Origins)
		}
	}
	for _, c := range v.Allowed {
		if got := origin.Allowed(c.URL, c.Origins); got != c.Allowed {
			t.Errorf("Allowed(%q) = %t", c.URL, got)
		}
	}
}
