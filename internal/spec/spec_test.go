package spec

import (
	"slices"
	"strings"
	"testing"
)

func TestMarker(t *testing.T) {
	for _, tc := range []struct{ stored, desc, source string }{
		{"[authwatcher:docker]", "", "docker"},
		{"Photos [authwatcher:file]", "Photos", "file"},
	} {
		d, s, ok := ParseMarker(tc.stored)
		if !ok || d != tc.desc || s != tc.source || WithMarker(d, s) != tc.stored {
			t.Errorf("%q: %q %q %v", tc.stored, d, s, ok)
		}
	}
	if _, _, ok := ParseMarker("made by hand"); ok {
		t.Error("unmarked description parsed as managed")
	}
}

func TestDescriptionLimitIncludesMarker(t *testing.T) {
	c := Client{Name: "a", CallbackURLs: []string{"https://a/cb"}, Source: SourceDocker, Description: strings.Repeat("x", 130)}
	if err := c.Validate(); err == nil {
		t.Error("expected error")
	}
	c.Description = strings.Repeat("x", 128)
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
}

func TestSplitList(t *testing.T) {
	if got := SplitList(" a, b,,a ,c "); !slices.Equal(got, []string{"a", "b", "c"}) {
		t.Errorf("got %v", got)
	}
}
