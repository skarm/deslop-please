package report_test

import (
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/skarm/deslop-please/internal/report"

	"github.com/skarm/deslop-please/internal/analysis"
)

func FuzzSARIFRelativePath(f *testing.F) {
	f.Add("C:part/α # %?.go")
	f.Add("dir/file:part.go")
	f.Fuzz(func(t *testing.T, name string) {
		if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, `\`) || !utf8.ValidString(name) {
			return
		}
		loc := report.ToSARIFLocation(analysis.Location{Path: name, Line: 1, Column: 1}, 0)
		uri, err := url.Parse(loc.Physical.Artifact.URI)
		if err != nil || uri.IsAbs() || uri.Host != "" || uri.Fragment != "" || uri.RawQuery != "" || uri.Path != name {
			t.Fatalf("path lost its relative URI semantics: %q -> %#v (%v)", name, uri, err)
		}
	})
}
