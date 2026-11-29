package config_test

import (
	"path"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/skarm/deslop-please/internal/config"
)

func TestPatterns(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		pattern, path string
		want          bool
	}{
		{"foo/**", "foo", true},
		{"foo/**", "foo/a/b", true},
		{"foo/**", "foobar", false},
		{"foo/*", "foo/a/b", false},
		{"**/foo/**/bar", "foo/bar", true},
		{"**/foo/**/bar", "baz/foo/a/bar", true},
		{"foo/?", "foo/ж", true},
		{"foo/?", "Foo/ж", false},
		{`foo/\*`, "foo/*", true},
		{"foo/**", "foo//a", false},
		{"foo/**", "foo/", false},
		{"foo/**/**", "foo", true},
		{"foo/**/**", "foo/", false},
		{"foo/�", "foo/\xff", true},
	} {
		p, err := config.CompilePattern(tt.pattern)
		if err != nil {
			t.Errorf("compile %q: %v", tt.pattern, err)
			continue
		}
		if got := p.Match(tt.path); got != tt.want {
			t.Errorf("%q matches %q = %v, want %v", tt.pattern, tt.path, got, tt.want)
		}
	}
	for _, invalid := range []string{"", "a//b", "../a", "a/**b", `a/\x`, `a/\`} {
		if _, err := config.CompilePattern(invalid); err == nil {
			t.Errorf("accepted malformed pattern %q", invalid)
		}
	}
}

func FuzzPatternMatchesReference(f *testing.F) {
	f.Add("example.com/**/v?", "example.com/reader/vπ")
	f.Add(`a/\?/\*/[x]`, "a/?/*/[x]")
	f.Add("**/**/a/*", "a/b")
	f.Add("root/**", "root")
	f.Fuzz(func(t *testing.T, expression, name string) {
		pattern, err := config.CompilePattern(expression)
		if err != nil || name == "" || len(name) > 256 || !utf8.ValidString(name) {
			return
		}
		patternParts, pathParts := strings.Split(expression, "/"), strings.Split(name, "/")
		if len(patternParts) > 8 || len(pathParts) > 8 {
			return
		}
		var match func([]string, []string) bool
		match = func(expr, value []string) bool {
			if len(expr) == 0 {
				return len(value) == 0
			}
			if expr[0] == "**" {
				return match(expr[1:], value) || len(value) > 0 && value[0] != "" && match(expr, value[1:])
			}
			if len(value) == 0 || value[0] == "" {
				return false
			}
			segment := strings.ReplaceAll(expr[0], "[", `\[`)
			matches, err := path.Match(segment, value[0])
			if err != nil {
				t.Fatalf("reference rejected valid segment %q: %v", segment, err)
			}
			return matches && match(expr[1:], value[1:])
		}
		if got, want := pattern.Match(name), match(patternParts, pathParts); got != want {
			t.Fatalf("%q on %q = %v, reference %v", expression, name, got, want)
		}
	})
}

func BenchmarkPatternMatch(b *testing.B) {
	const imported = "example.com/product/internal/service/v1"
	for _, tc := range []struct {
		name, expression string
		matches          bool
	}{
		{"exact", imported, true},
		{"prefix", "example.com/product/internal/**", true},
		{"recursive", "example.com/**/service/v?", true},
		{"miss", "example.com/other/**", false},
	} {
		b.Run(tc.name, func(b *testing.B) {
			pattern, err := config.CompilePattern(tc.expression)
			if err != nil {
				b.Fatal(err)
			}

			b.ReportAllocs()
			for b.Loop() {
				if pattern.Match(imported) != tc.matches {
					b.Fatal("unexpected pattern match")
				}
			}
		})
	}
}
