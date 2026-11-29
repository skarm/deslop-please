package config

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Pattern matches a complete slash-separated path. A segment consisting of
// ** matches zero or more segments. Within a segment, * matches zero or more
// Unicode code points and ? matches one. A backslash escapes *, ?, or itself.
// Matching is case-sensitive on every platform.
type Pattern struct {
	segments []string
}

const recursiveSegment = "**"

// CompilePattern checks s against the [Pattern] syntax and returns a matcher.
func CompilePattern(s string) (Pattern, error) {
	const maxPatternBytes = 512
	if s == "" || len(s) > maxPatternBytes {
		return Pattern{}, fmt.Errorf("pattern length must be 1 through %d bytes", maxPatternBytes)
	}

	if !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl) {
		return Pattern{}, errors.New("pattern must contain valid UTF-8 path characters")
	}

	parts := strings.Split(s, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return Pattern{}, errors.New("pattern contains an invalid slash segment")
		}

		escaped := false
		star := false

		for _, r := range part {
			if escaped {
				if !strings.ContainsRune(`*?\`, r) {
					return Pattern{}, errors.New("pattern contains an invalid escape")
				}

				escaped, star = false, false

				continue
			}

			if r == '*' && star && part != recursiveSegment {
				return Pattern{}, errors.New("double star must occupy a whole segment")
			}

			escaped, star = r == '\\', r == '*'
		}

		if escaped {
			return Pattern{}, errors.New("pattern ends with an incomplete escape")
		}
	}

	return Pattern{segments: parts}, nil
}

// Match reports whether p matches all of s. A zero [Pattern] matches no path.
func (p Pattern) Match(s string) bool {
	if len(p.segments) == 0 || s == "" {
		return false
	}

	for i, pattern := range p.segments {
		last := i == len(p.segments)-1
		if pattern == recursiveSegment {
			if last {
				return s == "" || s[0] != '/' && s[len(s)-1] != '/' && !strings.Contains(s, "//")
			}

			return matchRecursive(p.segments[i:], s)
		}

		part, rest, hasSlash := strings.Cut(s, "/")
		if part == "" || !matchSegment(pattern, part) || hasSlash && rest == "" {
			return false
		}

		if last {
			return !hasSlash
		}

		s = rest
	}

	return false
}

func matchRecursive(patterns []string, s string) bool {
	var parts []string
	if s != "" {
		parts = strings.Split(s, "/")
	}

	reachable := make([]bool, len(parts)+1)
	reachable[0] = true

	for _, pattern := range patterns {
		if pattern == recursiveSegment {
			for j := 1; j <= len(parts); j++ {
				reachable[j] = reachable[j] || (parts[j-1] != "" && reachable[j-1])
			}

			continue
		}

		for j := len(parts); j > 0; j-- {
			reachable[j] = reachable[j-1] && parts[j-1] != "" && matchSegment(pattern, parts[j-1])
		}

		reachable[0] = false
	}

	return reachable[len(parts)]
}

func matchSegment(pattern, s string) bool {
	// A replacement rune also matches an invalid UTF-8 byte under rune
	// comparison, so segments containing it still use the rune matcher.
	if !strings.ContainsAny(pattern, "*?\\\uFFFD") {
		return pattern == s
	}

	if pattern == "*" {
		return true
	}

	chars := []rune(s)
	reachable := make([]bool, len(chars)+1)
	reachable[0] = true

	escaped := false
	for _, r := range pattern {
		if !escaped && r == '*' {
			for i := 1; i <= len(chars); i++ {
				reachable[i] = reachable[i] || reachable[i-1]
			}

			continue
		}

		if !escaped && r == '\\' {
			escaped = true
			continue
		}

		for i := len(chars); i > 0; i-- {
			reachable[i] = reachable[i-1] && (chars[i-1] == r || !escaped && r == '?')
		}

		reachable[0], escaped = false, false
	}

	return reachable[len(chars)]
}
