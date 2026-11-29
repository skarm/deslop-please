// Package config reads and validates declarative project policy.
package config

import (
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/inputfile"
)

const (
	// SchemaVersion is the supported version of the project configuration.
	SchemaVersion = 1
	// DefaultFilename is the configuration filename searched for at the project root.
	DefaultFilename = ".deslop.json"
	maxConfigMiB    = 1
	maxConfigBytes  = maxConfigMiB << 20
)

// These values control how the analyzer handles target packages outside all
// configured architecture groups.
const (
	UnmatchedAllow = "allow"
	UnmatchedWarn  = "warn"
	UnmatchedError = "error"
)

// These bounds apply to an explicitly configured analysis worker count.
const (
	MinJobs = 1
	MaxJobs = 128
)

// Config defines a project's scan defaults, rule settings, and architecture policy.
type Config struct {
	SchemaVersion int             `json:"schemaVersion"`
	Scan          Scan            `json:"scan"`
	Rules         map[string]Rule `json:"rules,omitempty"`
	Groups        []Group         `json:"groups,omitempty"`
	Unmatched     string          `json:"unmatched,omitempty"`
	Boundaries    []Boundary      `json:"boundaries,omitempty"`
	Suppressions  []Suppression   `json:"suppressions,omitempty"`
}

// Scan holds the default scan options. Pointer fields distinguish an omitted
// setting from an explicitly supplied value.
type Scan struct {
	Offline      *bool    `json:"offline,omitempty"`
	FailOn       *string  `json:"failOn,omitempty"`
	Timeout      *string  `json:"timeout,omitempty"`
	GOOS         string   `json:"goos,omitempty"`
	GOARCH       string   `json:"goarch,omitempty"`
	Tags         []string `json:"tags,omitempty"`
	Jobs         *int     `json:"jobs,omitempty"`
	Tests        bool     `json:"tests,omitempty"`
	Workspace    bool     `json:"workspace,omitempty"`
	Vendor       bool     `json:"vendor,omitempty"`
	Partial      bool     `json:"partial,omitempty"`
	StrictGroups bool     `json:"strictGroups,omitempty"`
}

// Rule configures one rule's enablement, severity, and rule-specific options.
type Rule struct {
	Enabled  *bool          `json:"enabled,omitempty"`
	Severity *string        `json:"severity,omitempty"`
	Options  jsontext.Value `json:"options,omitempty"`
}

// Group defines an architecture group by package path patterns. Validate compiles
// the entries in Packages and stores them in Patterns.
type Group struct {
	ID       string    `json:"id"`
	Packages []string  `json:"packages"`
	Patterns []Pattern `json:"-"`
}

// Boundary controls outgoing dependencies from the group named by From to
// other configured groups. A non-nil Allow requires destinations to be listed.
// Deny forbids listed destinations, including those in Allow.
type Boundary struct {
	From  string   `json:"from"`
	Allow []string `json:"allow,omitzero"`
	Deny  []string `json:"deny,omitempty"`
}

// Suppression matches a rule finding by exactly one of subject, fingerprint,
// or path pattern. Expires is an optional date in YYYY-MM-DD form.
type Suppression struct {
	Rule        string `json:"rule"`
	Subject     string `json:"subject,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Path        string `json:"path,omitempty"`
	Reason      string `json:"reason"`
	Expires     string `json:"expires,omitempty"`
}

var identifier = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)

// ValidID reports whether s is a valid rule or group identifier.
func ValidID(s string) bool { return identifier.MatchString(s) }

// Load reads and validates the explicit file, if supplied, or [DefaultFilename]
// at root. It returns built-in defaults if the root file is absent. On success,
// the source is "explicit", "root", or "default".
//
// The caller supplies validateRule to check rule IDs and rule-specific options.
func Load(root, file string, validateRule func(string, jsontext.Value) error) (Config, string, error) {
	cfg := Config{SchemaVersion: SchemaVersion}

	var (
		input *os.File
		err   error
	)

	source := "explicit"

	if file != "" {
		input, err = inputfile.Open(file)
		if errors.Is(err, inputfile.ErrNotRegular) {
			return cfg, "", errors.New("explicit configuration must be a regular file")
		}
	} else {
		source = "root"

		if root != "" && os.PathSeparator == '/' {
			// Require the OS to resolve root as a directory before opening it.
			root = strings.TrimSuffix(root, "/") + "/."
		}

		dir, openErr := os.OpenRoot(root)
		if openErr != nil {
			return cfg, "", errors.New("cannot open configuration root")
		}
		defer func() { _ = dir.Close() }()

		info, statErr := dir.Lstat(DefaultFilename)
		if errors.Is(statErr, fs.ErrNotExist) {
			return cfg, "default", nil
		}

		if statErr != nil || !info.Mode().IsRegular() {
			return cfg, "", errors.New("root configuration must be a regular " + DefaultFilename + " file")
		}

		input, err = inputfile.OpenInRoot(dir, DefaultFilename, info)
	}

	if err != nil {
		return cfg, "", errors.New("cannot open configuration file")
	}

	defer func() { _ = input.Close() }()

	data, err := io.ReadAll(io.LimitReader(input, maxConfigBytes+1))
	if err != nil || len(data) > maxConfigBytes {
		return cfg, "", fmt.Errorf("cannot read configuration or it exceeds %d MiB", maxConfigMiB)
	}

	var fromFile Config
	if err := Decode(data, &fromFile); err != nil {
		return cfg, "", err
	}

	err = fromFile.Validate(validateRule)

	return fromFile, source, err
}

// Validate checks the project policy and compiles the package selectors in
// each group. It calls validateRule for each rule setting and suppression.
func (c *Config) Validate(validateRule func(string, jsontext.Value) error) error {
	const (
		maxGroups       = 128
		maxBoundaries   = 128
		maxSuppressions = 4096
	)

	if c.SchemaVersion != SchemaVersion {
		return fmt.Errorf("schemaVersion must be %d", SchemaVersion)
	}

	if err := c.Scan.Validate(); err != nil {
		return err
	}

	if c.Unmatched != "" && !slices.Contains([]string{UnmatchedAllow, UnmatchedWarn, UnmatchedError}, c.Unmatched) {
		return errors.New("unmatched must be allow, warn or error")
	}

	if len(c.Groups) > maxGroups || len(c.Boundaries) > maxBoundaries || len(c.Suppressions) > maxSuppressions {
		return errors.New("configuration exceeds the groups, boundaries or suppressions limit")
	}

	groups, err := validateGroups(c.Groups)
	if err != nil {
		return err
	}

	if err := validateBoundaries(c.Boundaries, groups); err != nil {
		return err
	}

	if err := validateRules(c.Rules, validateRule); err != nil {
		return err
	}

	return validateSuppressions(c.Suppressions, validateRule)
}

func validateGroups(entries []Group) (map[string]struct{}, error) {
	const maxGroupPatterns = 1024

	groups := make(map[string]struct{}, len(entries))
	patternCount := 0

	for i := range entries {
		g := &entries[i]
		if _, exists := groups[g.ID]; !ValidID(g.ID) || exists || len(g.Packages) == 0 {
			return nil, fmt.Errorf("groups[%d] requires a unique id and package selectors", i)
		}

		groups[g.ID] = struct{}{}
		g.Patterns = nil

		patternCount += len(g.Packages)
		if patternCount > maxGroupPatterns {
			return nil, errors.New("configuration exceeds the group pattern limit")
		}

		for j, pattern := range g.Packages {
			matcher, err := CompilePattern(pattern)
			if err != nil {
				return nil, fmt.Errorf("groups[%d].packages[%d]: %w", i, j, err)
			}

			g.Patterns = append(g.Patterns, matcher)
		}
	}

	return groups, nil
}

func validateBoundaries(entries []Boundary, groups map[string]struct{}) error {
	policies := make(map[string]struct{}, len(entries))
	for i, p := range entries {
		_, knownGroup := groups[p.From]

		_, duplicate := policies[p.From]
		if !knownGroup || duplicate || (p.Allow == nil && len(p.Deny) == 0) {
			return fmt.Errorf("boundaries[%d] requires a defined group, a unique policy and allow or deny selectors", i)
		}

		policies[p.From] = struct{}{}
		for _, target := range slices.Concat(p.Allow, p.Deny) {
			if _, exists := groups[target]; !exists || target == p.From {
				return fmt.Errorf("boundaries[%d] has an invalid target group", i)
			}
		}
	}

	return nil
}

func validateRules(entries map[string]Rule, validateRule func(string, jsontext.Value) error) error {
	for _, id := range slices.Sorted(maps.Keys(entries)) {
		r := entries[id]
		if !ValidID(id) {
			return errors.New("invalid rule identifier")
		}

		if r.Severity != nil && analysis.Severity(*r.Severity).Rank() == 0 {
			return fmt.Errorf("rule %s severity must be info, warning or error", id)
		}

		if err := validateRule(id, r.Options); err != nil {
			return err
		}
	}

	return nil
}

func validateSuppressions(entries []Suppression, validateRule func(string, jsontext.Value) error) error {
	const maxSuppressionReasonBytes = 512

	for i, s := range entries {
		selectors := 0

		for _, v := range []string{s.Subject, s.Fingerprint, s.Path} {
			if v != "" {
				selectors++
			}
		}

		if selectors != 1 || strings.TrimSpace(s.Reason) == "" || len(s.Reason) > maxSuppressionReasonBytes {
			return fmt.Errorf("suppressions[%d] requires one selector and a reason up to %d bytes", i, maxSuppressionReasonBytes)
		}

		if !ValidID(s.Rule) {
			return fmt.Errorf("suppressions[%d] has an invalid rule identifier", i)
		}

		if err := validateRule(s.Rule, nil); err != nil {
			return err
		}

		if s.Fingerprint != "" && !analysis.ValidFingerprint(s.Fingerprint) {
			return fmt.Errorf("suppressions[%d] requires a lowercase SHA-256 fingerprint", i)
		}

		if s.Path != "" {
			if _, err := CompilePattern(s.Path); err != nil {
				return fmt.Errorf("suppressions[%d].path: %w", i, err)
			}
		}

		if s.Expires != "" {
			if _, err := time.Parse(time.DateOnly, s.Expires); err != nil {
				return fmt.Errorf("suppressions[%d].expires must be a YYYY-MM-DD date", i)
			}
		}
	}

	return nil
}

// Validate checks the failure threshold, worker count, and timeout when supplied.
func (s Scan) Validate() error {
	if s.FailOn != nil && *s.FailOn != "none" && analysis.Severity(*s.FailOn).Rank() == 0 {
		return errors.New("fail-on must be none, info, warning or error")
	}

	if s.Jobs != nil && (*s.Jobs < MinJobs || *s.Jobs > MaxJobs) {
		return fmt.Errorf("jobs must be between %d and %d when set", MinJobs, MaxJobs)
	}

	if s.Timeout != nil {
		d, err := time.ParseDuration(*s.Timeout)
		if err != nil || d <= 0 || d > time.Hour {
			return errors.New("timeout must be a positive duration of at most one hour")
		}
	}

	return nil
}
