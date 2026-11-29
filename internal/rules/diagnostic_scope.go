package rules

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/project"
)

// SetDiagnosticScope identifies the evidence that can affect findings. A scan may
// add or remove inventories while comparing the same diagnostic contract.
func SetDiagnosticScope(coverage *analysis.Coverage, p *project.Project, cfg config.Config, selected []Selection) error {
	projectScope, err := projectScopeFingerprint(p, cfg)
	if err != nil {
		return err
	}

	coverage.LegacyScope = ""
	legacy := []string{projectScope}
	current := []string{"diagnostic-scope-v2", projectScope}
	legacyComparable := true
	// An absent allow list and an explicit empty list have different policy
	// semantics. The earlier scope hash lost this distinction with omitempty.
	for _, boundary := range cfg.Boundaries {
		if len(boundary.Allow) == 0 {
			current = append(current, boundary.From, strconv.FormatBool(boundary.Allow != nil))
			if len(boundary.Deny) > 0 {
				legacyComparable = false
			}
		}
	}

	current = append(current, "diagnostic-rules")
	usesDecisions, usesSemanticReferences := false, false

	for _, rule := range selected {
		options, err := canonicalOptions(rule.Options)
		if err != nil {
			return err
		}

		legacy = append(legacy, rule.ID, rule.Version, options)
		if rule.Mode == modeDiagnostic {
			current = append(current, rule.ID, rule.Version, options)
			usesSemanticReferences = usesSemanticReferences || slices.Contains(rule.Requires, analysis.CapabilitySemanticIndex) ||
				slices.Contains(rule.Requires, analysis.CapabilitySemanticModuleContext)
		}

		if definitionFor(rule).usesDecisionPolicy {
			usesDecisions = true
		}
	}

	if usesSemanticReferences {
		// Older baselines may use different symbol IDs or omit some
		// initialization and shared storage observations now indexed.
		current = append(current, "semantic-references-v7")
		legacyComparable = false
	}

	if usesDecisions {
		options, err := canonicalOptions(cfg.Rules[ruleDecisionLeakage].Options)
		if err != nil {
			return err
		}

		current = append(current, "shared-decision-options", options)
		// Earlier baselines omitted this dependency when the decision rule
		// was disabled, so they cannot establish comparable policy.
		legacyComparable = false
	}

	if legacyComparable {
		coverage.LegacyScope = analysis.Fingerprint(legacy...)
	}

	coverage.Fingerprint = analysis.Fingerprint(current...)

	return nil
}

func canonicalOptions(data []byte) (string, error) {
	if len(data) == 0 {
		return "{}", nil
	}

	var object map[string]any

	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.UseNumber()

	if err := dec.Decode(&object); err != nil {
		return "", errors.New("cannot canonicalize rule options")
	}

	encoded, err := json.Marshal(object)

	return string(encoded), err
}

func projectScopeFingerprint(p *project.Project, cfg config.Config) (string, error) {
	// Preserve the original hash input, which omitted empty allow lists.
	// SetDiagnosticScope encodes an explicit empty list separately.
	boundaries := slices.Clone(cfg.Boundaries)
	for i := range boundaries {
		if len(boundaries[i].Allow) == 0 {
			boundaries[i].Allow = nil
		}
	}

	policy := struct {
		Groups     []config.Group
		Unmatched  string
		Boundaries []config.Boundary
	}{cfg.Groups, cfg.Unmatched, boundaries}

	data, err := json.Marshal(policy)
	if err != nil {
		return "", err
	}

	modules := make(map[string]struct{})

	for _, pkg := range p.Packages {
		if pkg.Target {
			modules[pkg.ModulePath] = struct{}{}
		}
	}

	patterns := slices.Clone(p.Patterns)
	slices.Sort(patterns)
	patterns = slices.Compact(patterns)
	fields := make([]string, 0, 3+len(patterns)+len(modules))
	fields = append(fields, p.Profile.ID, string(data), strconv.Itoa(len(patterns)))
	fields = append(fields, patterns...)
	fields = append(fields, slices.Sorted(maps.Keys(modules))...)

	return analysis.Fingerprint(fields...), nil
}
