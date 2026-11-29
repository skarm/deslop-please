// Package baseline compares diagnostic snapshots and applies configured suppressions.
package baseline

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/inputfile"
	"github.com/skarm/deslop-please/internal/report"
)

const (
	schemaVersion = 1
	maxSizeMiB    = 16
	maxBytes      = maxSizeMiB << 20
)

// File is a versioned snapshot tied to an analysis scope. Entries are sorted by
// fingerprint for lookup during comparison.
type File struct {
	SchemaVersion int     `json:"schemaVersion"`
	Scope         string  `json:"scope"`
	Entries       []Entry `json:"entries"`
}

// Entry records the identity of a saved finding and any comparable evidence.
type Entry struct {
	RuleID      string               `json:"ruleId"`
	Fingerprint string               `json:"fingerprint"`
	Comparison  *analysis.Comparison `json:"comparableEvidence,omitempty"`
}

// Marshal encodes the file within the size limit enforced by Load.
func (base File) Marshal() ([]byte, error) {
	data, err := report.MarshalJSON(base)
	if err != nil {
		return nil, err
	}

	if len(data) > maxBytes {
		return nil, fmt.Errorf("cannot write baseline exceeding %d MiB", maxSizeMiB)
	}

	return data, nil
}

type storedEntry struct {
	RuleID      string `json:"ruleId"`
	Fingerprint string `json:"fingerprint"`
	Comparison  *struct {
		Version  int      `json:"version"`
		Keys     []string `json:"keys,omitempty"`
		Complete *bool    `json:"complete"`
	} `json:"comparableEvidence,omitempty"`
}

// Load reads, validates, and normalizes a baseline from a regular file.
func Load(path string) (File, error) {
	var base File

	f, err := inputfile.Open(path)
	if errors.Is(err, inputfile.ErrNotRegular) {
		return base, errors.New("cannot open a regular baseline file")
	}

	if err != nil {
		return base, errors.New("cannot open baseline file")
	}

	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || len(data) > maxBytes {
		return base, fmt.Errorf("cannot read baseline or it exceeds %d MiB", maxSizeMiB)
	}

	var stored struct {
		SchemaVersion int           `json:"schemaVersion"`
		Scope         string        `json:"scope"`
		Entries       []storedEntry `json:"entries"`
	}
	if err := config.Decode(data, &stored); err != nil {
		return base, fmt.Errorf("baseline: %w", err)
	}

	if stored.SchemaVersion != schemaVersion || !analysis.ValidFingerprint(stored.Scope) || stored.Entries == nil {
		return base, fmt.Errorf("baseline must have schemaVersion %d, a valid scope and entries", schemaVersion)
	}

	base = File{SchemaVersion: stored.SchemaVersion, Scope: stored.Scope, Entries: make([]Entry, 0, len(stored.Entries))}
	for _, saved := range stored.Entries {
		entry := Entry{RuleID: saved.RuleID, Fingerprint: saved.Fingerprint}
		if evidence := saved.Comparison; evidence != nil {
			if evidence.Complete == nil {
				return base, errors.New("baseline evidence requires complete")
			}

			slices.Sort(evidence.Keys)
			entry.Comparison = &analysis.Comparison{
				Version: evidence.Version, Keys: slices.Compact(evidence.Keys), Complete: *evidence.Complete,
			}
		}

		base.Entries = append(base.Entries, entry)
	}

	return base, base.sortAndValidateEntries()
}

func (base File) sortAndValidateEntries() error {
	slices.SortFunc(base.Entries, compareEntry)

	for i, entry := range base.Entries {
		if !analysis.ValidFingerprint(entry.Fingerprint) || !config.ValidID(entry.RuleID) {
			return errors.New("baseline contains an invalid rule or fingerprint")
		}

		if entry.Comparison != nil && entry.Comparison.Version != analysis.ComparisonVersion {
			return errors.New("unsupported baseline evidence version")
		}

		if i > 0 && entry.Fingerprint == base.Entries[i-1].Fingerprint {
			return errors.New("baseline contains a duplicate finding")
		}
	}

	return nil
}

func compareEntry(a, b Entry) int { return cmp.Compare(a.Fingerprint, b.Fingerprint) }

// Create saves findings from a complete, normalized report with a valid scope
// fingerprint. The snapshot owns its copy of the comparable evidence.
func Create(r analysis.Report) (File, error) {
	if r.Status != analysis.Complete {
		return File{}, errors.New("baseline create requires a complete analysis")
	}

	if !analysis.ValidFingerprint(r.Coverage.Fingerprint) {
		return File{}, errors.New("baseline create requires a valid scope fingerprint")
	}

	base := File{SchemaVersion: schemaVersion, Scope: r.Coverage.Fingerprint, Entries: make([]Entry, 0, len(r.Findings))}
	for _, f := range r.Findings {
		entry := Entry{RuleID: f.RuleID, Fingerprint: f.Fingerprint}
		if f.Comparison != nil {
			evidence := *f.Comparison
			evidence.Keys = slices.Clone(evidence.Keys)
			entry.Comparison = &evidence
		}

		base.Entries = append(base.Entries, entry)
	}

	if err := base.sortAndValidateEntries(); err != nil {
		return File{}, err
	}

	return base, nil
}

// Apply compares the matching baseline with the report and updates its findings
// and summary. With incomplete analysis, comparison outcomes are unknown.
func (base File) Apply(ctx context.Context, r *analysis.Report) error {
	if !base.matchesScope(r.Coverage) {
		return errors.New("baseline scope, rule configuration or build profile differs")
	}

	counts := map[string]int{
		analysis.BaselineNew:      0,
		analysis.BaselineExisting: 0,
		analysis.BaselineWorsened: 0,
		analysis.BaselineChanged:  0,
		analysis.BaselineUnknown:  0,
		analysis.BaselineResolved: 0,
	}
	current := make(map[string]struct{}, len(r.Findings))
	coverage := make(cycleCoverage)

	cycles, err := base.cycleEvidence(ctx, r)
	if err != nil {
		return err
	}

	for i := range r.Findings {
		if err := ctx.Err(); err != nil {
			return err
		}

		finding := &r.Findings[i]
		finding.BaselineEvidence = nil
		state := analysis.BaselineUnknown

		if r.Status != analysis.Complete {
			current[finding.Fingerprint] = struct{}{}
		} else {
			coverage.observe(*finding)

			relation, err := cycles.related(ctx, finding.RuleID, finding.Comparison, nil)
			if err != nil {
				return err
			}

			at, found := slices.BinarySearchFunc(base.Entries, Entry{Fingerprint: finding.Fingerprint}, compareEntry)
			switch {
			case relation.merge:
				state = analysis.BaselineNew
			case found:
				current[finding.Fingerprint] = struct{}{}
				recorded := base.Entries[at].Comparison

				state = compareEvidence(recorded, finding.Comparison)
				if state == analysis.BaselineWorsened || state == analysis.BaselineChanged {
					finding.BaselineEvidence = evidenceDelta(recorded, finding.Comparison)
				}
			case relation.state != "":
				state = relation.state
				finding.BaselineEvidence = evidenceDelta(relation.entry.Comparison, finding.Comparison)
				current[relation.entry.Fingerprint] = struct{}{}
			default:
				state = analysis.BaselineNew
			}
		}

		counts[state]++
		finding.Baseline = state
	}

	for _, entry := range base.Entries {
		if err := ctx.Err(); err != nil {
			return err
		}

		if _, exists := current[entry.Fingerprint]; !exists {
			if r.Status == analysis.Complete && !coverage.uncertain(entry) {
				counts[analysis.BaselineResolved]++
			} else {
				counts[analysis.BaselineUnknown]++
			}
		}
	}

	r.BaselineSummary = counts

	return nil
}

func (base File) matchesScope(coverage analysis.Coverage) bool {
	return base.Scope == coverage.Fingerprint ||
		coverage.LegacyScope != "" && base.Scope == coverage.LegacyScope
}

func compareEvidence(old, current *analysis.Comparison) string {
	if old == nil && current == nil {
		return analysis.BaselineExisting
	}

	if old == nil || current == nil || old.Version != current.Version || !old.Complete || !current.Complete {
		return analysis.BaselineUnknown
	}

	if slices.Equal(old.Keys, current.Keys) {
		return analysis.BaselineExisting
	}

	for _, key := range old.Keys {
		if _, found := slices.BinarySearch(current.Keys, key); !found {
			return analysis.BaselineChanged
		}
	}

	return analysis.BaselineWorsened
}

func evidenceDelta(old, current *analysis.Comparison) *analysis.BaselineDelta {
	result := new(analysis.BaselineDelta)

	for _, key := range current.Keys {
		if _, found := slices.BinarySearch(old.Keys, key); !found {
			result.Added++
		}
	}

	for _, key := range old.Keys {
		if _, found := slices.BinarySearch(current.Keys, key); !found {
			result.Removed++
		}
	}

	return result
}

type cycleEvidence struct {
	byKey, byFirstKey map[string]map[string][]Entry
}

// cycleCoverage records whether all observed cycles for each rule have
// comparable evidence. A rule with no current findings has no unknown match.
type cycleCoverage map[string]bool

func (c cycleCoverage) observe(f analysis.Finding) {
	if subsumableCycle(f.RuleID) {
		complete, seen := c[f.RuleID]
		c[f.RuleID] = (!seen || complete) && comparableCycle(f.Comparison)
	}
}

func (c cycleCoverage) uncertain(e Entry) bool {
	complete, seen := c[e.RuleID]
	return seen && (!complete || !comparableCycle(e.Comparison))
}

func comparableCycle(evidence *analysis.Comparison) bool {
	return evidence != nil && evidence.Version == analysis.ComparisonVersion && evidence.Complete && len(evidence.Keys) > 0
}

// Partial reports and reports without comparable current cycles cannot use
// the saved cycle index. Build it only when a finding can consult it.
func (base File) cycleEvidence(ctx context.Context, r *analysis.Report) (cycleEvidence, error) {
	if err := ctx.Err(); err != nil {
		return cycleEvidence{}, err
	}

	if r.Status != analysis.Complete || len(base.Entries) == 0 {
		return cycleEvidence{}, nil
	}

	for _, finding := range r.Findings {
		if err := ctx.Err(); err != nil {
			return cycleEvidence{}, err
		}

		if subsumableCycle(finding.RuleID) && comparableCycle(finding.Comparison) {
			return base.indexCycleEvidence(ctx)
		}
	}

	return cycleEvidence{}, ctx.Err()
}

func (base File) indexCycleEvidence(ctx context.Context) (cycleEvidence, error) {
	out := cycleEvidence{
		byKey:      make(map[string]map[string][]Entry),
		byFirstKey: make(map[string]map[string][]Entry),
	}

	for i, entry := range base.Entries {
		if err := ctx.Err(); err != nil {
			return cycleEvidence{}, err
		}

		if !subsumableCycle(entry.RuleID) || !comparableCycle(entry.Comparison) {
			continue
		}

		byKey := out.byKey[entry.RuleID]
		first := out.byFirstKey[entry.RuleID]

		if byKey == nil {
			byKey = make(map[string][]Entry)
			out.byKey[entry.RuleID] = byKey
			first = make(map[string][]Entry)
			out.byFirstKey[entry.RuleID] = first
		}
		// Most keys belong to one saved component. Share its read-only entry
		// and limit capacity so an overlapping key cannot overwrite the snapshot.
		single := base.Entries[i : i+1 : i+1]
		for _, key := range entry.Comparison.Keys {
			byKey[key] = addCyclePosting(byKey[key], single)
		}

		key := entry.Comparison.Keys[0]
		first[key] = addCyclePosting(first[key], single)
	}

	return out, ctx.Err()
}

func addCyclePosting(postings, single []Entry) []Entry {
	if len(postings) == 0 {
		return single
	}

	return append(postings, single[0])
}

type cycleMatch struct {
	entry Entry
	state string
	merge bool
}

// related matches one strict subset relationship and detects a merge when
// the current cycle contains multiple complete saved components. A pruning
// caller may retain all related records, including ambiguous matches.
func (c cycleEvidence) related(ctx context.Context, rule string, current *analysis.Comparison, retain func(string)) (cycleMatch, error) {
	if !comparableCycle(current) || c.byKey[rule] == nil {
		return cycleMatch{}, nil
	}

	byKey := c.byKey[rule]

	shrink := byKey[current.Keys[0]]
	for _, key := range current.Keys[1:] {
		if matching := byKey[key]; len(matching) < len(shrink) {
			shrink = matching
		}
	}

	var match cycleMatch

	matches, growing := 0, 0
	consider := func(entry Entry, smaller, larger []string, state string) {
		if len(smaller) >= len(larger) {
			return
		}

		for _, key := range smaller {
			if _, found := slices.BinarySearch(larger, key); !found {
				return
			}
		}

		matches++

		if state == analysis.BaselineWorsened {
			growing++
		}

		if retain != nil {
			retain(entry.Fingerprint)
		}

		match = cycleMatch{entry: entry, state: state}
	}

	for _, candidate := range shrink {
		if err := ctx.Err(); err != nil {
			return cycleMatch{}, err
		}

		consider(candidate, current.Keys, candidate.Comparison.Keys, analysis.BaselineChanged)
	}

	for _, key := range current.Keys {
		for _, candidate := range c.byFirstKey[rule][key] {
			if err := ctx.Err(); err != nil {
				return cycleMatch{}, err
			}

			consider(candidate, candidate.Comparison.Keys, current.Keys, analysis.BaselineWorsened)

			if retain == nil && growing > 1 {
				return cycleMatch{merge: true}, ctx.Err()
			}
		}
	}

	if matches != 1 {
		match = cycleMatch{merge: growing > 1}
	}

	return match, ctx.Err()
}

// subsumableCycle reports whether the rule's evidence supports subset matching.
func subsumableCycle(rule string) bool {
	return rule == "module-cycle" || rule == "layer-cycle" || rule == "tangle"
}

// Prune returns a snapshot with entries that remain relevant to the complete,
// matching report. It retains entries whose resolution cannot be established.
func (base File) Prune(ctx context.Context, r analysis.Report) (File, error) {
	if r.Status != analysis.Complete {
		return File{}, errors.New("baseline prune requires a complete analysis")
	}

	if !base.matchesScope(r.Coverage) {
		return File{}, errors.New("baseline prune requires a matching scope and build profile")
	}

	current := make(map[string]struct{}, len(r.Findings))
	coverage := make(cycleCoverage)

	cycles, err := base.cycleEvidence(ctx, &r)
	if err != nil {
		return File{}, err
	}

	for _, f := range r.Findings {
		if err := ctx.Err(); err != nil {
			return File{}, err
		}

		current[f.Fingerprint] = struct{}{}
		coverage.observe(f)

		if _, err := cycles.related(ctx, f.RuleID, f.Comparison, func(fingerprint string) {
			current[fingerprint] = struct{}{}
		}); err != nil {
			return File{}, err
		}
	}

	entries := make([]Entry, 0, len(base.Entries))
	for _, entry := range base.Entries {
		if err := ctx.Err(); err != nil {
			return File{}, err
		}

		if _, exists := current[entry.Fingerprint]; exists || coverage.uncertain(entry) {
			entries = append(entries, entry)
		}
	}

	base.Entries = entries

	return base, nil
}
