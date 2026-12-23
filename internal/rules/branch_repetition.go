package rules

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/index"
)

type branchSearch struct {
	options  cloneOptions
	encoder  cloneEncoder
	byOwner  map[string]int
	findings []branchFinding
	byShape  map[branchFindingKey]int
	windows  int
	compared int
}

type branchFindingKey struct {
	owner, subject string
}

type branchFinding struct {
	analysis.Finding

	groups, occurrences int
}

func branchRepetition(ctx context.Context, idx *index.Index, data jsontext.Value) ([]analysis.Finding, error) {
	options, err := repetitionOptions(data)
	if err != nil {
		return nil, err
	}

	search := branchSearch{
		options: options, encoder: newCloneEncoder(), byOwner: make(map[string]int),
		byShape: make(map[branchFindingKey]int),
	}

	for _, branches := range idx.BranchGroups {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		owner := callerOwner(idx, branches[0].Owner)
		if err := search.matchGroup(ctx, branches, owner); err != nil {
			return nil, err
		}
	}

	findings := make([]analysis.Finding, 0, len(search.findings))
	for _, match := range search.findings {
		finding := match.Finding
		finding.Metrics["occurrences"] = float64(match.occurrences)
		finding.Metrics["branchGroups"] = float64(match.groups)
		finding.Comparison = branchComparison(match.groups, match.occurrences)
		findings = append(findings, finding)
	}

	return findings, nil
}

func (s *branchSearch) indexGroup(ctx context.Context, branches []index.Block, owner string, maxLength int) (cloneFormIndex, error) {
	var forms cloneFormIndex

	for id, branch := range branches {
		err := visitCloneWindows(ctx, id, len(branch.Statements), s.options.MinStatements, maxLength, func(site cloneOccurrence) error {
			s.windows++

			s.byOwner[owner]++
			if err := checkCloneWindowBudget(ctx, s.windows, s.byOwner[owner], s.options.MaxWindowsPerOwner); err != nil {
				return fmt.Errorf("branch-repetition: %w", err)
			}

			ok, err := s.encoder.encode(branch, branch.Statements[site.start:site.end])
			if err != nil || !ok {
				return err
			}

			if err := forms.add(s.encoder.data, site); err != nil {
				return fmt.Errorf("branch-repetition: %w", err)
			}

			return nil
		})
		if err != nil {
			return forms, err
		}
	}

	return forms, nil
}

func orderedBranchForms(forms cloneFormIndex) []*cloneForm {
	var ordered []*cloneForm

	for _, form := range forms.forms {
		if spansAlternatives(form.sites) {
			ordered = append(ordered, form)
		}
	}

	slices.SortFunc(ordered, func(a, b *cloneForm) int {
		x, y := a.sites[0], b.sites[0]
		return cmp.Or(cmp.Compare(y.end-y.start, x.end-x.start), cmp.Compare(x.block, y.block), cmp.Compare(x.start, y.start))
	})

	return ordered
}

func spansAlternatives(sites []cloneOccurrence) bool {
	return len(sites) > 1 && sites[0].block != sites[len(sites)-1].block
}

// A window longer than the second-longest branch cannot match another alternative.
func maxSharedLength(branches []index.Block) int {
	longest, second := 0, 0

	for _, branch := range branches {
		length := len(branch.Statements)
		if length >= longest {
			longest, second = length, longest
		} else if length > second {
			second = length
		}
	}

	return second
}

func (s *branchSearch) matchGroup(ctx context.Context, branches []index.Block, owner string) error {
	maxLength := min(s.options.MaxStatements, maxSharedLength(branches))
	if maxLength < s.options.MinStatements {
		return nil
	}

	forms, err := s.indexGroup(ctx, branches, owner, maxLength)
	if err != nil {
		return err
	}

	covered := make(branchCoverage)

	groups := 0

	for _, form := range orderedBranchForms(forms) {
		if err := ctx.Err(); err != nil {
			return err
		}

		s.compared += len(form.sites)
		if s.compared > s.options.MaxComparisons {
			return errors.New("branch-repetition candidate occurrence budget exceeded")
		}

		sites := nonoverlappingBranchSites(form.sites)
		if !spansAlternatives(sites) || covered.includes(sites, maxLength) {
			continue
		}

		if err := s.observeMatch(branches, form, sites); err != nil {
			return err
		}

		groups++
		for _, site := range sites {
			covered[site] = groups
		}
	}

	return nil
}

func nonoverlappingBranchSites(sites []cloneOccurrence) []cloneOccurrence {
	accepted := make([]cloneOccurrence, 0, len(sites))

	block, end := -1, 0
	for _, site := range sites {
		if site.block != block || site.start >= end {
			accepted = append(accepted, site)
			block, end = site.block, site.end
		}
	}

	return accepted
}

// branchCoverage discards a shorter clone only when a single prior match
// already covers every occurrence. Another arm can add a new match.
type branchCoverage map[cloneOccurrence]int

func (c branchCoverage) includes(sites []cloneOccurrence, maxLength int) bool {
	if len(c) == 0 {
		return false
	}

	counts := make(map[int]int)
	for ordinal, site := range sites {
		if !c.countCoveringGroups(site, ordinal, maxLength, counts) {
			return false
		}
	}

	return true
}

func (c branchCoverage) countCoveringGroups(site cloneOccurrence, ordinal, maxLength int, counts map[int]int) bool {
	found := false

	for start := max(0, site.end-maxLength); start <= site.start; start++ {
		for end := site.end; end <= start+maxLength; end++ {
			group := c[cloneOccurrence{block: site.block, start: start, end: end}]
			if group != 0 && counts[group] == ordinal {
				counts[group]++
				found = true
			}
		}
	}

	return found
}

func (s *branchSearch) observeMatch(branches []index.Block, form *cloneForm, sites []cloneOccurrence) error {
	const maxFindings = 10_000

	key := branchFindingKey{
		owner: branches[0].Owner, subject: "typed-sequence:" + analysis.Fingerprint("branch-clone-class-v1", form.canonical),
	}

	at, found := s.byShape[key]
	if !found {
		if len(s.findings) == maxFindings {
			return errors.New("branch-repetition finding budget exceeded")
		}

		first := sites[0]
		location := cloneRange(branches[first.block], first.start, first.end)
		at = len(s.findings)
		s.byShape[key] = at
		s.findings = append(s.findings, branchFinding{Finding: analysis.Finding{
			Subject: key.subject, Identity: key.owner, Location: &location, Category: analysis.Candidate, Confidence: analysis.Direct,
			Message:    "Alternative branches contain the same typed statement sequence.",
			Hypothesis: "Check whether the repeated statements can share an implementation while preserving branch behavior.",
			Metrics:    map[string]float64{"statements": float64(first.end - first.start)},
		}})
	}

	finding := &s.findings[at]
	finding.groups++
	finding.occurrences += len(sites)
	finding.addEvidence(branches, sites, s.options.MaxOccurrencesPerGroup)

	return nil
}

func (f *branchFinding) addEvidence(branches []index.Block, sites []cloneOccurrence, limit int) {
	remaining := limit - len(f.Evidence)
	if remaining < 2 {
		return
	}

	shown := sites[:min(remaining, len(sites))]
	if !spansAlternatives(shown) {
		// Reserve the last displayed position for another branch.
		shown = append(slices.Clone(shown[:len(shown)-1]), sites[len(sites)-1])
	}

	for _, site := range shown {
		block := branches[site.block]
		location := cloneRange(block, site.start, site.end)

		f.Evidence = append(f.Evidence, analysis.Evidence{
			Kind: "branch-sequence", Subject: block.Owner, Order: f.groups, Location: &location, Certainty: analysis.Direct,
		})
		if location != *f.Location {
			f.Related = append(f.Related, location)
		}
	}
}

func branchComparison(groups, occurrences int) *analysis.Comparison {
	comparison := &analysis.Comparison{Version: analysis.ComparisonVersion}
	if groups+occurrences > maxComparisonKeys {
		return comparison
	}

	comparison.Complete = true

	comparison.Keys = make([]string, 0, groups+occurrences)
	for ordinal := 1; ordinal <= groups; ordinal++ {
		comparison.Keys = append(comparison.Keys, analysis.Fingerprint("branches", strconv.Itoa(ordinal)))
	}

	for ordinal := 1; ordinal <= occurrences; ordinal++ {
		comparison.Keys = append(comparison.Keys, analysis.Fingerprint("occurrence", strconv.Itoa(ordinal)))
	}

	return comparison
}
