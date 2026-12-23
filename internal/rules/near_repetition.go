package rules

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"go/ast"
	"reflect"
	"slices"
	"strconv"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/index"
)

type nearRepetitionOptions struct {
	MaxVariants int `json:"maxVariants,omitempty"`
	MaxPairs    int `json:"maxPairs,omitempty"`
}

func parseNearRepetitionOptions(data jsontext.Value) (nearRepetitionOptions, error) {
	const maxWorkLimit = 500_000

	options := nearRepetitionOptions{MaxVariants: 100_000, MaxPairs: 250_000}
	if len(data) != 0 {
		if err := config.Decode(data, &options); err != nil {
			return options, err
		}
	}

	if options.MaxVariants < 1 || options.MaxVariants > maxWorkLimit ||
		options.MaxPairs < 1 || options.MaxPairs > maxWorkLimit {
		return options, errors.New("near-repetition maxVariants and maxPairs must be between 1 and 500000")
	}

	return options, nil
}

type nearPair struct {
	short, long cloneOccurrence
	form        *cloneForm
	gap         int
	target      string
}

type nearMatch struct {
	form      *cloneForm
	gap       int
	target    string
	shape     nearShape
	ambiguous bool
}

type nearVariant struct {
	site   cloneOccurrence
	gap    int
	target string
	shape  nearShape
}

// A necessary condition for a match is equality of the root AST node types.
// The complete typed forms still decide whether the two sequences match.
type nearShape [maxCloneStatements]byte

type nearOwners struct {
	first    string
	multiple bool
}

func recordNearOwner(shapes map[nearShape]nearOwners, shape nearShape, owner string) {
	known := shapes[shape]
	if known.first == "" {
		known.first = owner
	} else if known.first != owner {
		known.multiple = true
	}

	shapes[shape] = known
}

func (o nearOwners) hasAnother(owner string) bool {
	return o.first != "" && (o.multiple || o.first != owner)
}

type nearNodeTypes struct {
	ids  map[reflect.Type]byte
	last byte
}

type nearSearch struct {
	index       *index.Index
	options     nearRepetitionOptions
	encoder     cloneEncoder
	forms       cloneFormIndex
	owners      []string
	blockTypes  [][]byte
	longShapes  map[nearShape]nearOwners
	shortShapes map[nearShape]nearOwners
	formOwners  map[*cloneForm][]nearOwnerRun
	variants    []nearVariant
	pairs       []nearPair

	windows, compared int
}

func nearRepetition(ctx context.Context, idx *index.Index, data jsontext.Value) ([]analysis.Finding, error) {
	options, err := parseNearRepetitionOptions(data)
	if err != nil {
		return nil, err
	}

	search := nearSearch{
		index: idx, options: options, encoder: newCloneEncoder(), owners: make([]string, len(idx.Blocks)),
		blockTypes: make([][]byte, len(idx.Blocks)), longShapes: make(map[nearShape]nearOwners),
		shortShapes: make(map[nearShape]nearOwners), formOwners: make(map[*cloneForm][]nearOwnerRun),
	}
	if err := search.collectVariants(ctx); err != nil {
		return nil, err
	}

	if len(search.variants) == 0 {
		return nil, nil
	}

	if err := search.indexWindows(ctx); err != nil {
		return nil, err
	}

	if err := search.matchWindows(ctx); err != nil {
		return nil, err
	}

	return search.findings(ctx)
}

func (s *nearSearch) countWindow() error {
	s.windows++
	if s.windows > maxCloneSearchWindows {
		return errors.New("near-repetition window search budget exceeded")
	}

	return nil
}

func (s *nearSearch) indexWindows(ctx context.Context) error {
	for id, block := range s.index.Blocks {
		err := visitCloneWindows(ctx, id, len(block.Statements), minCloneStatements, maxCloneStatements, func(site cloneOccurrence) error {
			if err := s.countWindow(); err != nil {
				return err
			}

			var shape nearShape

			copy(shape[:], s.blockTypes[id][site.start:site.end])

			owner := s.owners[id]
			if !s.longShapes[shape].hasAnother(owner) {
				return nil
			}

			ok, err := s.encoder.encode(block, block.Statements[site.start:site.end])
			if err != nil || !ok {
				return err
			}

			if err := s.forms.add(s.encoder.data, site); err != nil {
				return fmt.Errorf("near-repetition: %w", err)
			}

			recordNearOwner(s.shortShapes, shape, owner)

			return nil
		})
		if err != nil {
			return err
		}
	}

	return ctx.Err()
}

func statementCallTarget(statement ast.Stmt, calls map[*ast.CallExpr]string) string {
	expression, ok := statement.(*ast.ExprStmt)
	if !ok {
		return ""
	}

	call, _ := ast.Unparen(expression.X).(*ast.CallExpr)

	return calls[call]
}

func (s *nearSearch) collectVariants(ctx context.Context) error {
	nodeTypes := nearNodeTypes{ids: make(map[reflect.Type]byte)}

	for id, block := range s.index.Blocks {
		if err := ctx.Err(); err != nil {
			return err
		}

		if len(block.Statements) < minCloneStatements {
			continue
		}

		s.owners[id] = callerOwner(s.index, block.Owner)
		types, targets := nearBlockTypes(block, &nodeTypes, s.index.StatementCalls)
		s.blockTypes[id] = types

		if targets == nil {
			continue
		}

		err := visitCloneWindows(ctx, id, len(block.Statements), minCloneStatements+1, maxCloneStatements+1, func(site cloneOccurrence) error {
			if err := s.countWindow(); err != nil {
				return err
			}

			return s.recordVariants(site, types, targets)
		})
		if err != nil {
			return err
		}
	}

	return nil
}

func nearBlockTypes(block index.Block, nodeTypes *nearNodeTypes, calls map[*ast.CallExpr]string) ([]byte, []string) {
	types := make([]byte, len(block.Statements))

	var targets []string

	for at, statement := range block.Statements {
		kind := reflect.TypeOf(statement)

		tag := nodeTypes.ids[kind]
		if tag == 0 {
			if nodeTypes.last < 255 {
				nodeTypes.last++
			}

			tag = nodeTypes.last
			nodeTypes.ids[kind] = tag
		}

		types[at] = tag

		if target := statementCallTarget(statement, calls); target != "" {
			if targets == nil {
				targets = make([]string, len(block.Statements))
			}

			targets[at] = target
		}
	}

	return types, targets
}

func (s *nearSearch) recordVariants(site cloneOccurrence, types []byte, targets []string) error {
	for gap := site.start + 1; gap < site.end-1; gap++ {
		if targets[gap] == "" {
			continue
		}

		if len(s.variants) == s.options.MaxVariants {
			return errors.New("near-repetition skipped-call variant budget exceeded")
		}

		var shape nearShape

		n := copy(shape[:], types[site.start:gap])
		copy(shape[n:], types[gap+1:site.end])
		recordNearOwner(s.longShapes, shape, s.owners[site.block])
		s.variants = append(s.variants, nearVariant{site: site, gap: gap, target: targets[gap], shape: shape})
	}

	return nil
}

func (s *nearSearch) matchWindows(ctx context.Context) error {
	for pending := s.variants; len(pending) != 0; {
		if err := ctx.Err(); err != nil {
			return err
		}

		site := pending[0].site

		n := 1
		for n < len(pending) && pending[n].site == site {
			n++
		}

		matches, err := s.matchProjections(site, pending[:n])
		if err != nil {
			return err
		}

		if err := s.addPairs(ctx, site, matches); err != nil {
			return err
		}

		pending = pending[n:]
	}

	return nil
}

func (s *nearSearch) matchProjections(site cloneOccurrence, variants []nearVariant) ([]nearMatch, error) {
	block := s.index.Blocks[site.block]

	var statements [maxCloneStatements]ast.Stmt

	var matches []nearMatch

	for _, variant := range variants {
		if !s.shortShapes[variant.shape].hasAnother(s.owners[site.block]) {
			continue
		}

		projected := append(statements[:0], block.Statements[site.start:variant.gap]...)
		projected = append(projected, block.Statements[variant.gap+1:site.end]...)

		ok, err := s.encoder.encode(block, projected)
		if err != nil {
			return nil, err
		}

		if ok {
			if form := s.forms.forms[string(s.encoder.data)]; form != nil {
				matches = recordNearMatch(matches, form, variant)
			}
		}
	}

	return matches, s.checkBoundaryOmissions(site, block, matches)
}

func (s *nearSearch) checkBoundaryOmissions(site cloneOccurrence, block index.Block, matches []nearMatch) error {
	if len(matches) == 0 {
		return nil
	}

	// A repeated call at either edge can also explain the same shorter form.
	// Edge omissions can disqualify an interior match but never create one.
	for _, gap := range [...]int{site.start, site.end - 1} {
		if statementCallTarget(block.Statements[gap], s.index.StatementCalls) == "" {
			continue
		}

		start, end := site.start, site.end
		if gap == start {
			start++
		} else {
			end--
		}

		var shape nearShape

		copy(shape[:], s.blockTypes[site.block][start:end])

		if !slices.ContainsFunc(matches, func(match nearMatch) bool { return !match.ambiguous && match.shape == shape }) {
			continue
		}

		ok, err := s.encoder.encode(block, block.Statements[start:end])
		if err != nil {
			return err
		}

		if ok {
			markRepeatedOmission(matches, s.forms.forms[string(s.encoder.data)])
		}
	}

	return nil
}

func markRepeatedOmission(matches []nearMatch, form *cloneForm) bool {
	for at := range matches {
		if matches[at].form == form {
			matches[at].ambiguous = true
			return true
		}
	}

	return false
}

func recordNearMatch(matches []nearMatch, form *cloneForm, variant nearVariant) []nearMatch {
	if markRepeatedOmission(matches, form) {
		return matches
	}

	return append(matches, nearMatch{form: form, gap: variant.gap, target: variant.target, shape: variant.shape})
}

type nearOwnerRun struct {
	owner      string
	start, end int
}

func (s *nearSearch) runsByOwner(form *cloneForm) []nearOwnerRun {
	if runs := s.formOwners[form]; runs != nil {
		return runs
	}

	var runs []nearOwnerRun

	for at, site := range form.sites {
		owner := s.owners[site.block]
		if len(runs) == 0 || runs[len(runs)-1].owner != owner {
			runs = append(runs, nearOwnerRun{owner: owner, start: at})
		}

		runs[len(runs)-1].end = at + 1
	}

	s.formOwners[form] = runs

	return runs
}

func (s *nearSearch) addPairs(ctx context.Context, long cloneOccurrence, matches []nearMatch) error {
	for _, match := range matches {
		if match.ambiguous {
			continue
		}

		for _, run := range s.runsByOwner(match.form) {
			if err := ctx.Err(); err != nil {
				return err
			}

			if run.owner == s.owners[long.block] {
				continue
			}

			s.compared += run.end - run.start
			if s.compared > s.options.MaxPairs {
				return errors.New("near-repetition candidate pair budget exceeded")
			}

			for _, short := range match.form.sites[run.start:run.end] {
				if err := ctx.Err(); err != nil {
					return err
				}

				s.pairs = append(s.pairs, nearPair{short: short, long: long, form: match.form, gap: match.gap, target: match.target})
			}
		}
	}

	return nil
}

type nearAlignment struct {
	longBlock, shortBlock, gap, offset int
}

func (p nearPair) alignment() nearAlignment {
	return nearAlignment{p.long.block, p.short.block, p.gap, p.short.start - p.long.start}
}

func maximalNearPairs(pairs []nearPair) []nearPair {
	slices.SortFunc(pairs, func(a, b nearPair) int {
		x, y := a.alignment(), b.alignment()

		return cmp.Or(cmp.Compare(x.longBlock, y.longBlock), cmp.Compare(x.shortBlock, y.shortBlock),
			cmp.Compare(x.gap, y.gap), cmp.Compare(x.offset, y.offset),
			cmp.Compare(a.long.start, b.long.start), cmp.Compare(b.long.end, a.long.end))
	})

	var previous nearAlignment

	end := 0

	kept := pairs[:0]
	for _, pair := range pairs {
		if alignment := pair.alignment(); alignment != previous || pair.long.end > end {
			previous, end = alignment, pair.long.end
			kept = append(kept, pair)
		}
	}

	return kept
}

type nearFindingKey struct {
	form                  *cloneForm
	shortOwner, longOwner string
}

func (s *nearSearch) findings(ctx context.Context) ([]analysis.Finding, error) {
	const maxFindings = 10_000

	groups := make(map[nearFindingKey][]nearPair)

	var order []nearFindingKey

	for _, pair := range maximalNearPairs(s.pairs) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		key := nearFindingKey{pair.form, s.owners[pair.short.block], s.owners[pair.long.block]}
		if len(groups[key]) == 0 {
			if len(order) == maxFindings {
				return nil, errors.New("near-repetition finding budget exceeded")
			}

			order = append(order, key)
		}

		groups[key] = append(groups[key], pair)
	}

	findings := make([]analysis.Finding, 0, len(order))
	for _, key := range order {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		findings = append(findings, s.finding(key, groups[key]))
	}

	return findings, nil
}

func (s *nearSearch) finding(key nearFindingKey, pairs []nearPair) analysis.Finding {
	const maxShownPairs = 16

	blocks := s.index.Blocks
	first := pairs[0]
	location := cloneRange(blocks[first.long.block], first.long.start, first.long.end)
	finding := analysis.Finding{
		Subject:    "typed-sequence:" + analysis.Fingerprint("near-clone-class-v1", key.form.canonical),
		Identity:   analysis.Fingerprint(key.shortOwner, key.longOwner),
		Location:   &location,
		Category:   analysis.Candidate,
		Confidence: analysis.Direct,
		Message:    "Independent functions contain the same typed statement sequence with one additional call.",
		Hypothesis: "Check whether the common statements have the same reason to change and whether the additional call changes the contract.",
		Metrics:    map[string]float64{"statements": float64(first.short.end - first.short.start), "pairs": float64(len(pairs))},
		Comparison: nearPairComparison(pairs),
	}

	for ordinal, pair := range pairs[:min(len(pairs), maxShownPairs)] {
		short, long := blocks[pair.short.block], blocks[pair.long.block]
		shortRange := cloneRange(short, pair.short.start, pair.short.end)
		longRange := cloneRange(long, pair.long.start, pair.long.end)
		gap := cloneRange(long, pair.gap, pair.gap+1)
		order := ordinal + 1
		finding.Evidence = append(finding.Evidence,
			analysis.Evidence{Kind: "short-sequence", Subject: short.Owner, Order: order, Location: &shortRange, Certainty: analysis.Direct},
			analysis.Evidence{Kind: "long-sequence", Subject: long.Owner, Order: order, Location: &longRange, Certainty: analysis.Direct},
			analysis.Evidence{Kind: "inserted-call", Subject: long.Owner, Order: order, Target: pair.target, Location: &gap, Certainty: analysis.Direct})

		finding.Related = append(finding.Related, shortRange, gap)
		if longRange != location {
			finding.Related = append(finding.Related, longRange)
		}
	}

	return finding
}

func nearPairComparison(pairs []nearPair) *analysis.Comparison {
	comparison := &analysis.Comparison{Version: analysis.ComparisonVersion}
	if len(pairs) > maxComparisonKeys {
		return comparison
	}

	counts := make(map[string]int)
	comparison.Complete = true

	comparison.Keys = make([]string, 0, len(pairs))
	for _, pair := range pairs {
		counts[pair.target]++
		comparison.Keys = append(comparison.Keys, analysis.Fingerprint(pair.target, strconv.Itoa(counts[pair.target])))
	}

	return comparison
}
