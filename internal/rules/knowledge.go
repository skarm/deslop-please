package rules

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/graph"
	"github.com/skarm/deslop-please/internal/index"
)

type decisionAnchor struct {
	Kind             string         `json:"kind"`
	Target           string         `json:"target"`
	Slot             string         `json:"slot,omitempty"`
	Value            jsontext.Value `json:"value,omitempty"`
	AllowedConsumers []string       `json:"allowedConsumers,omitempty"`
}

type decisionSpec struct {
	ID               string           `json:"id"`
	Owner            string           `json:"owner"`
	Anchors          []decisionAnchor `json:"anchors"`
	AllowedConsumers []string         `json:"allowedConsumers,omitempty"`
}

type decisionOptions struct {
	Decisions []decisionSpec `json:"decisions,omitempty"`
}

type specializationOptions struct {
	GenericGroups     []string `json:"genericGroups"`
	SpecializedGroups []string `json:"specializedGroups"`
	Exemptions        []struct {
		From   string `json:"from"`
		To     string `json:"to"`
		Reason string `json:"reason"`
	} `json:"exemptions,omitempty"`
}

func (o specializationOptions) validateGroups(groups []config.Group) error {
	defined := make(map[string]struct{}, len(groups))
	for _, g := range groups {
		defined[g.ID] = struct{}{}
	}

	for _, id := range slices.Concat(o.GenericGroups, o.SpecializedGroups) {
		if _, exists := defined[id]; !exists {
			return errors.New("specialization policy references an undefined group")
		}
	}

	return nil
}

const decisionReference = "reference"

func validateKnowledgeOptions(id string, data jsontext.Value) error {
	switch id {
	case ruleDecisionLeakage:
		_, err := parseDecisions(data)
		return err
	case ruleSpecialGeneralMixture:
		_, err := parseSpecialization(data)
		return err
	}

	return nil
}

func parseDecisions(data jsontext.Value) (decisionOptions, error) {
	const (
		maxConfiguredDecisions = 128
		maxAnchorsPerDecision  = 32
	)

	var options decisionOptions
	if len(data) == 0 {
		return options, nil
	}

	if err := config.Decode(data, &options); err != nil {
		return options, err
	}

	seen := make(map[string]struct{})

	if len(options.Decisions) > maxConfiguredDecisions {
		return options, errors.New("too many configured decisions")
	}

	for _, d := range options.Decisions {
		if _, exists := seen[d.ID]; !config.ValidID(d.ID) || exists || d.Owner == "" || len(d.Anchors) == 0 || len(d.Anchors) > maxAnchorsPerDecision {
			return options, fmt.Errorf("each decision needs a unique ID, one owner selector and 1–%d anchors", maxAnchorsPerDecision)
		}

		seen[d.ID] = struct{}{}

		selectors := append([]string{d.Owner}, d.AllowedConsumers...)
		for _, a := range d.Anchors {
			selectors = append(selectors, a.AllowedConsumers...)
			if err := validateDecisionAnchor(a); err != nil {
				return options, err
			}
		}

		for _, selector := range selectors {
			if _, err := config.CompilePattern(selector); err != nil {
				return options, errors.New("invalid decision owner or consumer selector")
			}
		}
	}

	return options, nil
}

func validateDecisionAnchor(a decisionAnchor) error {
	const (
		maxAnchorTargetBytes    = 512
		maxAnchorValueJSONBytes = 256
		maxLiteralSlot          = 255
	)
	if a.Target == "" || len(a.Target) > maxAnchorTargetBytes ||
		!slices.Contains([]string{decisionReference, index.DecisionPredicate, index.DecisionLiteralSlot, index.DecisionTag}, a.Kind) {
		return errors.New("decision anchors require a target symbol and a supported kind")
	}

	if len(a.Value) > 0 && (len(a.Value) > maxAnchorValueJSONBytes || a.Kind == decisionReference ||
		a.Value.Kind() != jsontext.KindString && (a.Value.Kind() != jsontext.KindNumber || a.Kind == index.DecisionTag)) {
		return fmt.Errorf("decision values require strings or numbers up to %d bytes, with string values for tags", maxAnchorValueJSONBytes)
	}

	switch a.Kind {
	case index.DecisionLiteralSlot:
		n, err := strconv.Atoi(a.Slot)
		if err != nil || n < 0 || n > maxLiteralSlot || strconv.Itoa(n) != a.Slot {
			return fmt.Errorf("literal-slot anchor requires a decimal slot from 0 to %d", maxLiteralSlot)
		}
	case index.DecisionTag:
		if a.Slot == "" {
			return errors.New("tag anchor requires a tag key in slot")
		}
	case index.DecisionPredicate:
		if a.Slot != "" && !slices.Contains([]string{"==", "!=", "<", "<=", ">", ">="}, a.Slot) {
			return errors.New("predicate anchor has an invalid comparison operator")
		}
	case decisionReference:
		if a.Slot != "" {
			return errors.New("reference anchor does not accept a slot")
		}
	}

	return nil
}

func parseSpecialization(data jsontext.Value) (specializationOptions, error) {
	var result specializationOptions
	if len(data) == 0 {
		return result, nil
	}

	if err := config.Decode(data, &result); err != nil {
		return result, err
	}

	seen := make(map[string]struct{})
	for _, id := range slices.Concat(result.GenericGroups, result.SpecializedGroups) {
		if _, exists := seen[id]; !config.ValidID(id) || exists {
			return result, errors.New("specialization groups must be unique and disjoint")
		}

		seen[id] = struct{}{}
	}

	if len(result.GenericGroups) == 0 || len(result.SpecializedGroups) == 0 {
		return result, errors.New("specialization policy requires generic and specialized groups")
	}

	for _, exception := range result.Exemptions {
		if !slices.Contains(result.GenericGroups, exception.From) || !slices.Contains(result.SpecializedGroups, exception.To) || strings.TrimSpace(exception.Reason) == "" {
			return result, errors.New("specialization exemption needs a generic source, specialized target and reason")
		}
	}

	return result, nil
}

type decisionMatch struct {
	index.DecisionSite
	Actor   string
	Allowed bool
}

// decisionOwnerCount counts matched packages and structural owners outside
// those packages. A type owns its methods, and a function owns its closures.
func decisionOwnerCount(i *index.Index, ids []string, selector config.Pattern) int {
	packages := make(map[string]bool)
	symbols := make(map[string]string)

	for _, id := range ids {
		s := i.Symbols[id]
		if !productionSymbol(s) {
			continue
		}

		if _, checked := packages[s.Package]; !checked {
			packages[s.Package] = selector.Match(s.Package)
		}

		if s.Kind != index.SymbolLocal && s.Kind != index.SymbolField && s.Kind != index.SymbolInterfaceMethod && selector.Match(id) {
			symbols[topLevelOwner(i, s)] = s.Package
		}
	}

	count := 0

	for _, matched := range packages {
		if matched {
			count++
		}
	}

	for _, pkg := range symbols {
		if !packages[pkg] {
			count++
		}
	}

	return count
}

func decisionScopeMatches(i *index.Index, s index.Symbol, patterns []config.Pattern) bool {
	for _, pattern := range patterns {
		if pattern.Match(s.Package) {
			return true
		}

		for at := s; at.ID != ""; at = i.Symbols[at.Owner] {
			if pattern.Match(at.ID) {
				return true
			}
		}
	}

	return false
}

func decisionMatches(ctx context.Context, i *index.Index, options decisionOptions) (map[string][]decisionMatch, error) {
	if len(options.Decisions) == 0 {
		return nil, nil
	}

	anchors, err := compileDecisionAnchors(ctx, i, options)
	if err != nil {
		return nil, err
	}

	matcher := decisionMatcher{
		index: i, anchors: anchors, result: make(map[string][]decisionMatch),
		permissions: make(map[decisionPosition]bool),
	}
	for n, site := range i.Decisions {
		if n%cancelCheckInterval == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}

		if err := matcher.add(site); err != nil {
			return nil, err
		}
	}

	if err := matcher.addReferences(ctx); err != nil {
		return nil, err
	}

	return matcher.result, nil
}

// addReferences counts one observation for a source position. The index
// can attribute the same expression to multiple declarations in its graph.
func (m *decisionMatcher) addReferences(ctx context.Context) error {
	var (
		where analysis.Location
		sites []index.DecisionSite
	)

	byTarget := make(map[[2]string]int)
	flush := func() error {
		for _, site := range sites {
			if err := m.add(site); err != nil {
				return err
			}
		}

		sites = sites[:0]

		clear(byTarget)

		return nil
	}

	for n, r := range m.index.References {
		if n%cancelCheckInterval == 0 && ctx.Err() != nil {
			return ctx.Err()
		}

		if r.Generated || r.Test || r.Certainty != analysis.Direct || len(m.anchors[[2]string{decisionReference, r.Target}]) == 0 {
			continue
		}

		source := m.index.Symbols[r.Source]
		if !productionSymbol(source) {
			continue
		}

		if where != r.Location {
			if err := flush(); err != nil {
				return err
			}

			where = r.Location
		}

		key := [2]string{source.Package, r.Target}
		if at, matched := byTarget[key]; matched {
			if sites[at].Owner != r.Source {
				if file := m.index.SourceFileSymbol(source.Package, where.Path); file.ID != "" {
					sites[at].Owner = file.ID
				}
			}

			continue
		}

		byTarget[key] = len(sites)
		sites = append(sites, index.DecisionSite{Kind: decisionReference, Owner: r.Source, Target: r.Target, Location: where})
	}

	return flush()
}

type compiledDecisionAnchor struct {
	id        string
	spec      decisionAnchor
	value     decisionValue
	consumers []config.Pattern
}

func compileDecisionAnchors(ctx context.Context, i *index.Index, options decisionOptions) (map[[2]string][]compiledDecisionAnchor, error) {
	anchors := make(map[[2]string][]compiledDecisionAnchor)
	ids := slices.Sorted(maps.Keys(i.Symbols))
	compile := func(values []string) []config.Pattern {
		list := make([]config.Pattern, 0, len(values))
		for _, value := range values {
			p, _ := config.CompilePattern(value)
			list = append(list, p)
		}

		return list
	}

	for _, d := range options.Decisions {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		owner, _ := config.CompilePattern(d.Owner)
		switch decisionOwnerCount(i, ids, owner) {
		case 0:
			return nil, fmt.Errorf("decision %s owner selector is unresolved in this build", d.ID)
		case 1:
		default:
			return nil, fmt.Errorf("decision %s owner selector matches multiple owners in this build", d.ID)
		}

		common := compile(append([]string{d.Owner}, d.AllowedConsumers...))
		for _, spec := range d.Anchors {
			target, ok := i.Symbols[i.CanonicalSymbolID(spec.Target)]
			if !ok {
				return nil, fmt.Errorf("decision %s anchor target is unresolved in this build", d.ID)
			}

			if spec.Kind == index.DecisionPredicate && target.Kind != index.SymbolField || spec.Kind == index.DecisionTag && target.Kind != index.SymbolField ||
				spec.Kind == index.DecisionLiteralSlot && target.Kind != index.SymbolFunc && target.Kind != index.SymbolMethod {
				return nil, fmt.Errorf("decision %s anchor target is incompatible with the anchor kind", d.ID)
			}

			if err := validateResolvedLiteralSlot(d.ID, spec, target); err != nil {
				return nil, err
			}

			value, err := compileDecisionValue(spec.Value)
			if err != nil {
				return nil, err
			}

			key := [2]string{spec.Kind, target.ID}
			anchors[key] = append(anchors[key], compiledDecisionAnchor{d.ID, spec, value, slices.Concat(common, compile(spec.AllowedConsumers))})
		}
	}

	return anchors, nil
}

func validateResolvedLiteralSlot(decision string, spec decisionAnchor, target index.Symbol) error {
	if spec.Kind == index.DecisionLiteralSlot {
		function, ok := target.Object.(*types.Func)

		slot, _ := strconv.Atoi(spec.Slot)
		if !ok || slot >= function.Signature().Params().Len() {
			return fmt.Errorf("decision %s literal slot is outside the resolved signature", decision)
		}
	}

	return nil
}

type decisionValue struct {
	digest      string
	numeric     *[types.Complex128 + 1]string
	defaultKind types.BasicKind
}

func (v decisionValue) matches(site index.DecisionSite) bool {
	if v.numeric != nil {
		kind := site.NumericContext
		if kind == types.Invalid {
			if site.NumericType != v.defaultKind {
				return false
			}

			kind = v.defaultKind
		}

		digest := v.numeric[kind]

		return digest != "" && digest == site.Digest
	}

	return v.digest == "" || v.digest == site.Digest
}

func compileDecisionValue(valueJSON jsontext.Value) (decisionValue, error) {
	switch valueJSON.Kind() {
	case jsontext.KindString:
		var value string
		if err := config.Decode(valueJSON, &value); err != nil {
			return decisionValue{}, err
		}

		return decisionValue{digest: index.LiteralDigest(value)}, nil
	case jsontext.KindNumber:
		number := string(valueJSON)

		kind := token.INT
		if strings.ContainsAny(number, ".eE") {
			kind = token.FLOAT
		}

		value := constant.MakeFromLiteral(number, kind, 0)
		if value.Kind() == constant.Unknown {
			return decisionValue{}, errors.New("cannot resolve configured numeric decision value")
		}

		defaultKind := types.Int
		if value.Kind() == constant.Float {
			defaultKind = types.Float64
		}

		return decisionValue{numeric: numericDecisionDigests(value), defaultKind: defaultKind}, nil
	default:
		return decisionValue{}, nil
	}
}

func numericDecisionDigests(value constant.Value) *[types.Complex128 + 1]string {
	digests := new([types.Complex128 + 1]string)
	// All supported integer contexts fit within these bounds. In particular,
	// do not construct an oversized integer from a large JSON exponent.
	if constant.Compare(value, token.GEQ, constant.MakeInt64(math.MinInt64)) &&
		constant.Compare(value, token.LEQ, constant.MakeUint64(math.MaxUint64)) {
		integer := index.ConstantDigest(constant.ToInt(value))
		for kind := types.Int; kind <= types.Uintptr; kind++ {
			digests[kind] = integer
		}
	}

	f32, _ := constant.Float32Val(value)
	f64, _ := constant.Float64Val(value)
	rounded32, rounded64 := constant.MakeFloat64(float64(f32)), constant.MakeFloat64(f64)
	digests[types.Float32], digests[types.Float64] = index.ConstantDigest(rounded32), index.ConstantDigest(rounded64)
	digests[types.Complex64] = index.ConstantDigest(constant.ToComplex(rounded32))
	digests[types.Complex128] = index.ConstantDigest(constant.ToComplex(rounded64))

	return digests
}

type decisionMatcher struct {
	index       *index.Index
	anchors     map[[2]string][]compiledDecisionAnchor
	result      map[string][]decisionMatch
	permissions map[decisionPosition]bool
	work        int
}

type decisionPosition struct {
	decision string
	owner    string
	location analysis.Location
}

func (m *decisionMatcher) add(site index.DecisionSite) error {
	const maxAnchorMatchAttempts = 2_000_000

	sym := m.index.Symbols[site.Owner]
	if !productionSymbol(sym) {
		return nil
	}

	for _, a := range m.anchors[[2]string{site.Kind, site.Target}] {
		m.work++
		if m.work > maxAnchorMatchAttempts {
			return errors.New("configured decision matching budget exceeded")
		}

		if a.spec.Slot != "" && a.spec.Slot != site.Slot || !a.value.matches(site) {
			continue
		}

		position := decisionPosition{a.id, site.Owner, site.Location}
		allowed := decisionScopeMatches(m.index, sym, a.consumers)

		if previous, matched := m.permissions[position]; matched {
			if previous != allowed {
				return fmt.Errorf("decision %s has overlapping anchors with different permissions", a.id)
			}

			continue
		}

		m.permissions[position] = allowed
		m.result[a.id] = append(m.result[a.id], decisionMatch{DecisionSite: site, Actor: topLevelOwner(m.index, sym), Allowed: allowed})
	}

	return nil
}

func decisionLeakage(ctx context.Context, i *index.Index, data jsontext.Value) ([]analysis.Finding, []analysis.Item, bool, error) {
	const decisionEvidenceLimit = 32

	options, err := parseDecisions(data)
	if err != nil {
		return nil, nil, false, err
	}

	if len(options.Decisions) == 0 {
		inventory, err := repeatedPredicates(ctx, i)
		return nil, inventory, false, err
	}

	group, err := decisionMatches(ctx, i, options)
	if err != nil {
		return nil, nil, false, err
	}

	var (
		findings  []analysis.Finding
		inventory []analysis.Item
	)

	for _, id := range slices.Sorted(maps.Keys(group)) {
		matches := group[id]
		slices.SortStableFunc(matches, func(a, b decisionMatch) int {
			return cmp.Or(cmp.Compare(a.Owner, b.Owner), cmp.Compare(a.Location.Path, b.Location.Path), cmp.Compare(a.Location.Line, b.Location.Line), cmp.Compare(a.Location.Column, b.Location.Column))
		})

		owners := map[string]struct{}{}
		outside := map[string]struct{}{}

		var (
			evidence  []analysis.Evidence
			first     *analysis.Location
			violation analysis.Evidence
		)

		for _, match := range matches {
			owners[match.Actor] = struct{}{}

			proof := decisionEvidence(id, match)
			if !match.Allowed {
				outside[match.Actor] = struct{}{}
				if first == nil {
					first = &match.Location
					violation = proof
				}
			}

			if len(evidence) < decisionEvidenceLimit {
				evidence = append(evidence, proof)
			}
		}

		if first != nil && !slices.ContainsFunc(evidence, func(e analysis.Evidence) bool {
			return e.Location != nil && *e.Location == *first && e.Subject == violation.Subject && e.Kind == violation.Kind
		}) {
			evidence[len(evidence)-1] = violation
		}

		inventory = append(inventory, analysis.Item{Kind: "decision", Subject: id, Values: map[string]float64{"owners": float64(len(owners)), "observations": float64(len(matches))}, Evidence: evidence})
		if len(owners) < 2 || len(outside) == 0 {
			continue
		}

		findings = append(findings, analysis.Finding{
			Category: analysis.Candidate, Confidence: analysis.Direct, Subject: id,
			Location: first, Message: "Configured design decision is also observed outside its owner and allowed consumers.",
			Evidence: evidence, Hypothesis: "Check whether this access uses a stable abstraction or duplicates knowledge about the decision.",
			Comparison: &analysis.Comparison{Version: analysis.ComparisonVersion, Complete: true, Keys: slices.Sorted(maps.Keys(outside))},
		})
	}

	return findings, inventory, false, nil
}

func decisionEvidence(id string, match decisionMatch) analysis.Evidence {
	reason := "allowed owner"
	if !match.Allowed {
		reason = "outside the configured consumer scope"
	}

	if match.Kind == index.DecisionLiteralSlot {
		reason += " at argument slot " + match.Slot
	}

	return analysis.Evidence{
		Kind: match.Kind, Subject: match.Owner, Target: match.Target, Scope: id,
		Location: &match.Location, Certainty: analysis.Direct, Reason: reason,
	}
}

func repeatedPredicates(ctx context.Context, i *index.Index) ([]analysis.Item, error) {
	const predicateEvidenceLimit = 32

	type predicate struct{ field, op, digest string }

	groups := make(map[predicate][]index.DecisionSite)

	for n, site := range i.Decisions {
		if n%cancelCheckInterval == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}

		if site.Kind == index.DecisionPredicate && productionSymbol(i.Symbols[site.Owner]) {
			key := predicate{site.Target, site.Slot, site.Digest}
			groups[key] = append(groups[key], site)
		}
	}

	keys := slices.SortedFunc(maps.Keys(groups), func(a, b predicate) int {
		return cmp.Or(cmp.Compare(a.field, b.field), cmp.Compare(a.op, b.op), cmp.Compare(a.digest, b.digest))
	})

	var items []analysis.Item

	for _, key := range keys {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		byOwner := make(map[string]struct{})

		var evidence []analysis.Evidence

		for _, site := range groups[key] {
			owner := topLevelOwner(i, i.Symbols[site.Owner])
			if _, exists := byOwner[owner]; exists {
				continue
			}

			byOwner[owner] = struct{}{}

			if len(evidence) < predicateEvidenceLimit {
				evidence = append(evidence, analysis.Evidence{
					Kind: "predicate", Subject: site.Owner, Target: key.field,
					Location: &site.Location, Certainty: analysis.Direct, Reason: "Comparison operator " + key.op,
				})
			}
		}

		if len(byOwner) >= 2 {
			items = append(items, analysis.Item{
				Kind: "repeated-predicate", Subject: key.field, Package: i.Symbols[key.field].Package,
				Location: evidence[0].Location, Evidence: evidence, Values: map[string]float64{"owners": float64(len(byOwner))},
				Detail: "Repeated typed comparisons. Their relationship to a common design decision needs review.",
			})
		}
	}

	return items, nil
}

func specialization(ctx context.Context, s Snapshot, cfg config.Config, data jsontext.Value) ([]analysis.Finding, bool, error) {
	options, err := parseSpecialization(data)
	if err != nil || len(options.GenericGroups) == 0 {
		return nil, true, err
	}

	if err := options.validateGroups(cfg.Groups); err != nil {
		return nil, false, err
	}

	exempt := make(map[[2]string]struct{})
	for _, e := range options.Exemptions {
		exempt[[2]string{e.From, e.To}] = struct{}{}
	}

	byPackage := make(map[string]string)
	groupOf := func(pkg string) (string, error) {
		if group, matched := byPackage[pkg]; matched {
			return group, nil
		}

		group, err := matchGroup(pkg, cfg.Groups)
		byPackage[pkg] = group

		return group, err
	}

	observed := make(map[specializationPair][]analysis.Evidence)
	violates := func(p specializationPair) (bool, error) {
		from, err := groupOf(p.from)
		if err != nil {
			return false, err
		}

		if !slices.Contains(options.GenericGroups, from) {
			return false, nil
		}

		to, err := groupOf(p.to)

		_, isExempt := exempt[[2]string{from, to}]

		return slices.Contains(options.SpecializedGroups, to) && !isExempt, err
	}

	if err := observeSpecializedImports(ctx, s.Graphs.Packages, violates, observed); err != nil {
		return nil, false, err
	}

	if s.Index != nil {
		if err := observeSpecializedReferences(ctx, s.Index, violates, observed); err != nil {
			return nil, false, err
		}
	}

	var findings []analysis.Finding

	for _, p := range slices.SortedFunc(maps.Keys(observed), func(a, b specializationPair) int {
		return cmp.Or(cmp.Compare(a.from, b.from), cmp.Compare(a.to, b.to))
	}) {
		evidence := observed[p]

		var position *analysis.Location

		for _, proof := range evidence {
			if proof.Location != nil {
				position = proof.Location
				break
			}
		}

		findings = append(findings, analysis.Finding{
			Subject: p.from, Identity: p.to, Package: p.from, Location: position,
			Category: analysis.Fact, Confidence: analysis.Direct, Message: "A configured general-purpose group uses a specialized group.",
			Evidence: evidence, Comparison: &analysis.Comparison{Version: analysis.ComparisonVersion, Complete: true, Keys: []string{p.from + " → " + p.to}},
		})
	}

	return findings, false, nil
}

type specializationPair struct{ from, to string }

const specializationEvidenceLimit = 32

func observeSpecializedImports(ctx context.Context, packages *graph.Graph, violates func(specializationPair) (bool, error), observed map[specializationPair][]analysis.Evidence) error {
	for _, edge := range packages.Edges() {
		if err := ctx.Err(); err != nil {
			return err
		}

		source, _ := packages.Node(edge.From)
		if source.External || source.ContextOnly || !packageImport(edge) {
			continue
		}

		p := specializationPair{edge.From, edge.To}

		illegal, err := violates(p)
		if err != nil {
			return err
		}

		if !illegal {
			continue
		}

		evidence := observed[p]
		if len(edge.Sites) == 0 && len(evidence) < specializationEvidenceLimit {
			evidence = append(evidence, analysis.Evidence{Kind: "import", Subject: p.from, Target: p.to, Certainty: analysis.Direct})
		}

		for _, site := range edge.Sites[:min(len(edge.Sites), specializationEvidenceLimit-len(evidence))] {
			evidence = append(evidence, analysis.Evidence{
				Kind: "import", Subject: p.from, Target: p.to,
				Location: &analysis.Location{Path: site.Path, Line: site.Line, Column: site.Column}, Certainty: analysis.Direct,
			})
		}

		observed[p] = evidence
	}

	return nil
}

func observeSpecializedReferences(ctx context.Context, i *index.Index, violates func(specializationPair) (bool, error), observed map[specializationPair][]analysis.Evidence) error {
	for n, ref := range i.References {
		if n%cancelCheckInterval == 0 && ctx.Err() != nil {
			return ctx.Err()
		}

		if ref.Test || ref.Generated || ref.Certainty != analysis.Direct ||
			(ref.Kind != index.RefCall && ref.Kind != index.RefTypeUse && ref.Kind != index.RefEmbed) {
			continue
		}

		source, target := i.Symbols[ref.Source], i.Symbols[ref.Target]
		if !productionSymbol(source) || target.Package == "" || source.Package == target.Package {
			continue
		}

		p := specializationPair{source.Package, target.Package}

		illegal, err := violates(p)
		if err != nil {
			return err
		}

		if illegal && len(observed[p]) < specializationEvidenceLimit {
			observed[p] = append(observed[p], analysis.Evidence{
				Kind: ref.Kind, Subject: source.ID,
				Target: target.ID, Location: &ref.Location, Certainty: analysis.Direct,
			})
		}
	}

	return nil
}
