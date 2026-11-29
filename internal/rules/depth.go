package rules

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"go/types"
	"maps"
	"slices"
	"strconv"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/index"
)

type passThroughOptions struct {
	MinDelegates int     `json:"minDelegates"`
	MinFraction  float64 `json:"minFraction"`
}

type shallowOptions struct {
	Profile            string `json:"profile"`
	AccessorCandidates bool   `json:"accessorCandidates"`
}

type interfaceBloatOptions struct {
	MinMethods      int     `json:"minMethods"`
	MinConsumers    int     `json:"minConsumers"`
	MaxUsedFraction float64 `json:"maxUsedFraction"`
}

func validateDepthOptions(id string, data jsontext.Value) error {
	_, err := readDepthOptions(id, data)
	return err
}

func readDepthOptions(id string, data jsontext.Value) (any, error) {
	decode := func(out any) error {
		if len(data) == 0 {
			return nil
		}

		return config.Decode(data, out)
	}

	switch id {
	case rulePassThrough:
		const maxDelegateThreshold = 10_000

		value := passThroughOptions{MinDelegates: 3, MinFraction: 0.6}
		if err := decode(&value); err != nil {
			return nil, err
		}

		if value.MinDelegates < 2 || value.MinDelegates > maxDelegateThreshold || value.MinFraction <= 0 || value.MinFraction > 1 {
			return nil, fmt.Errorf("pass-through requires minDelegates 2 through %d and minFraction above 0 through 1", maxDelegateThreshold)
		}

		return value, nil
	case ruleShallowModule:
		value := shallowOptions{Profile: profileGo}
		if err := decode(&value); err != nil {
			return nil, err
		}

		if value.Profile != profileGo && value.Profile != profileUpstream {
			return nil, errors.New("shallow-module profile must be go or upstream")
		}

		return value, nil
	case ruleInterfaceBloat:
		const (
			maxMethodThreshold   = 10_000
			maxConsumerThreshold = 10_000
		)

		value := interfaceBloatOptions{MinMethods: 6, MinConsumers: 2, MaxUsedFraction: 0.5}
		if err := decode(&value); err != nil {
			return nil, err
		}

		if value.MinMethods < 1 || value.MinMethods > maxMethodThreshold || value.MinConsumers < 2 || value.MinConsumers > maxConsumerThreshold ||
			value.MaxUsedFraction <= 0 || value.MaxUsedFraction > 1 {
			return nil, errors.New("interface-bloat requires valid method and consumer thresholds and maxUsedFraction above 0 through 1")
		}

		return value, nil
	default:
		return nil, errors.New("unknown depth rule")
	}
}

func depth(ctx context.Context, id string, i *index.Index, options jsontext.Value) ([]analysis.Finding, []analysis.Item, error) {
	opt, err := readDepthOptions(id, options)
	if err != nil {
		return nil, nil, err
	}

	switch opt := opt.(type) {
	case passThroughOptions:
		return delegates(ctx, i, opt)
	case shallowOptions:
		return shallowModules(ctx, i, opt)
	case interfaceBloatOptions:
		return observedInterfaces(ctx, i, opt)
	default:
		return nil, nil, errors.New("unknown depth rule")
	}
}

func observedCalls(ctx context.Context, i *index.Index) (map[string][]index.Reference, error) {
	calls := make(map[string][]index.Reference)

	for n, ref := range i.References {
		if n%cancelCheckInterval == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}

		if ref.Kind == index.RefCall && ref.Certainty == analysis.Direct && !ref.Test && !ref.Generated &&
			ref.Source != ref.Target && productionSymbol(i.Symbols[ref.Source]) && productionSymbol(i.Symbols[ref.Target]) {
			calls[ref.Target] = append(calls[ref.Target], ref)
		}
	}

	return calls, nil
}

const (
	maxDepthEvidence  = 32
	metricCallerSites = "callerSites"
)

type delegateSet struct {
	total    int
	facts    []analysis.Evidence
	observed []string
}

func delegates(ctx context.Context, i *index.Index, opt passThroughOptions) ([]analysis.Finding, []analysis.Item, error) {
	calls, err := observedCalls(ctx, i)
	if err != nil {
		return nil, nil, err
	}

	terminals, err := forwardingTerminals(ctx, i)
	if err != nil {
		return nil, nil, err
	}

	byOwner, items, err := collectDelegates(ctx, i, calls, terminals)
	if err != nil {
		return nil, nil, err
	}

	var findings []analysis.Finding

	for _, owner := range slices.Sorted(maps.Keys(byOwner)) {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}

		group := byOwner[owner]
		count := len(group.observed)

		fraction := float64(count) / float64(group.total)
		if count >= opt.MinDelegates && fraction >= opt.MinFraction {
			evidence := slices.Clone(group.facts[:min(count, maxDepthEvidence/2)])

			var keys []string
			for _, id := range group.observed {
				keys = append(keys, id)
				if len(evidence) < maxDepthEvidence {
					evidence = append(evidence, callerEvidence(calls[id][0]))
				}
			}

			first := i.Symbols[group.observed[0]]
			findings = append(findings, analysis.Finding{
				Category: analysis.Candidate, Confidence: analysis.Direct,
				Subject: owner, Identity: "owner", Package: first.Package, Location: &first.Location,
				Message:  "Several operations of this owner directly delegate and have observed callers.",
				Evidence: evidence, Metrics: map[string]float64{"delegates": float64(count), "functions": float64(group.total), "fraction": fraction},
				Hypothesis: "Review the contract these operations offer clients in the common cases.",
				Comparison: &analysis.Comparison{Version: analysis.ComparisonVersion, Keys: keys, Complete: i.Complete},
			})

			continue
		}

		for n, id := range group.observed {
			symbol := i.Symbols[id]
			evidence := []analysis.Evidence{group.facts[n]}

			var keys []string

			bySource := make(map[string]int)
			for _, call := range calls[id] {
				bySource[call.Source]++

				keys = append(keys, analysis.Fingerprint(call.Source, strconv.Itoa(bySource[call.Source])))
				if len(evidence) < maxDepthEvidence {
					evidence = append(evidence, callerEvidence(call))
				}
			}

			findings = append(findings, analysis.Finding{
				Category: analysis.Candidate, Confidence: analysis.Direct,
				Subject: id, Package: symbol.Package, Location: &symbol.Location, Identity: group.facts[n].Target,
				Message: "An observed caller uses a function that directly forwards its parameters.",
				Metrics: map[string]float64{metricCallerSites: float64(len(calls[id]))}, Evidence: evidence,
				Hypothesis: "Review the contract this wrapper offers callers, including compatibility and receiver ownership.",
				Comparison: &analysis.Comparison{Version: analysis.ComparisonVersion, Keys: keys, Complete: i.Complete},
			})
		}
	}

	return findings, items, nil
}

func collectDelegates(ctx context.Context, i *index.Index, calls map[string][]index.Reference, terminals map[string]string) (map[string]*delegateSet, []analysis.Item, error) {
	byOwner := make(map[string]*delegateSet)

	var items []analysis.Item

	for _, id := range slices.Sorted(maps.Keys(i.Functions)) {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}

		f, symbol := i.Functions[id], i.Symbols[id]
		if f.Body == nil || !productionSymbol(symbol) || (symbol.Kind != index.SymbolFunc && symbol.Kind != index.SymbolMethod) {
			continue
		}

		owner := symbol.Package
		if symbol.Owner != "" {
			owner = symbol.Owner
		}

		group := byOwner[owner]
		if group == nil {
			group = new(delegateSet)
			byOwner[owner] = group
		}

		group.total++

		if f.ForwardTo == "" {
			continue
		}

		fact := analysis.Evidence{
			Kind: "direct-forwarding", Subject: id, Target: f.ForwardTo,
			Certainty: f.ForwardCertainty, Location: &symbol.Location,
		}
		detail := "The function forwards its parameters to one resolved call."

		if f.ForwardCertainty == analysis.Inferred {
			fact.Kind = "forwarding-to-interface-contract"
			detail = "The static interface contract is resolved. Its implementation varies."
		} else if terminals[id] == "" {
			detail = "The directly resolved forwarding path is cyclic."
		}

		items = append(items, analysis.Item{
			Kind: "forwarding", Subject: id, Package: symbol.Package, Location: &symbol.Location,
			Evidence: []analysis.Evidence{fact}, Detail: detail,
		})
		if f.ForwardCertainty == analysis.Direct && terminals[id] != "" && len(calls[id]) != 0 {
			group.facts = append(group.facts, fact)
			group.observed = append(group.observed, id)
		}
	}

	return byOwner, items, nil
}

func callerEvidence(ref index.Reference) analysis.Evidence {
	return analysis.Evidence{Kind: "caller", Subject: ref.Source, Target: ref.Target, Location: &ref.Location, Certainty: analysis.Direct}
}

// forwardingTerminals resolves finite direct delegation paths without recursion.
// An empty terminal identifies chains trapped in a direct delegation cycle.
func forwardingTerminals(ctx context.Context, i *index.Index) (map[string]string, error) {
	terminals := make(map[string]string)

	for id, fn := range i.Functions {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		if fn.ForwardTo == "" || fn.ForwardCertainty != analysis.Direct {
			continue
		}

		var path []string

		visiting := make(map[string]struct{})
		terminal := id

		for {
			if len(path)%cancelCheckInterval == 0 && ctx.Err() != nil {
				return nil, ctx.Err()
			}

			if known, found := terminals[terminal]; found {
				terminal = known
				break
			}

			if _, exists := visiting[terminal]; exists {
				terminal = ""
				break
			}

			if next := i.Functions[terminal]; next.ForwardTo != "" && next.ForwardCertainty == analysis.Direct {
				path = append(path, terminal)
				visiting[terminal] = struct{}{}
				terminal = next.ForwardTo
			} else {
				break
			}
		}

		for _, from := range path {
			terminals[from] = terminal
		}
	}

	return terminals, nil
}

func observedInterfaces(ctx context.Context, i *index.Index, opt interfaceBloatOptions) ([]analysis.Finding, []analysis.Item, error) {
	uses, err := observedInterfaceUses(ctx, i)
	if err != nil {
		return nil, nil, err
	}

	var (
		findings []analysis.Finding
		items    []analysis.Item
	)

	for _, id := range slices.Sorted(maps.Keys(uses)) {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}

		symbol := i.Symbols[id]
		if !productionSymbol(symbol) || symbol.Object == nil {
			continue
		}

		iface, ok := symbol.Object.Type().Underlying().(*types.Interface)
		if !ok || !iface.IsMethodSet() || iface.NumMethods() == 0 {
			continue
		}

		size := iface.NumMethods()
		consumers := uses[id]
		differentSets := make(map[string]struct{})
		narrow := 0

		var (
			proof []analysis.Evidence
			keys  []string
		)

		for _, pkg := range slices.Sorted(maps.Keys(consumers)) {
			methods := slices.Sorted(maps.Keys(consumers[pkg]))

			fraction := float64(len(methods)) / float64(size)
			if fraction <= opt.MaxUsedFraction {
				narrow++
			}

			differentSets[analysis.Fingerprint(methods...)] = struct{}{}

			var evidence []analysis.Evidence

			for _, method := range methods {
				ref := consumers[pkg][method]

				keys = append(keys, analysis.Fingerprint(pkg, method))
				if len(evidence) < maxDepthEvidence {
					evidence = append(evidence, analysis.Evidence{Kind: "interface-method-use", Subject: pkg, Target: method, Location: &ref.Location, Certainty: analysis.Direct})
				}
			}

			proof = append(proof, evidence[:min(len(evidence), maxDepthEvidence-len(proof))]...)
			items = append(items, analysis.Item{
				Kind: "interface-consumer", Subject: id, Package: pkg,
				Evidence: evidence, Values: map[string]float64{"methodSet": float64(size), "observedMethods": float64(len(methods)), "fraction": fraction},
				Detail: "Observed static selections. Calls by other consumers may be absent from the selected scope.",
			})
		}

		if size >= opt.MinMethods && len(consumers) >= opt.MinConsumers && narrow == len(consumers) && len(differentSets) >= 2 {
			findings = append(findings, analysis.Finding{
				Category: analysis.Candidate, Confidence: analysis.Direct,
				Subject: id, Package: symbol.Package, Location: &symbol.Location,
				Message:    "Observed consumer packages use different small subsets of this interface.",
				Hypothesis: "Review common contracts across the observed consumers. External consumers may use other methods.",
				Evidence:   proof, Metrics: map[string]float64{"methodSet": float64(size), "consumers": float64(len(consumers)), "distinctMethodSets": float64(len(differentSets))},
				Comparison: &analysis.Comparison{Version: analysis.ComparisonVersion, Keys: keys, Complete: false},
			})
		}
	}

	return findings, items, nil
}

func observedInterfaceUses(ctx context.Context, i *index.Index) (map[string]map[string]map[string]index.Reference, error) {
	uses := make(map[string]map[string]map[string]index.Reference)

	for n, ref := range i.References {
		if n%cancelCheckInterval == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}

		if ref.InterfaceReceiver == "" || ref.Test || ref.Generated ||
			(ref.Kind != index.RefCall && ref.Kind != index.RefMethodValue) {
			continue
		}

		consumer := i.Symbols[ref.Source].Package
		if consumer == "" {
			continue
		}

		byPackage := uses[ref.InterfaceReceiver]
		if byPackage == nil {
			byPackage = make(map[string]map[string]index.Reference)
			uses[ref.InterfaceReceiver] = byPackage
		}

		methods := byPackage[consumer]
		if methods == nil {
			methods = make(map[string]index.Reference)
			byPackage[consumer] = methods
		}

		if _, seen := methods[ref.Target]; !seen {
			methods[ref.Target] = ref
		}
	}

	return uses, nil
}

type depthCounts struct {
	surface, fields, promoted, interfaceMethods int
	statements, functions, direct, callers      int
}

func shallowModules(ctx context.Context, i *index.Index, opt shallowOptions) ([]analysis.Finding, []analysis.Item, error) {
	calls, err := observedCalls(ctx, i)
	if err != nil {
		return nil, nil, err
	}

	packages := make(map[string]depthCounts)
	owners := make(map[string]depthCounts)

	var (
		items    []analysis.Item
		findings []analysis.Finding
	)

	for _, id := range slices.Sorted(maps.Keys(i.Symbols)) {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}

		symbol := i.Symbols[id]
		if !productionSymbol(symbol) {
			continue
		}

		pkg := packages[symbol.Package]
		switch symbol.Kind {
		case index.SymbolType:
			if symbol.Owner != "" || symbol.Object == nil {
				continue
			}

			owner := owners[symbol.ID]
			methods, promoted := typeSurface(symbol.Object.Type())
			owner.interfaceMethods += methods
			pkg.interfaceMethods += methods
			owner.promoted += promoted
			pkg.promoted += promoted

			owners[symbol.ID] = owner
			if symbol.Exported {
				pkg.surface++
			}
		case index.SymbolField:
			if symbol.Exported && i.Symbols[symbol.Owner].Kind == index.SymbolType {
				owner := owners[symbol.Owner]
				owner.fields++
				owners[symbol.Owner] = owner
				pkg.fields++
			}
		case index.SymbolVar, index.SymbolConst:
			if symbol.Owner == "" && symbol.Exported {
				pkg.surface++
			}
		case index.SymbolFunc, index.SymbolMethod, index.SymbolClosure:
			f := i.Functions[id]
			pkg = pkg.withFunction(f, symbol.Exported, len(calls[id]))

			addTypeOwnedFunction(i, owners, symbol, f, len(calls[id]))

			items = appendCallableSurface(items, symbol, f, calls[id])
			if opt.AccessorCandidates {
				findings = appendObservedAccessor(findings, symbol, f.Accessors, calls[id])
			}
		}

		packages[symbol.Package] = pkg
	}

	for _, pkg := range slices.Sorted(maps.Keys(packages)) {
		items = append(items, analysis.Item{Kind: "package-depth", Subject: pkg, Package: pkg, Values: packages[pkg].metrics()})
	}

	for _, id := range slices.Sorted(maps.Keys(owners)) {
		symbol := i.Symbols[id]
		items = append(items, analysis.Item{
			Kind: "type-depth", Subject: id, Package: symbol.Package,
			Location: &symbol.Location, Values: owners[id].metrics(),
		})
	}

	if opt.Profile != profileUpstream {
		return findings, items, nil
	}

	upstream, err := upstreamShallow(ctx, i, calls)
	if err != nil {
		return nil, nil, err
	}

	return append(findings, upstream...), items, nil
}

func addTypeOwnedFunction(i *index.Index, owners map[string]depthCounts, symbol index.Symbol, f index.Function, callers int) {
	top := topLevelOwner(i, symbol)
	if owner, found := i.Symbols[top]; found && owner.Kind == index.SymbolType {
		owners[top] = owners[top].withFunction(f, symbol.Exported, callers)
	}
}

func typeSurface(typ types.Type) (declared, promoted int) {
	iface, interfaceType := typ.Underlying().(*types.Interface)
	if interfaceType && iface.IsMethodSet() {
		declared = iface.NumMethods()
	}

	if named, ok := types.Unalias(typ).(*types.Named); ok && !interfaceType {
		set := types.NewMethodSet(types.NewPointer(named))
		for method := range set.Methods() {
			if method.Obj().Exported() && len(method.Index()) > 1 {
				promoted++
			}
		}
	}

	return declared, promoted
}

func appendCallableSurface(items []analysis.Item, symbol index.Symbol, f index.Function, calls []index.Reference) []analysis.Item {
	if fn, ok := symbol.Object.(*types.Func); ok {
		values := signatureMetrics(fn.Signature(), f, len(calls))

		evidence := make([]analysis.Evidence, 0, min(len(calls), maxDepthEvidence))
		for _, ref := range calls[:min(len(calls), maxDepthEvidence)] {
			evidence = append(evidence, callerEvidence(ref))
		}

		items = append(items, analysis.Item{
			Kind: "callable-surface", Subject: symbol.ID, Package: symbol.Package,
			Location: &symbol.Location, Values: values, Evidence: evidence,
		})
	}

	return items
}

func appendObservedAccessor(findings []analysis.Finding, symbol index.Symbol, accessors []index.Accessor, calls []index.Reference) []analysis.Finding {
	if len(accessors) != 0 && len(calls) != 0 {
		bounded := accessors[:min(len(accessors), maxDepthEvidence-1)]
		evidence := make([]analysis.Evidence, 0, 1+len(bounded))

		evidence = append(evidence, callerEvidence(calls[0]))
		for _, accessor := range bounded {
			evidence = append(evidence, analysis.Evidence{
				Kind: accessor.Operation, Subject: symbol.ID, Target: accessor.Field,
				Location: &accessor.Location, Certainty: analysis.Direct,
			})
		}

		findings = append(findings, analysis.Finding{
			Category: analysis.Candidate, Confidence: analysis.Direct,
			Subject: symbol.ID, Package: symbol.Package, Location: &symbol.Location, Identity: "accessor", Evidence: evidence,
			Message:    "An observed caller uses a method that directly accesses its receiver's fields.",
			Hypothesis: "Review the contract and representation knowledge that this operation exposes.",
		})
	}

	return findings
}

func (d depthCounts) withFunction(f index.Function, exported bool, callers int) depthCounts {
	d.statements += f.Statements
	if f.Body != nil {
		d.functions++
	}

	if exported {
		d.surface++
	}

	if f.ForwardTo != "" && f.ForwardCertainty == analysis.Direct {
		d.direct++
	}

	d.callers += callers

	return d
}

func (d depthCounts) metrics() map[string]float64 {
	return map[string]float64{
		"A": float64(d.surface), "B": float64(d.statements),
		"BPerA": float64(d.statements) / float64(max(d.surface, 1)), "P": float64(d.direct) / float64(max(d.functions, 1)),
		"exportedFields": float64(d.fields), "promotedMethods": float64(d.promoted), "interfaceMethods": float64(d.interfaceMethods),
		"functionsWithBody": float64(d.functions), metricCallerSites: float64(d.callers),
	}
}

func signatureMetrics(s *types.Signature, f index.Function, callers int) map[string]float64 {
	values := map[string]float64{
		"parameters": float64(s.Params().Len()), "results": float64(s.Results().Len()),
		"constraints": float64(s.TypeParams().Len() + s.RecvTypeParams().Len()), "statements": float64(f.Statements), metricCallerSites: float64(callers),
	}
	if s.Variadic() {
		values["variadic"] = 1
	}

	if s.Recv() != nil {
		values["receiver"] = 1
	}

	for v := range s.Results().Variables() {
		t := v.Type()
		if types.Identical(t, types.Universe.Lookup("error").Type()) {
			values["errorResults"]++
		}

		if types.Identical(t, types.Typ[types.Bool]) {
			values["boolResults"]++
		}
	}

	return values
}

func upstreamShallow(ctx context.Context, i *index.Index, calls map[string][]index.Reference) ([]analysis.Finding, error) {
	total := make(map[string]int)
	working := make(map[string]struct{})

	for id, f := range i.Functions {
		symbol := i.Symbols[id]
		if !productionSymbol(symbol) || f.Body == nil || f.ForwardTo != "" || len(f.Accessors) != 0 ||
			(symbol.Kind != index.SymbolFunc && symbol.Kind != index.SymbolMethod) {
			continue
		}

		total[symbol.Package]++
		working[id] = struct{}{}
	}

	terminals, err := forwardingTerminals(ctx, i)
	if err != nil {
		return nil, err
	}

	external, err := upstreamExternalCalls(ctx, i, calls, terminals, working)
	if err != nil {
		return nil, err
	}

	typesKnown, err := upstreamTypeUses(ctx, i, working)
	if err != nil {
		return nil, err
	}

	var findings []analysis.Finding

	for _, pkg := range slices.Sorted(maps.Keys(external)) {
		if finding, ok := upstreamShallowFinding(i, pkg, total[pkg], external[pkg], typesKnown); ok {
			findings = append(findings, finding)
		}
	}

	return findings, nil
}

func upstreamShallowFinding(i *index.Index, pkg string, total int, shown map[string]index.Reference, typesKnown map[string]map[string]struct{}) (analysis.Finding, bool) {
	const upstreamWidthThreshold = 7

	hidden := total - len(shown)
	if len(shown) <= upstreamWidthThreshold || hidden > len(shown) {
		return analysis.Finding{}, false
	}

	groups := make(map[string]int)
	widest := 0

	var evidence []analysis.Evidence

	shownIDs := slices.Sorted(maps.Keys(shown))
	for _, id := range shownIDs {
		known := slices.Sorted(maps.Keys(typesKnown[id]))

		symbol := i.Symbols[id]
		if symbol.Owner != "" {
			known = []string{symbol.Owner}
		} else if len(known) == 0 {
			known = []string{id}
		}

		for _, thing := range known {
			groups[thing]++
			widest = max(widest, groups[thing])
		}

		if len(evidence) < maxDepthEvidence/2 {
			entry := callerEvidence(shown[id])
			if entry.Target != id {
				entry.Reason = "The observed call reaches this operation through the forwarding target " + entry.Target + "."
				entry.Target = id
			}

			evidence = append(evidence, entry)
		}
	}

	if len(groups) <= upstreamWidthThreshold && widest <= upstreamWidthThreshold {
		return analysis.Finding{}, false
	}

	for _, thing := range slices.Sorted(maps.Keys(groups)) {
		if groups[thing] > upstreamWidthThreshold && len(evidence) < maxDepthEvidence {
			evidence = append(evidence, analysis.Evidence{
				Kind: "shallow-list", Subject: thing,
				Certainty: analysis.Direct, Reason: strconv.Itoa(groups[thing]) + " observed functions",
			})
		}
	}

	first := i.Symbols[shownIDs[0]]

	return analysis.Finding{
		Category: analysis.Candidate, Confidence: analysis.Direct,
		Subject: pkg, Identity: "upstream", Package: pkg, Location: &first.Location,
		Message:    "This package meets the compatibility thresholds for a wide observed working interface.",
		Hypothesis: "Review the benefit and cost of the observed public operations in common use.",
		Metrics: map[string]float64{
			analysis.MetricDepthShown: float64(len(shown)), analysis.MetricDepthHidden: float64(hidden), "things": float64(len(groups)),
			analysis.MetricDepthWidest: float64(widest), analysis.MetricDepthThreshold: upstreamWidthThreshold,
		},
		Evidence: evidence, Comparison: &analysis.Comparison{Version: analysis.ComparisonVersion, Keys: shownIDs, Complete: i.Complete},
	}, true
}

func upstreamExternalCalls(ctx context.Context, i *index.Index, calls map[string][]index.Reference, terminals map[string]string, working map[string]struct{}) (map[string]map[string]index.Reference, error) {
	external := make(map[string]map[string]index.Reference)

	for _, id := range slices.Sorted(maps.Keys(calls)) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		target := id
		if terminal, wrapper := terminals[id]; wrapper {
			target = terminal
		}

		if _, exists := working[target]; !exists {
			continue
		}

		pkg := i.Symbols[target].Package
		for _, call := range calls[id] {
			if _, works := working[call.Source]; i.Symbols[call.Source].Package == pkg || !works && i.Functions[call.Source].ForwardTo != "" {
				continue
			}

			shown := external[pkg]
			if shown == nil {
				shown = make(map[string]index.Reference)
				external[pkg] = shown
			}

			if _, seen := shown[target]; !seen {
				shown[target] = call
			}
		}
	}

	return external, nil
}

func upstreamTypeUses(ctx context.Context, i *index.Index, working map[string]struct{}) (map[string]map[string]struct{}, error) {
	typesKnown := make(map[string]map[string]struct{})

	for n, ref := range i.References {
		if n%cancelCheckInterval == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}

		source, target := i.Symbols[ref.Source], i.Symbols[ref.Target]
		if _, works := working[source.ID]; works && source.Kind == index.SymbolFunc && source.Package == target.Package {
			if target.Kind != index.SymbolType {
				target = i.Symbols[target.Owner]
			}

			if target.Kind == index.SymbolType && target.Owner == "" {
				known := typesKnown[source.ID]
				if known == nil {
					known = make(map[string]struct{})
					typesKnown[source.ID] = known
				}

				known[target.ID] = struct{}{}
			}
		}
	}

	return typesKnown, nil
}
