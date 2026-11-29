package rules

import (
	"context"
	"errors"
	"go/types"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/index"
)

type typeWitness struct {
	packagePath string
	route       string
}

func apiLeaks(ctx context.Context, i *index.Index, cfg config.Config, opt apiLeakOptions, patterns []config.Pattern) ([]analysis.Finding, []analysis.Item, error) {
	if err := opt.validateGroups(cfg.Groups); err != nil {
		return nil, nil, err
	}

	indirectMethods, err := indirectAccessorMethods(ctx, i)
	if err != nil {
		return nil, nil, err
	}

	hasPolicy := len(patterns) != 0 || len(opt.ForbiddenGroups) != 0
	matchPolicy := func(path string) (string, error) {
		return forbiddenAPIPolicy(path, cfg.Groups, opt.ForbiddenGroups, patterns)
	}

	var (
		findings      []analysis.Finding
		items         []analysis.Item
		incompleteAPI bool
	)
	// The exported roots in one type session often reach the same named type.
	methodSets := make(map[types.Type]*types.MethodSet)
	traversal := apiTypeTraversal{seen: make(map[types.Type]struct{})}
	exposed := make(map[string]index.Symbol)

	for _, id := range slices.Sorted(maps.Keys(i.Symbols)) {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}

		root := i.Symbols[id]
		if !publicAPISymbol(i, root) {
			continue
		}

		recordMethod := func(method *types.Func) {
			if id := indirectMethods[method.Origin()]; id != "" && exposed[id].ID == "" {
				exposed[id] = root
			}
		}

		reachable, incomplete, err := traversal.witnesses(ctx, root, methodSets, recordMethod)
		if err != nil {
			return nil, nil, err
		}

		incompleteAPI = incompleteAPI || incomplete && (hasPolicy || opt.AccessorCandidates)

		typeFindings, typeItems, err := apiTypeResults(root, reachable, i.Complete, incomplete, matchPolicy)
		if err != nil {
			return nil, nil, err
		}

		findings = append(findings, typeFindings...)
		items = append(items, typeItems...)

		accessorFindings, accessorItems := apiAccessors(root, i.Functions[root.ID].Accessors, opt.AccessorCandidates, nil)
		findings = append(findings, accessorFindings...)
		items = append(items, accessorItems...)
	}

	for _, id := range slices.Sorted(maps.Keys(exposed)) {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}

		apiRoot := exposed[id]
		accessorFindings, accessorItems := apiAccessors(i.Symbols[id], i.Functions[id].Accessors, opt.AccessorCandidates, &apiRoot)
		findings = append(findings, accessorFindings...)
		items = append(items, accessorItems...)
	}

	if incompleteAPI {
		return findings, items, errors.New("api-leak reached the configured API traversal bound")
	}

	return findings, items, nil
}

func apiTypeResults(root index.Symbol, reachable map[string]typeWitness, complete, incomplete bool, matchPolicy func(string) (string, error)) ([]analysis.Finding, []analysis.Item, error) {
	var (
		findings []analysis.Finding
		evidence []analysis.Evidence
	)

	for _, target := range slices.Sorted(maps.Keys(reachable)) {
		hit := reachable[target]
		reason := hit.route

		entry := analysis.Evidence{
			Kind: "api-type", Subject: root.ID, Target: target,
			Location: &root.Location, Certainty: analysis.Direct, Reason: reason,
		}
		if len(evidence) < maxEncapsulationEvidence {
			evidence = append(evidence, entry)
		}

		policy, err := matchPolicy(hit.packagePath)
		if err != nil {
			return nil, nil, err
		}

		if policy == "" {
			continue
		}

		entry.Reason = reason + " (policy " + policy + ")"
		findings = append(findings, analysis.Finding{
			Category: analysis.Fact, Confidence: analysis.Direct,
			Subject: root.ID, Identity: target, Package: root.Package, Location: &root.Location,
			Message:  "An exported API exposes a type forbidden by configured policy.",
			Evidence: []analysis.Evidence{entry}, Comparison: &analysis.Comparison{
				Version: analysis.ComparisonVersion,
				Keys:    []string{analysis.Fingerprint(target, policy, reason)}, Complete: complete && !incomplete,
			},
		})
	}

	if len(reachable) == 0 && !incomplete {
		return findings, nil, nil
	}

	detail := "Types reachable through the exported contract."
	if incomplete {
		detail = "Type traversal reached its per-symbol bound. Additional types may be reachable."
	}

	return findings, []analysis.Item{{
		Kind: "api-shape", Subject: root.ID, Package: root.Package,
		Location: &root.Location, Evidence: evidence, Detail: detail, Values: map[string]float64{"externalTypes": float64(len(reachable))},
	}}, nil
}

func forbiddenAPIPolicy(path string, groups []config.Group, forbidden []string, patterns []config.Pattern) (string, error) {
	if len(forbidden) != 0 {
		group, err := matchGroup(path, groups)
		if err != nil {
			return "", err
		}

		if slices.Contains(forbidden, group) {
			return "forbiddenGroups/" + group, nil
		}
	}

	if slices.ContainsFunc(patterns, func(p config.Pattern) bool { return p.Match(path) }) {
		return "forbiddenPackages", nil
	}

	return "", nil
}

func indirectAccessorMethods(ctx context.Context, i *index.Index) (map[*types.Func]string, error) {
	methods := make(map[*types.Func]string)

	for id, fn := range i.Functions {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if len(fn.Accessors) == 0 {
			continue
		}

		s := i.Symbols[id]
		if s.Kind == index.SymbolMethod && s.Exported && productionSymbol(s) && !publicAPISymbol(i, s) {
			if method, ok := s.Object.(*types.Func); ok {
				methods[method.Origin()] = id
			}
		}
	}

	return methods, nil
}

func apiAccessors(root index.Symbol, accessors []index.Accessor, candidates bool, exposedBy *index.Symbol) ([]analysis.Finding, []analysis.Item) {
	var findings []analysis.Finding

	items := make([]analysis.Item, 0, len(accessors))
	for n, accessor := range accessors {
		proof := []analysis.Evidence{{
			Kind: accessor.Operation, Subject: root.ID, Target: accessor.Field,
			Location: &accessor.Location, Certainty: analysis.Direct,
		}}
		if exposedBy != nil {
			proof = append(proof, analysis.Evidence{
				Kind: "api-accessor-exposure", Subject: exposedBy.ID, Target: root.ID,
				Location: &exposedBy.Location, Certainty: analysis.Direct,
			})
		}

		items = append(items, analysis.Item{
			Kind: "accessor-" + accessor.Operation, Subject: root.ID, Package: root.Package,
			Location: &root.Location, Evidence: proof,
		})
		if candidates && (accessor.Operation == index.AccessorReturnMutable || accessor.Operation == index.AccessorReturnAddress) {
			findings = append(findings, analysis.Finding{
				Category: analysis.Candidate, Confidence: analysis.Direct,
				Severity: analysis.Info, Subject: root.ID, Identity: analysis.Fingerprint("accessor", accessor.Field, strconv.Itoa(n)),
				Package: root.Package, Message: "An exported method returns direct access to its receiver's field.",
				Location: &root.Location, Evidence: slices.Clone(proof),
				Hypothesis: "Review whether access to shared storage is part of the public contract.",
			})
		}
	}

	return findings, items
}

func publicAPISymbol(i *index.Index, s index.Symbol) bool {
	if !productionSymbol(s) || !s.Exported || s.Object == nil {
		return false
	}

	switch s.Kind {
	case index.SymbolFunc, index.SymbolType, index.SymbolVar, index.SymbolConst:
		return s.Owner == ""
	case index.SymbolMethod:
		return i.Symbols[s.Owner].Exported
	default:
		return false
	}
}

type apiTypeNode struct {
	of     types.Type
	parent int
	label  string
}

// apiTypeTraversal reuses bounded scratch space across the roots in one rule run.
type apiTypeTraversal struct {
	queue []apiTypeNode
	seen  map[types.Type]struct{}
}

// witnesses traverses the accessible type shape breadth-first. The
// first observation of a type is its shortest witness in the reachable shape.
func (w *apiTypeTraversal) witnesses(ctx context.Context, root index.Symbol, methodSets map[types.Type]*types.MethodSet, recordMethod func(*types.Func)) (map[string]typeWitness, bool, error) {
	const (
		maxAPIShapeNodes   = 4096
		maxAPIWitnessSteps = 64
	)

	queue := w.queue
	queue = append(queue, apiTypeNode{of: root.Object.Type(), parent: -1, label: root.ID})

	seen := w.seen
	seen[queue[0].of] = struct{}{}

	defer func() {
		clear(queue)
		clear(seen)

		w.queue = queue[:0]
	}()

	witnesses := make(map[string]typeWitness)
	incomplete := false
	remainingEmbeddedFields := maxAPIShapeNodes

	for at := 0; at < len(queue); at++ {
		if at%128 == 0 && ctx.Err() != nil {
			return nil, false, ctx.Err()
		}

		push := func(t types.Type, label string) {
			if _, exists := seen[t]; t == nil || exists {
				return
			}

			if len(queue) >= maxAPIShapeNodes {
				incomplete = true
				return
			}

			seen[t] = struct{}{}
			queue = append(queue, apiTypeNode{of: t, parent: at, label: label})
		}
		record := func(name *types.TypeName) {
			pkg := name.Pkg()
			if pkg == nil || pkg.Path() == root.Package {
				return
			}

			key := pkg.Path() + "#type:" + name.Name()
			if _, known := witnesses[key]; !known {
				route := []string{key}

				pos := at
				for pos != -1 && len(route) < maxAPIWitnessSteps-2 {
					route = append(route, queue[pos].label)
					pos = queue[pos].parent
				}

				if pos != -1 {
					route = append(route, "earlier steps omitted", root.ID)
				}

				slices.Reverse(route)
				witnesses[key] = typeWitness{packagePath: pkg.Path(), route: strings.Join(route, " → ")}
			}
		}

		walk := apiShapeWalk{ctx, root.Kind, methodSets, &remainingEmbeddedFields, push, recordMethod}
		if !walk.expand(queue, at, record) {
			incomplete = true
		}
	}

	return witnesses, incomplete, ctx.Err()
}

type apiShapeWalk struct {
	ctx                     context.Context
	rootKind                string
	methodSets              map[types.Type]*types.MethodSet
	remainingEmbeddedFields *int
	push                    func(types.Type, string)
	recordMethod            func(*types.Func)
}

func (w apiShapeWalk) expand(queue []apiTypeNode, at int, record func(*types.TypeName)) bool {
	current := queue[at]
	push := w.push
	params := func(list *types.TypeParamList) {
		for param := range list.TypeParams() {
			push(param.Constraint(), "constraint "+param.Obj().Name())
		}
	}
	arguments := func(list *types.TypeList) {
		for n := range list.Len() {
			push(list.At(n), "type argument "+strconv.Itoa(n+1))
		}
	}

	tuple := func(t *types.Tuple, label string) {
		for n := range t.Len() {
			push(t.At(n).Type(), label+" "+strconv.Itoa(n+1))
		}
	}
	switch t := current.of.(type) {
	case *types.Alias:
		record(t.Obj())
		push(t.Rhs(), "aliased type")
		params(t.TypeParams())
		arguments(t.TypeArgs())
	case *types.Named:
		record(t.Obj())
		params(t.TypeParams())
		arguments(t.TypeArgs())
		push(t.Underlying(), "shape of "+t.Obj().Name())

		return w.expandNamed(t, at == 0 && w.rootKind == index.SymbolType)
	case *types.Struct:
		embedded := false
		for field := range t.Fields() {
			embedded = embedded || field.Embedded()
			if field.Exported() {
				push(field.Type(), "field "+field.Name())
			}
		}

		if !embedded {
			return true
		}

		// The named type has already resolved selectors with its method
		// set, which may hide fields promoted from private embedding.
		namedShape := false

		if current.parent >= 0 {
			parent, ok := queue[current.parent].of.(*types.Named)
			namedShape = ok && parent.Underlying() == t
		}

		if namedShape {
			return true
		}

		w.expandMethods(t, true)

		return walkPromotedFields(w.ctx, t, t, w.remainingEmbeddedFields, push)
	case *types.Interface:
		for n := range t.NumEmbeddeds() {
			push(t.EmbeddedType(n), "embedded type "+strconv.Itoa(n+1))
		}

		for method := range t.Methods() {
			if method.Exported() {
				push(method.Type(), "interface method "+method.Name())
			}
		}
	case *types.Signature:
		tuple(t.Params(), "parameter")
		tuple(t.Results(), "result")
		params(t.TypeParams())
	case *types.TypeParam:
		push(t.Constraint(), "constraint "+t.Obj().Name())
	case *types.Union:
		for n := range t.Len() {
			push(t.Term(n).Type(), "type set term "+strconv.Itoa(n+1))
		}
	case *types.Tuple:
		tuple(t, "tuple member")
	case *types.Pointer:
		push(t.Elem(), "pointer element")
	case *types.Array:
		push(t.Elem(), "array element")
	case *types.Slice:
		push(t.Elem(), "slice element")
	case *types.Map:
		push(t.Key(), "map key")
		push(t.Elem(), "map value")
	case *types.Chan:
		push(t.Elem(), "channel element")
	}

	return true
}

func (w apiShapeWalk) expandNamed(t *types.Named, rootType bool) bool {
	complete := true
	if shape, ok := t.Underlying().(*types.Struct); ok && !walkPromotedFields(w.ctx, t, shape, w.remainingEmbeddedFields, w.push) {
		complete = false
	}

	if _, iface := t.Underlying().(*types.Interface); !iface {
		// Declared method roots are traversed independently. A promoted
		// method may be visible even through an unexported embedding.
		w.expandMethods(t, rootType)
	}

	return complete
}

func (w apiShapeWalk) expandMethods(t types.Type, promotedOnly bool) {
	const maxCachedMethodSets = 4096

	methods := w.methodSets[t]
	if methods == nil {
		methods = types.NewMethodSet(types.NewPointer(t))
		if len(w.methodSets) < maxCachedMethodSets {
			w.methodSets[t] = methods
		}
	}

	label := "method "
	if promotedOnly {
		label = "promoted method "
	}

	for method := range methods.Methods() {
		if fn, ok := method.Obj().(*types.Func); ok && fn.Exported() && (!promotedOnly || len(method.Index()) > 1) {
			w.recordMethod(fn)
			w.push(method.Type(), label+fn.Name())
		}
	}
}

// walkPromotedFields checks selectors that cannot be reached by traversing
// exported fields alone. go/types resolves the chosen field or method,
// including ambiguity, shadowing and type arguments.
func walkPromotedFields(ctx context.Context, root types.Type, shape *types.Struct, remaining *int, push func(types.Type, string)) bool {
	var embedded []*types.Struct

	seen := make(map[*types.Struct]struct{})

	addEmbedding := func(field *types.Var) {
		if !field.Embedded() {
			return
		}

		t := types.Unalias(field.Type())
		if pointer, ok := t.(*types.Pointer); ok {
			t = pointer.Elem()
		}

		s, ok := t.Underlying().(*types.Struct)
		if !ok {
			return
		}

		if _, exists := seen[s]; !exists {
			seen[s] = struct{}{}
			embedded = append(embedded, s)
		}
	}
	for field := range shape.Fields() {
		if !field.Exported() {
			addEmbedding(field)
		}
	}

	checked := make(map[string]struct{})

	for at := 0; at < len(embedded); at++ {
		for field := range embedded[at].Fields() {
			if *remaining == 0 || ctx.Err() != nil {
				return false
			}

			*remaining--

			addEmbedding(field)

			if _, exists := checked[field.Name()]; !field.Exported() || exists {
				continue
			}

			checked[field.Name()] = struct{}{}

			object, path, _ := types.LookupFieldOrMethod(root, true, nil, field.Name())
			if selected, ok := object.(*types.Var); ok && len(path) > 1 && !shape.Field(path[0]).Exported() {
				push(selected.Type(), "promoted field "+selected.Name())
			}
		}
	}

	return true
}
