package rules

import (
	"cmp"
	"context"
	"go/types"
	"maps"
	"slices"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/graph"
	"github.com/skarm/deslop-please/internal/index"
	"github.com/skarm/deslop-please/internal/project"
)

func productionPackages(p *project.Project) []project.Package {
	var packages []project.Package

	for _, pkg := range p.Packages {
		if pkg.Target && pkg.Variant == project.Production {
			packages = append(packages, pkg)
		}
	}

	slices.SortFunc(packages, func(a, b project.Package) int {
		return cmp.Compare(a.ImportPath, b.ImportPath)
	})

	return packages
}

func metric(subject, pkg string, values map[string]float64) analysis.Item {
	return analysis.Item{Kind: itemMetric, Subject: subject, Package: pkg, Values: values}
}

func hubMetrics(ctx context.Context, p *project.Project, packages *graph.Graph) ([]analysis.Item, error) {
	var items []analysis.Item

	for _, pkg := range productionPackages(p) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		degrees, _ := packages.Degrees(pkg.ImportPath)
		values := map[string]float64{
			"ca": float64(degrees.InternalIn), "ce": float64(degrees.InternalOut),
			"externalIncoming": float64(degrees.ExternalIn), "externalOutgoing": float64(degrees.ExternalOut),
		}

		item := metric(pkg.ImportPath, pkg.ImportPath, values)
		if total := degrees.InternalIn + degrees.InternalOut; total > 0 {
			values["instability"] = float64(degrees.InternalOut) / float64(total)
		} else {
			item.Detail = "instability is undefined without internal dependency neighbors"
		}

		items = append(items, item)
	}

	return items, ctx.Err()
}

type cohesion struct {
	nodes      int
	components int
	isolated   int
	largest    int
}

type surface struct {
	api, methods, fields int
	statements           int
	files                int
}

func (s *surface) addSymbol(symbol index.Symbol) {
	if !productionSymbol(symbol) || !symbol.Exported {
		return
	}

	switch symbol.Kind {
	case index.SymbolFunc, index.SymbolVar, index.SymbolConst:
		s.api++
	case index.SymbolType:
		if declarationType(symbol) {
			s.api++
		}
	case index.SymbolMethod:
		s.api++
		s.methods++
	case index.SymbolField:
		s.fields++
	}
}

func surfaces(ctx context.Context, i *index.Index) (map[string]surface, error) {
	result := make(map[string]surface)

	for _, symbol := range i.Symbols {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if symbol.External || symbol.Package == "" {
			continue
		}

		s := result[symbol.Package]
		s.addSymbol(symbol)
		result[symbol.Package] = s
	}

	for _, file := range i.Files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if file.Test || file.Generated {
			continue
		}

		s := result[file.Package]
		s.files++
		s.statements += file.Statements
		result[file.Package] = s
	}

	return result, ctx.Err()
}

func packageMetrics(ctx context.Context, id string, p *project.Project, i *index.Index, packages, owners *graph.Graph) ([]analysis.Item, error) {
	scoped := productionPackages(p)

	components, err := packageCohesion(ctx, p.Profile.ID, scoped, i, owners)
	if err != nil {
		return nil, err
	}

	var api map[string]surface
	if id == ruleGodPackage {
		api, err = surfaces(ctx, i)
		if err != nil {
			return nil, err
		}
	}

	items := make([]analysis.Item, 0, len(scoped))
	for _, pkg := range scoped {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		pkgID := pkg.ImportPath
		data := components[pkgID]

		values := map[string]float64{"components": float64(data.components)}
		if id == ruleLowCohesion {
			values["owners"] = float64(data.nodes)
			values["largestComponent"] = float64(data.largest)

			values["isolatedOwners"] = float64(data.isolated)
			if data.nodes > 0 {
				values["isolatedRatio"] = float64(data.isolated) / float64(data.nodes)
			}
		} else {
			s := api[pkgID]
			values["exportedAPISymbols"] = float64(s.api)
			values["declaredExportedMethods"] = float64(s.methods)
			values["declaredExportedFields"] = float64(s.fields)
			values[metricExecutableStatements] = float64(s.statements)
			degrees, _ := packages.Degrees(pkgID)
			values["fanOut"] = float64(degrees.Out)
		}

		item := metric(pkgID, pkgID, values)
		if id == ruleLowCohesion && data.nodes == 0 {
			item.Detail = "isolated ratio is undefined without eligible owners"
		}

		items = append(items, item)
	}

	return items, ctx.Err()
}

func packageCohesion(ctx context.Context, profile string, scoped []project.Package, i *index.Index, owners *graph.Graph) (map[string]cohesion, error) {
	builder, err := graph.NewBuilder(profile, graph.Limits{})
	if err != nil {
		return nil, err
	}

	packageNames := make(map[string]string)
	for _, pkg := range scoped {
		packageNames[pkg.ImportPath] = pkg.Name
	}

	nodePackage := make(map[string]string)

	for _, node := range owners.Nodes() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		symbol := i.Symbols[node.ID]

		name, inScope := packageNames[symbol.Package]
		if !inScope || !productionSymbol(symbol) || (symbol.Kind == index.SymbolFunc &&
			(symbol.Name == "init" || symbol.Name == "main" && name == "main")) {
			continue
		}

		if err := builder.AddNode(node); err != nil {
			return nil, err
		}

		nodePackage[node.ID] = symbol.Package
	}

	for _, edge := range owners.Edges() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if pkg := nodePackage[edge.From]; pkg == "" || pkg != nodePackage[edge.To] || edge.Certainty != graph.Direct {
			continue
		}

		switch edge.Kind {
		case index.RefCall, index.RefTypeUse, index.RefEmbed:
			if err := builder.MergeEdge(edge); err != nil {
				return nil, err
			}
		}
	}

	if err := addCohesionFieldEdges(ctx, i, builder, nodePackage); err != nil {
		return nil, err
	}

	cohesionGraph, err := builder.Build(ctx)
	if err != nil {
		return nil, err
	}

	groups, err := cohesionGraph.WeakComponents(ctx)
	if err != nil {
		return nil, err
	}

	result := make(map[string]cohesion)

	for _, group := range groups {
		pkg := nodePackage[group[0]]
		current := result[pkg]
		current.nodes += len(group)
		current.components++

		current.largest = max(current.largest, len(group))
		if len(group) == 1 {
			current.isolated++
		}

		result[pkg] = current
	}

	return result, ctx.Err()
}

func addCohesionFieldEdges(ctx context.Context, i *index.Index, builder *graph.Builder, nodePackage map[string]string) error {
	// Connect each confirmed field user to the first one in the package.
	// A star has the same connected components without pairwise comparisons.
	firstUser := make(map[[2]string]string)

	for _, ref := range i.References {
		if err := ctx.Err(); err != nil {
			return err
		}

		field := i.Symbols[ref.Target]
		if !ref.Shared || !fieldObservation(ref) || field.Kind != index.SymbolField {
			continue
		}

		from := cohesionOwner(i, nodePackage, ref.Source)

		pkg := nodePackage[from]
		if pkg == "" {
			continue
		}

		if to := field.Owner; from != to && pkg == nodePackage[to] {
			if err := addStructuralEdge(builder, from, to, "field-owner"); err != nil {
				return err
			}
		}

		key := [2]string{pkg, field.ID}
		if to := firstUser[key]; to == "" {
			firstUser[key] = from
		} else if from != to {
			if err := addStructuralEdge(builder, from, to, "common-field"); err != nil {
				return err
			}
		}
	}

	return nil
}

func cohesionOwner(i *index.Index, nodePackage map[string]string, id string) string {
	for id != "" {
		if nodePackage[id] != "" {
			return id
		}

		id = i.Symbols[id].Owner
	}

	return ""
}

type typeMeasure struct {
	symbol           index.Symbol
	methods          int
	interfaceMethods int
	fields           int
	fieldsWithUsers  int
	sharedFieldCount int
	methodComponents int
}

func typeMetrics(ctx context.Context, profile string, i *index.Index) ([]analysis.Item, error) {
	builder, err := graph.NewBuilder(profile, graph.Limits{})
	if err != nil {
		return nil, err
	}

	data := make(map[string]*typeMeasure)

	for id, symbol := range i.Symbols {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		typeName, ok := symbol.Object.(*types.TypeName)
		if productionSymbol(symbol) && declarationType(symbol) && ok && !typeName.IsAlias() {
			data[id] = &typeMeasure{symbol: symbol}
			if st, ok := typeName.Type().Underlying().(*types.Struct); ok {
				data[id].fields = st.NumFields()
			}
		}
	}

	methodType := make(map[string]string)

	for id, symbol := range i.Symbols {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		current := data[symbol.Owner]
		if current == nil || !productionSymbol(symbol) {
			continue
		}

		switch symbol.Kind {
		case index.SymbolMethod:
			current.methods++

			methodType[id] = symbol.Owner
			if err := builder.AddNode(graph.Node{ID: id}); err != nil {
				return nil, err
			}
		case index.SymbolInterfaceMethod:
			current.interfaceMethods++
		}
	}

	if err := connectMethodsSharingFields(ctx, i, builder, methodType, data); err != nil {
		return nil, err
	}

	methodGraph, err := builder.Build(ctx)
	if err != nil {
		return nil, err
	}

	components, err := methodGraph.WeakComponents(ctx)
	if err != nil {
		return nil, err
	}

	for _, component := range components {
		data[methodType[component[0]]].methodComponents++
	}

	items := make([]analysis.Item, 0, len(data))
	for _, id := range slices.Sorted(maps.Keys(data)) {
		current := data[id]
		item := metric(id, current.symbol.Package, map[string]float64{
			"fields": float64(current.fields), "declaredMethods": float64(current.methods),
			"declaredInterfaceMethods": float64(current.interfaceMethods),
			"fieldsObservedInMethods":  float64(current.fieldsWithUsers), "sharedFields": float64(current.sharedFieldCount),
			"methodComponentsBySharedFieldUse": float64(current.methodComponents),
		})
		item.Location = locationOf(current.symbol)
		items = append(items, item)
	}

	return items, ctx.Err()
}

func connectMethodsSharingFields(ctx context.Context, i *index.Index, builder *graph.Builder, methodType map[string]string, data map[string]*typeMeasure) error {
	firstMethod := make(map[string]string)
	shared := make(map[string]struct{})

	for _, ref := range i.References {
		if err := ctx.Err(); err != nil {
			return err
		}

		target := i.Symbols[ref.Target]

		owner := methodType[ref.Source]
		if owner == "" || !ref.OwnReceiver || !fieldObservation(ref) || target.Kind != index.SymbolField || target.Owner != owner {
			continue
		}

		first := firstMethod[ref.Target]
		if first == "" {
			data[owner].fieldsWithUsers++
			firstMethod[ref.Target] = ref.Source

			continue
		}

		if first == ref.Source {
			continue
		}

		if _, exists := shared[ref.Target]; !exists {
			data[owner].sharedFieldCount++
			shared[ref.Target] = struct{}{}
		}

		if err := addStructuralEdge(builder, ref.Source, first, "same-receiver-field"); err != nil {
			return err
		}
	}

	return nil
}

func fieldObservation(r index.Reference) bool {
	if r.Generated || r.Test || r.Certainty != analysis.Direct {
		return false
	}

	switch r.Kind {
	case index.RefRead, index.RefWrite, index.RefReadWrite, index.RefAddress:
		return true
	default:
		return false
	}
}

func addStructuralEdge(b *graph.Builder, from, to, kind string) error {
	return b.AddEdge(graph.EdgeKey{From: from, To: to, Kind: kind, Certainty: graph.Direct}, graph.Site{})
}

func forwardingMetrics(ctx context.Context, id string, p *project.Project, i *index.Index) ([]analysis.Item, error) {
	measurements, err := measureForwarding(ctx, p.Profile.ID, i)
	if err != nil {
		return nil, err
	}

	if id == ruleOverAbstraction {
		items := make([]analysis.Item, 0, len(measurements))
		for _, id := range slices.Sorted(maps.Keys(measurements)) {
			s := i.Symbols[id]
			m := measurements[id]
			item := metric(id, s.Package, map[string]float64{
				"condensedForwardDepth": float64(m.depth), "componentMembers": float64(m.members),
			})

			item.Location = locationOf(s)
			if m.members > 1 {
				item.Detail = "recursive forwarding stays inside one component"
			}

			items = append(items, item)
		}

		return items, ctx.Err()
	}

	api, err := surfaces(ctx, i)
	if err != nil {
		return nil, err
	}

	type packageForwarding struct{ wrappers, deepest int }

	byPackage := make(map[string]packageForwarding)

	for id, data := range measurements {
		pkg := i.Symbols[id].Package
		current := byPackage[pkg]
		current.wrappers++
		current.deepest = max(current.deepest, data.depth)
		byPackage[pkg] = current
	}

	var items []analysis.Item

	for _, pkg := range productionPackages(p) {
		s, f := api[pkg.ImportPath], byPackage[pkg.ImportPath]
		items = append(items, metric(pkg.ImportPath, pkg.ImportPath, map[string]float64{
			"exportedAPISymbols": float64(s.api), metricCompiledGoFiles: float64(s.files),
			"forwardingFunctions": float64(f.wrappers), "maxCondensedForwardDepth": float64(f.deepest),
		}))
	}

	return items, ctx.Err()
}

type forwardMeasurement struct{ depth, members int }

func measureForwarding(ctx context.Context, profile string, i *index.Index) (map[string]forwardMeasurement, error) {
	builder, err := graph.NewBuilder(profile, graph.Limits{})
	if err != nil {
		return nil, err
	}

	wrappers := make(map[string]struct{})

	for id, f := range i.Functions {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if !productionSymbol(i.Symbols[id]) || f.ForwardTo == "" || f.ForwardCertainty != analysis.Direct {
			continue
		}

		wrappers[id] = struct{}{}
		for _, endpoint := range []string{id, f.ForwardTo} {
			if err := builder.AddNode(graph.Node{ID: endpoint}); err != nil {
				return nil, err
			}
		}

		if err := addStructuralEdge(builder, id, f.ForwardTo, "forwarding"); err != nil {
			return nil, err
		}
	}

	g, err := builder.Build(ctx)
	if err != nil {
		return nil, err
	}

	condensed, err := g.Condensation(ctx)
	if err != nil {
		return nil, err
	}

	depths, err := condensationDepths(ctx, condensed)
	if err != nil {
		return nil, err
	}

	components, err := g.StronglyConnected(ctx)
	if err != nil {
		return nil, err
	}

	result := make(map[string]forwardMeasurement, len(wrappers))

	for _, component := range components {
		depth := depths[component[0]]
		for _, member := range component {
			if _, exists := wrappers[member]; exists {
				result[member] = forwardMeasurement{depth, len(component)}
			}
		}
	}

	return result, ctx.Err()
}

// condensationDepths computes longest paths from each component in one
// reverse topological pass over a condensation graph.
func condensationDepths(ctx context.Context, g *graph.Graph) (map[string]int, error) {
	outdegree, depth := make(map[string]int), make(map[string]int)

	var queue []string

	for _, node := range g.Nodes() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		next := g.Successors(node.ID)

		outdegree[node.ID] = len(next)
		if len(next) == 0 {
			queue = append(queue, node.ID)
		}
	}

	for len(queue) != 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		id := queue[0]
		queue = queue[1:]

		for _, parent := range g.Predecessors(id) {
			depth[parent] = max(depth[parent], depth[id]+1)

			outdegree[parent]--
			if outdegree[parent] == 0 {
				queue = append(queue, parent)
			}
		}
	}

	return depth, ctx.Err()
}
