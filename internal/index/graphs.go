package index

import (
	"context"
	"maps"
	"slices"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/graph"
	"github.com/skarm/deslop-please/internal/project"
)

// EdgeImport identifies package imports, and EdgeSymbolUse identifies the
// projected package dependencies in the compatibility module graph.
const (
	EdgeImport    = "import"
	EdgeSymbolUse = "symbol-use"
)

// Graphs holds the package import, symbol reference, and architectural owner
// graphs for one build profile.
type Graphs struct {
	Packages, Symbols, Owners *graph.Graph
}

// BuildGraphs creates separate import, symbol, and owner graphs for a single profile.
func BuildGraphs(ctx context.Context, p *project.Project, i *Index) (Graphs, error) {
	return buildGraphs(ctx, p, i, true)
}

// BuildRuleGraphs builds the package and owner snapshots used by scan rules.
// It still validates symbol observations and enforces their graph limits.
func BuildRuleGraphs(ctx context.Context, p *project.Project, i *Index) (Graphs, error) {
	return buildGraphs(ctx, p, i, false)
}

func buildGraphs(ctx context.Context, p *project.Project, i *Index, buildSymbols bool) (Graphs, error) {
	b, err := newGraphBuilders(p.Profile.ID, buildSymbols)
	if err != nil {
		return Graphs{}, err
	}

	if err := addPackageGraph(b.packages, p, i.Imports); err != nil {
		return Graphs{}, err
	}

	if err := b.addSymbolGraphs(ctx, i); err != nil {
		return Graphs{}, err
	}

	var result Graphs

	result.Packages, err = b.packages.Build(ctx)
	if err == nil && buildSymbols {
		result.Symbols, err = b.symbols.Build(ctx)
	}

	if err == nil {
		result.Owners, err = b.owners.Build(ctx)
	}

	return result, err
}

func addPackageGraph(builder *graph.Builder, p *project.Project, imports []Import) error {
	packageNodes := make(map[string]graph.Node)

	for _, pkg := range p.Packages {
		if pkg.Variant != project.Production || pkg.ImportPath == "" {
			continue
		}

		node := graph.Node{ID: pkg.ImportPath, External: pkg.Ownership != project.Local, Module: pkg.ModulePath, ContextOnly: pkg.Ownership == project.Local && !pkg.Target}
		packageNodes[pkg.ImportPath] = node
	}

	for _, edge := range imports {
		if edge.Test {
			continue
		}

		if _, ok := packageNodes[edge.Target]; !ok {
			packageNodes[edge.Target] = graph.Node{ID: edge.Target, External: true}
		}
	}

	for _, id := range slices.Sorted(maps.Keys(packageNodes)) {
		if err := builder.AddNode(packageNodes[id]); err != nil {
			return err
		}
	}

	observed := make(map[[2]string]struct{})

	for _, edge := range imports {
		if edge.Test {
			continue
		}

		if _, ok := packageNodes[edge.Source]; !ok {
			continue
		}

		key := graph.EdgeKey{From: edge.Source, To: edge.Target, Kind: EdgeImport, Certainty: graph.Direct}
		if err := builder.AddEdge(key, graphSite(edge.Location)); err != nil {
			return err
		}

		observed[[2]string{edge.Source, edge.Target}] = struct{}{}
	}

	return addMetadataImports(builder, p.Packages, packageNodes, observed)
}

// Context-only and partial packages may lack a syntax file. Preserve their
// reported imports without fabricating a source location.
func addMetadataImports(builder *graph.Builder, packages []project.Package, packageNodes map[string]graph.Node, observed map[[2]string]struct{}) error {
	for _, pkg := range packages {
		if pkg.Variant != project.Production || pkg.Ownership != project.Local || pkg.Raw == nil {
			continue
		}

		for _, path := range slices.Sorted(maps.Keys(pkg.Raw.Imports)) {
			target := pkg.Raw.Imports[path]
			if target == nil {
				continue
			}

			if _, exists := observed[[2]string{pkg.ImportPath, target.PkgPath}]; exists {
				continue
			}

			if _, ok := packageNodes[target.PkgPath]; !ok {
				continue
			}

			key := graph.EdgeKey{From: pkg.ImportPath, To: target.PkgPath, Kind: EdgeImport, Certainty: graph.Direct}
			if err := builder.AddEdge(key, graph.Site{}); err != nil {
				return err
			}
		}
	}

	return nil
}

func (b graphBuilders) addSymbolGraphs(ctx context.Context, i *Index) error {
	const referencesPerCancellationCheck = 1_024

	for _, id := range slices.Sorted(maps.Keys(i.Symbols)) {
		symbol := i.Symbols[id]

		node := graph.Node{ID: id, External: symbol.External, Package: symbol.Package}
		if err := b.observed.AddNode(node); err != nil {
			return err
		}

		if i.archOwner(symbol) == id {
			if err := b.owners.AddNode(node); err != nil {
				return err
			}
		}
	}

	for n, r := range i.References {
		if n%referencesPerCancellationCheck == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}

		key := graph.EdgeKey{From: r.Source, To: r.Target, Kind: r.Kind, Certainty: graph.Certainty(r.Certainty)}

		site := graphSite(r.Location)
		if err := b.observed.AddEdge(key, site); err != nil {
			return err
		}

		if ownerKey, ok := i.ownerEdge(r, key); ok {
			if err := b.owners.AddEdge(ownerKey, site); err != nil {
				return err
			}
		}
	}

	return nil
}

func (i *Index) ownerEdge(r Reference, key graph.EdgeKey) (graph.EdgeKey, bool) {
	if r.Certainty != analysis.Direct || r.Generated || r.Test || r.InterfaceContract {
		return key, false
	}

	switch r.Kind {
	case RefCall, RefTypeUse, RefEmbed, RefRead, RefWrite, RefReadWrite, RefAddress, refCompositeInit:
	default:
		return key, false
	}

	target := i.Symbols[r.Target]
	switch target.Kind {
	case SymbolLocal, SymbolClosure, symbolFile, SymbolInterfaceMethod:
		return key, false
	}

	key.From, key.To = i.archOwner(i.Symbols[r.Source]), i.archOwner(target)
	if key.From == "" || key.To == "" || key.From == key.To {
		return key, false
	}

	return key, true
}

type graphBuilders struct {
	packages, symbols, owners *graph.Builder
	observed                  interface {
		AddNode(graph.Node) error
		AddEdge(graph.EdgeKey, graph.Site) error
	}
}

func newGraphBuilders(profile string, buildSymbols bool) (graphBuilders, error) {
	var (
		b   graphBuilders
		err error
	)

	b.packages, err = graph.NewBuilder(profile, graph.Limits{})
	if err != nil {
		return b, err
	}

	if buildSymbols {
		b.symbols, err = graph.NewBuilder(profile, graph.Limits{})
		b.observed = b.symbols
	} else {
		b.observed, err = graph.NewValidator(profile, graph.Limits{})
	}

	if err == nil {
		b.owners, err = graph.NewBuilder(profile, graph.Limits{})
	}

	return b, err
}

func (i *Index) archOwner(s Symbol) string {
	for s.ID != "" && !s.External && !s.Test && !s.Generated {
		if (s.Kind == SymbolFunc || s.Kind == SymbolType) && s.Owner == "" {
			return s.ID
		}

		s = i.Symbols[s.Owner]
	}

	return ""
}

func graphSite(loc analysis.Location) graph.Site {
	return graph.Site{Path: loc.Path, Line: loc.Line, Column: loc.Column}
}
