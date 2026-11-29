package index

import (
	"context"
	"go/types"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/graph"
	"github.com/skarm/deslop-please/internal/project"
)

// BuildUpstreamModuleGraph builds the local package graph of resolved symbol
// uses for the compatibility module-cycle rule. Selected identifies the
// reportable packages. Universe and its semantic index supply production
// context so narrowing the report cannot break a strongly connected component.
func BuildUpstreamModuleGraph(ctx context.Context, selected, universe *project.Project, semantic *Index) (*graph.Graph, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	focus := make(map[string]struct{})

	for _, pkg := range selected.Packages {
		if pkg.Target && pkg.Variant == project.Production {
			focus[pkg.ImportPath] = struct{}{}
		}
	}

	builder, err := graph.NewBuilder(selected.Profile.ID, graph.Limits{})
	if err != nil {
		return nil, err
	}

	known := make(map[string]struct{})

	for _, pkg := range universe.Packages {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if pkg.Variant != project.Production || !pkg.Target || pkg.Ownership != project.Local || pkg.ModulePath == "" {
			continue
		}

		known[pkg.ImportPath] = struct{}{}

		_, selected := focus[pkg.ImportPath]
		if err := builder.AddNode(graph.Node{ID: pkg.ImportPath, Module: pkg.ModulePath, ContextOnly: !selected}); err != nil {
			return nil, err
		}
	}

	for _, ref := range semantic.References {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		source, target, ok := semantic.moduleDependency(ref, known)
		if !ok {
			continue
		}

		key := graph.EdgeKey{From: source.Package, To: target.Package, Kind: EdgeSymbolUse, Certainty: graph.Direct}
		site := graphSite(ref.Location)

		site.Origin, site.Target = source.ID, target.ID
		if err := builder.AddEdge(key, site); err != nil {
			return nil, err
		}
	}

	return builder.Build(ctx)
}

// moduleDependency resolves a reference to the original package across re-exports.
func (i *Index) moduleDependency(ref Reference, known map[string]struct{}) (Symbol, Symbol, bool) {
	if ref.Test || ref.Certainty != analysis.Direct {
		return Symbol{}, Symbol{}, false
	}

	source, target := i.Symbols[ref.Source], i.Symbols[ref.Target]
	if _, exists := known[source.Package]; !exists || source.Test || target.Test || ref.Kind == EdgeImport {
		return Symbol{}, Symbol{}, false
	}
	// Naming the RHS of a transparent type alias is a re-export.
	// Other references in the declaration, such as concrete type
	// arguments, are still real dependencies from the alias package.
	if alias := transparentTypeAlias(source); alias != nil && aliasTargetName(alias.Rhs()) == target.Object {
		return Symbol{}, Symbol{}, false
	}

	if alias := transparentTypeAlias(target); alias != nil {
		if original := aliasTargetName(types.Unalias(alias)); original != nil && original.Pkg() != nil {
			target.Package = original.Pkg().Path()
			target.ID = target.Package + "#" + SymbolType + ":" + original.Name()
		}
	}

	if source.Package == target.Package {
		return Symbol{}, Symbol{}, false
	}

	if _, exists := known[target.Package]; !exists {
		return Symbol{}, Symbol{}, false
	}

	return source, target, true
}

func transparentTypeAlias(symbol Symbol) *types.Alias {
	name, ok := symbol.Object.(*types.TypeName)
	if !ok || !name.IsAlias() {
		return nil
	}

	alias, _ := name.Type().(*types.Alias)
	if alias == nil || aliasTargetName(types.Unalias(alias)) == nil {
		return nil
	}

	return alias
}

func aliasTargetName(t types.Type) *types.TypeName {
	switch actual := t.(type) {
	case *types.Named:
		return actual.Origin().Obj()
	case *types.Alias:
		return actual.Origin().Obj()
	default:
		return nil
	}
}
