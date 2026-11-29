package index

import (
	"context"
	"errors"
	"fmt"
	"go/token"
	"slices"
	"strconv"
	"strings"

	"github.com/skarm/deslop-please/internal/graph"
)

// MaxCallDepth is the maximum number of outgoing call hops in a rooted view.
const MaxCallDepth = 32

// ErrCallViewLimit indicates that a projection exceeds an explicit view limit.
var ErrCallViewLimit = errors.New("call view size limit exceeded")

// CallViewLimits caps the number of nodes and edges in a projection. A zero
// limit adds no cap to the corresponding limit of the underlying graph.
type CallViewLimits struct {
	Nodes, Edges int
}

// CallView contains direct calls between indexed functions in one build profile.
// An empty Root denotes a package map, whose edge counts measure distinct
// caller/callee pairs. A rooted view retains call counts and source positions.
type CallView struct {
	Profile string
	Root    string
	Depth   int
	Nodes   []CallNode
	Edges   []graph.Edge
}

// CallNode describes a package or callable. Callable nodes retain their
// declaration metadata and shortest distance from the root.
type CallNode struct {
	ID, Package, Name, Kind, SourcePath string
	Depth                               int
	InternalPairs                       int
}

// PackageCallView aggregates direct calls between packages with indexed
// functions. Calls within a package contribute to the node's count.
func (i *Index) PackageCallView(ctx context.Context, symbols *graph.Graph, limits CallViewLimits) (CallView, error) {
	builder, err := graph.NewBuilder(symbols.Profile(), graph.Limits{Nodes: limits.Nodes, Edges: limits.Edges})
	if err != nil {
		return CallView{}, err
	}

	packages, pairs, err := i.packageCallPairs(ctx, symbols, limits)
	if err != nil {
		return CallView{}, err
	}

	for name := range packages {
		if err := builder.AddNode(graph.Node{ID: name}); err != nil {
			return CallView{}, err
		}
	}

	for key, count := range pairs {
		if err := builder.MergeEdge(graph.Edge{EdgeKey: key, Count: count}); err != nil {
			return CallView{}, err
		}
	}

	projected, err := builder.Build(ctx)
	if err != nil {
		return CallView{}, err
	}

	view := CallView{Profile: projected.Profile(), Edges: projected.Edges()}
	for _, node := range projected.Nodes() {
		if err := ctx.Err(); err != nil {
			return CallView{}, err
		}

		view.Nodes = append(view.Nodes, CallNode{ID: node.ID, InternalPairs: packages[node.ID]})
	}

	return view, ctx.Err()
}

func (i *Index) packageCallPairs(ctx context.Context, symbols *graph.Graph, limits CallViewLimits) (map[string]int, map[graph.EdgeKey]int, error) {
	packages := make(map[string]int)
	pairs := make(map[graph.EdgeKey]int)

	for id := range i.Functions {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}

		caller := i.callPackage(id)
		if caller == "" {
			continue
		}

		if _, known := packages[caller]; !known {
			if limits.Nodes > 0 && len(packages) == limits.Nodes {
				return nil, nil, ErrCallViewLimit
			}

			packages[caller] = 0
		}

		for _, edge := range symbols.Outgoing(id) {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}

			callee := i.directCallPackage(edge)
			if callee == "" {
				continue
			}

			if caller == callee {
				packages[caller]++
				continue
			}

			pairs[graph.EdgeKey{From: caller, To: callee, Kind: RefCall, Certainty: graph.Direct}]++
			if limits.Edges > 0 && len(pairs) > limits.Edges {
				return nil, nil, ErrCallViewLimit
			}
		}
	}

	return packages, pairs, nil
}

// FunctionCallView expands callers at distances below depth. It keeps every
// direct relationship observed during the expansion, including recursive and
// converging edges, and assigns each function its shortest distance. The root
// selector is a stable ID or an unambiguous function or method name.
func (i *Index) FunctionCallView(ctx context.Context, symbols *graph.Graph, selector string, depth int, limits CallViewLimits) (CallView, error) {
	if err := ctx.Err(); err != nil {
		return CallView{}, err
	}

	if limits.Nodes < 0 || limits.Edges < 0 {
		return CallView{}, errors.New("call view limits must be nonnegative")
	}

	if depth < 1 || depth > MaxCallDepth {
		return CallView{}, fmt.Errorf("call depth must be between 1 and %d", MaxCallDepth)
	}

	id, err := i.resolveCallRoot(ctx, selector)
	if err != nil {
		return CallView{}, err
	}

	view := CallView{Profile: symbols.Profile(), Root: id, Depth: depth, Nodes: []CallNode{callFunctionNode(i.Symbols[id], 0)}}
	seen := map[string]struct{}{id: {}}

	for n := 0; n < len(view.Nodes); n++ {
		if err := ctx.Err(); err != nil {
			return CallView{}, err
		}

		caller := view.Nodes[n]
		if caller.Depth == depth {
			break
		}

		for _, edge := range symbols.Outgoing(caller.ID) {
			if err := ctx.Err(); err != nil {
				return CallView{}, err
			}

			if i.directCallPackage(edge) == "" {
				continue
			}

			if limits.Edges > 0 && len(view.Edges) == limits.Edges {
				return CallView{}, ErrCallViewLimit
			}

			view.Edges = append(view.Edges, edge)
			if _, exists := seen[edge.To]; exists {
				continue
			}

			if limits.Nodes > 0 && len(view.Nodes) == limits.Nodes {
				return CallView{}, ErrCallViewLimit
			}

			seen[edge.To] = struct{}{}
			view.Nodes = append(view.Nodes, callFunctionNode(i.Symbols[edge.To], caller.Depth+1))
		}
	}

	return view, ctx.Err()
}

func (i *Index) resolveCallRoot(ctx context.Context, selector string) (string, error) {
	selector = i.CanonicalSymbolID(selector)

	if i.callPackage(selector) != "" {
		return selector, nil
	}

	var matches []string

	if token.IsIdentifier(selector) {
		for id := range i.Functions {
			if err := ctx.Err(); err != nil {
				return "", err
			}

			symbol := i.Symbols[id]
			if symbol.Name == selector && (symbol.Kind == SymbolFunc || symbol.Kind == SymbolMethod) && i.callPackage(id) != "" {
				matches = append(matches, id)
			}
		}
	}

	if err := ctx.Err(); err != nil {
		return "", err
	}

	switch len(matches) {
	case 0:
		return "", errors.New("no matching function, method or closure in the selected packages. Use a unique name or a stable ID from graph --kind=symbols")
	case 1:
		return matches[0], nil
	default:
		slices.Sort(matches)

		var message strings.Builder
		message.WriteString("call root " + strconv.Quote(selector) + " is ambiguous. Select one of these full IDs with --symbol")

		for _, id := range matches {
			if err := ctx.Err(); err != nil {
				return "", err
			}

			message.WriteString("\n  " + strconv.Quote(id))
		}

		return "", errors.New(message.String())
	}
}

func (i *Index) directCallPackage(edge graph.Edge) string {
	if edge.Kind != RefCall || edge.Certainty != graph.Direct {
		return ""
	}

	return i.callPackage(edge.To)
}

func (i *Index) callPackage(id string) string {
	if _, ok := i.Functions[id]; !ok {
		return ""
	}

	symbol := i.Symbols[id]
	if symbol.External {
		return ""
	}

	return symbol.Package
}

func callFunctionNode(symbol Symbol, depth int) CallNode {
	return CallNode{
		ID: symbol.ID, Package: symbol.Package, Name: symbol.Name, Kind: symbol.Kind,
		SourcePath: symbol.Location.Path, Depth: depth,
	}
}
