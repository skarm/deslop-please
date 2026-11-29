package index

import (
	"context"
	"fmt"
	"maps"
	"slices"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/graph"
)

const maxWrapperProjectionWork = 2_000_000

type wrapperTarget struct {
	id, kind string
}

type transparentWrapper struct {
	forward string
	fields  []wrapperTarget
}

// BuildUpstreamOwners builds the compatibility view for tangle. It adds
// package-level constants and variables and projects known transparent
// calls through statically resolved wrappers. Cyclic wrapper chains retain
// their original edges. The original reference site and endpoints remain
// attached to each projected relationship.
func BuildUpstreamOwners(ctx context.Context, i *Index, profile string) (*graph.Graph, error) {
	builder, err := graph.NewBuilder(profile, graph.Limits{})
	if err != nil {
		return nil, err
	}

	owners, err := addUpstreamOwnerNodes(ctx, builder, i)
	if err != nil {
		return nil, err
	}

	wrappers, err := transparentWrappers(ctx, i, owners)
	if err != nil {
		return nil, err
	}

	remaining := maxWrapperProjectionWork

	for _, ref := range i.References {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		source := owners[ref.Source]
		if !upstreamReference(ref) || source == "" || i.Symbols[ref.Target].Kind == SymbolInterfaceMethod {
			continue
		}

		if _, transparent := wrappers[ref.Source]; transparent {
			continue
		}

		if _, transparent := wrappers[ref.Target]; !transparent {
			if err := addOwnerRelationship(builder, source, owners[ref.Target], ref.Kind, graphSite(ref.Location)); err != nil {
				return nil, err
			}

			continue
		}

		if err := projectWrapper(ctx, builder, ref, owners, wrappers, &remaining); err != nil {
			return nil, err
		}
	}

	return builder.Build(ctx)
}

func addUpstreamOwnerNodes(ctx context.Context, builder *graph.Builder, i *Index) (map[string]string, error) {
	owners := make(map[string]string, len(i.Symbols))
	for _, id := range slices.Sorted(maps.Keys(i.Symbols)) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		symbol := i.Symbols[id]

		owner := i.archOwner(symbol)
		if symbol.Owner == "" && !symbol.External && !symbol.Test && !symbol.Generated && (symbol.Kind == SymbolConst || symbol.Kind == SymbolVar) {
			owner = id
		}

		if owner == "" {
			continue
		}

		owners[id] = owner
		if owner == id {
			if err := builder.AddNode(graph.Node{ID: id, Package: symbol.Package}); err != nil {
				return nil, err
			}
		}
	}

	return owners, nil
}

func projectWrapper(ctx context.Context, builder *graph.Builder, ref Reference, owners map[string]string, wrappers map[string]transparentWrapper, remaining *int) error {
	source := owners[ref.Source]

	seen := make(map[wrapperTarget]struct{})
	site := graphSite(ref.Location)

	site.Origin, site.Target = ref.Source, ref.Target
	for target := ref.Target; target != ""; {
		if err := ctx.Err(); err != nil {
			return err
		}

		wrapper, transparent := wrappers[target]
		if !transparent {
			if err := addOwnerRelationship(builder, source, owners[target], ref.Kind, site); err != nil {
				return err
			}

			break
		}

		*remaining -= 1 + len(wrapper.fields)
		if *remaining < 0 {
			return fmt.Errorf("%w: upstream wrapper projection", graph.ErrLimit)
		}

		for _, field := range wrapper.fields {
			field.id = owners[field.id]
			if _, exists := seen[field]; exists {
				continue
			}

			seen[field] = struct{}{}
			if err := addOwnerRelationship(builder, source, field.id, field.kind, site); err != nil {
				return err
			}
		}

		target = wrapper.forward
	}

	return nil
}

func addOwnerRelationship(builder *graph.Builder, from, to, kind string, site graph.Site) error {
	if to == "" || to == from {
		return nil
	}

	return builder.AddEdge(graph.EdgeKey{From: from, To: to, Kind: kind, Certainty: graph.Direct}, site)
}

func upstreamReference(ref Reference) bool {
	if ref.Certainty != analysis.Direct || ref.Test || ref.Generated || ref.InterfaceContract {
		return false
	}

	switch ref.Kind {
	case RefCall, RefMethodValue, RefTypeUse, RefEmbed, RefRead, RefWrite, RefReadWrite, RefAddress, refCompositeInit:
		return true
	}

	return false
}

func transparentWrappers(ctx context.Context, i *Index, owners map[string]string) (map[string]transparentWrapper, error) {
	wrappers := make(map[string]transparentWrapper)

	for id, function := range i.Functions {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if owners[id] == "" {
			continue
		}

		if function.ForwardTo != "" && function.ForwardCertainty == analysis.Direct {
			wrappers[id] = transparentWrapper{forward: function.ForwardTo}
			continue
		}

		if len(function.Accessors) == 0 {
			continue
		}

		wrapper := transparentWrapper{}

		for _, accessor := range function.Accessors {
			kind := RefRead

			switch accessor.Operation {
			case AccessorReturnAddress:
				kind = RefAddress
			case AccessorSet:
				kind = RefWrite
			}

			wrapper.fields = append(wrapper.fields, wrapperTarget{id: accessor.Field, kind: kind})
		}

		wrappers[id] = wrapper
	}

	if len(wrappers) == 0 {
		return wrappers, nil
	}

	for _, ref := range i.References {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		wrapper, ok := wrappers[ref.Source]
		if ok && wrapper.forward != "" && ref.Kind == RefRead && ref.OwnReceiver && upstreamReference(ref) &&
			i.Symbols[ref.Target].Kind == SymbolField {
			wrapper.fields = append(wrapper.fields, wrapperTarget{id: ref.Target, kind: RefRead})
			wrappers[ref.Source] = wrapper
		}
	}

	if err := omitCyclicWrappers(ctx, wrappers); err != nil {
		return nil, err
	}

	return wrappers, nil
}

// omitCyclicWrappers removes wrappers whose delegation chains enter a cycle
// so the projection retains their observed calls. It visits each wrapper once.
func omitCyclicWrappers(ctx context.Context, wrappers map[string]transparentWrapper) error {
	const (
		visiting = iota + 1
		acyclic
		cyclic
	)

	state := make(map[string]int, len(wrappers))

	var path []string

	for _, id := range slices.Sorted(maps.Keys(wrappers)) {
		verdict := cyclic
		current := id

		for {
			if err := ctx.Err(); err != nil {
				return err
			}

			wrapper, exists := wrappers[current]
			if !exists || state[current] == acyclic {
				verdict = acyclic
				break
			}

			if state[current] != 0 {
				break
			}

			state[current] = visiting
			path = append(path, current)
			current = wrapper.forward
		}

		for _, member := range path {
			state[member] = verdict
		}

		path = path[:0]
	}

	for id, verdict := range state {
		if verdict == cyclic {
			delete(wrappers, id)
		}
	}

	return ctx.Err()
}
