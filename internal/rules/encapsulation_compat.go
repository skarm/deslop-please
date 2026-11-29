package rules

import (
	"context"
	"go/types"
	"maps"
	"slices"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/index"
)

// upstreamFieldView preserves the original rule's owner and guarded-structure
// conditions for the opt-in Go compatibility profile.
type upstreamFieldView struct {
	component map[string]string
	fields    []string
	stateful  map[string]struct{}
	touched   map[string]struct{}
	working   map[string][]analysis.Evidence
	kept      map[string]index.Symbol
}

func buildUpstreamFieldView(ctx context.Context, i *index.Index) (*upstreamFieldView, error) {
	owners, err := index.BuildUpstreamOwners(ctx, i, "field-leak-upstream")
	if err != nil {
		return nil, err
	}

	components, err := owners.StronglyConnected(ctx)
	if err != nil {
		return nil, err
	}

	v := &upstreamFieldView{
		component: make(map[string]string), stateful: make(map[string]struct{}), touched: make(map[string]struct{}),
		working: make(map[string][]analysis.Evidence), kept: make(map[string]index.Symbol),
	}

	for _, group := range components {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if len(group) > 1 {
			for _, member := range group {
				v.component[member] = group[0]
			}
		}
	}

	for _, id := range slices.Sorted(maps.Keys(i.Symbols)) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		field := i.Symbols[id]
		if field.Kind == index.SymbolField && productionSymbol(field) && i.Symbols[field.Owner].Kind == index.SymbolType &&
			field.Object != nil && carriesFieldState(field.Object.Type()) {
			v.fields = append(v.fields, id)
			v.stateful[id] = struct{}{}
		}
	}

	return v, nil
}

func (v *upstreamFieldView) outside(source, owner string) bool {
	return source != owner && (v.component[owner] == "" || v.component[source] != v.component[owner])
}

func (v *upstreamFieldView) observeWorking(field index.Symbol, ref index.Reference) {
	if _, stateful := v.stateful[field.ID]; stateful && len(v.working[field.Owner]) < maxEncapsulationEvidence/2 {
		v.working[field.Owner] = append(v.working[field.Owner], analysis.Evidence{
			Kind: evidenceOwnerRepresentationUse, Subject: ref.Source, Target: ref.Target,
			Location: &ref.Location, Certainty: analysis.Direct,
		})
	}
}

func (v *upstreamFieldView) findKept(ctx context.Context, i *index.Index) error {
	for _, id := range v.fields {
		if err := ctx.Err(); err != nil {
			return err
		}

		field := i.Symbols[id]
		if _, exists := v.touched[id]; !exists && v.kept[field.Owner].ID == "" {
			v.kept[field.Owner] = field
		}
	}

	return nil
}

func (v *upstreamFieldView) guard(field index.Symbol) []analysis.Evidence {
	kept := v.kept[field.Owner]
	if _, stateful := v.stateful[field.ID]; !stateful || kept.ID == "" || len(v.working[field.Owner]) == 0 {
		return nil
	}

	return slices.Concat([]analysis.Evidence{{
		Kind: "kept-representation-field", Subject: field.Owner, Target: kept.ID, Location: &kept.Location,
		Certainty: analysis.Direct, Reason: "No outsider reference observed in the selected scope",
	}}, v.working[field.Owner])
}

func isDirectFieldWrapper(fn index.Function) bool {
	return len(fn.Accessors) != 0 || fn.ForwardTo != "" && fn.ForwardCertainty == analysis.Direct
}

// carriesFieldState reports whether a field type can hold state. Empty marker
// types do not count toward the guarded-structure rule, and type parameters
// are conservatively treated as carrying state.
func carriesFieldState(t types.Type) bool {
	var queue []types.Type

	queue = append(queue, t)
	seen := make(map[types.Type]struct{})

	for len(queue) != 0 {
		t := queue[len(queue)-1]
		queue = queue[:len(queue)-1]

		if _, exists := seen[t]; exists {
			continue
		}

		seen[t] = struct{}{}
		switch u := t.Underlying().(type) {
		case *types.Array:
			if u.Len() != 0 {
				queue = append(queue, u.Elem())
			}
		case *types.Struct:
			for field := range u.Fields() {
				queue = append(queue, field.Type())
			}
		default:
			return true
		}
	}

	return false
}
