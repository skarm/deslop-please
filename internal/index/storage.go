package index

import "go/types"

// indexUsesSharedStorage determines whether writing an element can affect the
// storage of the original value after the indexed operand is copied.
func indexUsesSharedStorage(t types.Type) bool {
	return typeSetMatches(t, sharedIndexShape)
}

func mutableResult(t types.Type) bool {
	return typeSetMatches(t, func(shape types.Type) bool {
		switch shape.(type) {
		case *types.Map, *types.Slice, *types.Pointer:
			return true
		default:
			return false
		}
	})
}

// typeSetMatches checks that every possible underlying type has a supported shape.
func typeSetMatches(t types.Type, matches func(types.Type) bool) bool {
	if t == nil {
		return false
	}

	param, ok := types.Unalias(t).(*types.TypeParam)
	if !ok {
		return matches(t.Underlying())
	}

	// Collect supported shapes and let go/types verify the subset,
	// including intersections between constraint elements.
	const maxUnionTerms = 100

	var (
		terms   []*types.Term
		collect func(types.Type)
	)

	seen := make(map[types.Type]struct{})

	collect = func(t types.Type) {
		shape := t.Underlying()
		if _, exists := seen[shape]; exists || len(terms) > maxUnionTerms {
			return
		}

		seen[shape] = struct{}{}
		switch shape := shape.(type) {
		case *types.Interface:
			for embedded := range shape.EmbeddedTypes() {
				collect(embedded)
			}
		case *types.Union:
			for term := range shape.Terms() {
				collect(term.Type())
			}
		default:
			if matches(shape) {
				terms = append(terms, types.NewTerm(true, shape))
			}
		}
	}

	collect(param.Constraint())

	if len(terms) == 0 || len(terms) > maxUnionTerms {
		return false
	}

	shared := types.NewInterfaceType(nil, []types.Type{types.NewUnion(terms)}).Complete()

	return types.Satisfies(param, shared)
}

func sharedIndexShape(t types.Type) bool {
	switch t := t.(type) {
	case *types.Map, *types.Slice:
		return true
	case *types.Pointer:
		_, array := t.Elem().Underlying().(*types.Array)
		return array
	default:
		return false
	}
}
