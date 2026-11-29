package rules

import "github.com/skarm/deslop-please/internal/index"

// productionSymbol excludes dependency, generated and test declarations.
func productionSymbol(s index.Symbol) bool {
	return s.ID != "" && !s.External && !s.Generated && !s.Test
}

// topLevelOwner follows the lexical declaration chain, such as from a
// closure through its method to the receiver type.
func topLevelOwner(i *index.Index, s index.Symbol) string {
	for s.Owner != "" {
		parent, found := i.Symbols[s.Owner]
		if !found {
			break
		}

		s = parent
	}

	return s.ID
}
