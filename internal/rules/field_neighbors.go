package rules

import (
	"cmp"
	"context"
	"slices"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/index"
)

const maxFieldNeighbors = 8

type declaringTypeFields struct {
	external, unobserved []analysis.FieldNeighbor
}

func addFieldNeighbors(ctx context.Context, i *index.Index, grouped map[fieldAccessKey][]fieldAccess, findings []analysis.Finding) error {
	if len(findings) == 0 {
		return ctx.Err()
	}

	byOwner := make(map[string]*declaringTypeFields)

	for _, finding := range findings {
		owner := i.Symbols[finding.Subject].Owner
		if byOwner[owner] == nil {
			byOwner[owner] = &declaringTypeFields{unobserved: []analysis.FieldNeighbor{}}
		}
	}

	accessed := make(map[string]struct{})

	for key := range grouped {
		if err := ctx.Err(); err != nil {
			return err
		}

		if byOwner[i.Symbols[key.field].Owner] != nil {
			accessed[key.field] = struct{}{}
		}
	}

	for _, field := range i.Symbols {
		if err := ctx.Err(); err != nil {
			return err
		}

		fields := byOwner[field.Owner]
		if fields == nil || field.Kind != index.SymbolField || !productionSymbol(field) {
			continue
		}

		neighbor := analysis.FieldNeighbor{ID: field.ID, Name: field.Name}
		if _, outside := accessed[field.ID]; outside {
			fields.external = append(fields.external, neighbor)
		} else {
			fields.unobserved = append(fields.unobserved, neighbor)
		}
	}

	for _, fields := range byOwner {
		slices.SortFunc(fields.external, compareFieldNeighbors)
		slices.SortFunc(fields.unobserved, compareFieldNeighbors)
	}

	for n := range findings {
		if err := ctx.Err(); err != nil {
			return err
		}

		finding := &findings[n]
		finding.FieldNeighbors = byOwner[i.Symbols[finding.Subject].Owner].neighbors(finding.Subject)
	}

	return ctx.Err()
}

func compareFieldNeighbors(a, b analysis.FieldNeighbor) int {
	return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID))
}

func (d *declaringTypeFields) neighbors(id string) *analysis.FieldNeighbors {
	if len(d.external)+len(d.unobserved) <= 1 {
		return nil
	}

	// Each finding already has an external observation for its own field.
	// Inspect one extra entry so removing that field still leaves a full list.
	external := make([]analysis.FieldNeighbor, 0, min(len(d.external)-1, maxFieldNeighbors))
	for _, field := range d.external[:min(len(d.external), maxFieldNeighbors+1)] {
		if field.ID != id && len(external) < maxFieldNeighbors {
			external = append(external, field)
		}
	}

	unobserved := slices.Clone(d.unobserved[:min(len(d.unobserved), maxFieldNeighbors)])

	return &analysis.FieldNeighbors{
		ExternallyAccessed: external, NoExternalAccessObserved: unobserved,
		ExternallyAccessedOmitted:       len(d.external) - 1 - len(external),
		NoExternalAccessObservedOmitted: len(d.unobserved) - len(unobserved),
	}
}
