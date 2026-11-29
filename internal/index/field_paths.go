package index

import (
	"errors"
	"go/types"
	"strconv"

	"github.com/skarm/deslop-please/internal/project"
)

// Objectpath may select any reachable package root. For a local struct, use
// its original declaration and the same field indices in every typed view.
func (b *builder) indexNestedFieldIDs(packages []project.Package) error {
	if len(b.fieldTypes) == 0 {
		return nil
	}

	names := make(map[string][]project.TypeName)
	for name := range b.fieldTypes {
		names[name.Package] = append(names[name.Package], name)
	}

	pending := make([]*types.Package, 0, len(packages))
	for _, p := range packages {
		if p.Target && p.Raw != nil && p.Raw.Types != nil {
			pending = append(pending, p.Raw.Types)
		}
	}

	b.nestedFieldIDs = make(map[*types.Var]string)
	seen := make(map[*types.Package]struct{})
	roots := make(map[nestedFieldRoot]struct{})
	remaining := maxReferences

	for len(pending) != 0 {
		if err := b.ctx.Err(); err != nil {
			return err
		}

		pkg := pending[len(pending)-1]
		pending = pending[:len(pending)-1]

		if _, exists := seen[pkg]; exists {
			continue
		}

		seen[pkg] = struct{}{}
		pending = append(pending, pkg.Imports()...)

		for _, name := range names[b.symbolNamespace(pkg)] {
			if err := b.indexNestedFieldRoot(pkg, name, roots, &remaining); err != nil {
				return err
			}
		}
	}

	return nil
}

type nestedFieldRoot struct {
	owner project.TypeName
	view  *types.Struct
}

func (b *builder) indexNestedFieldRoot(pkg *types.Package, name project.TypeName, roots map[nestedFieldRoot]struct{}, remaining *int) error {
	decl, ok := pkg.Scope().Lookup(name.Name).(*types.TypeName)
	if !ok {
		return nil
	}

	owner := b.fieldOwner(name)

	shape := decl.Type().Underlying()
	if pointer, ok := shape.(*types.Pointer); ok {
		shape = pointer.Elem().Underlying()
	}

	view, ok := shape.(*types.Struct)

	root := nestedFieldRoot{owner: owner, view: view}
	if _, exists := roots[root]; !ok || owner.Package == "" || exists {
		return nil
	}

	roots[root] = struct{}{}

	step := ".U"
	if b.fieldTypes[owner].LiteralAlias {
		step = ".a"
	}

	prefix := owner.Package + "#" + symbolObject + ":" + owner.Name + step
	for i := range view.NumFields() {
		if err := b.collectNestedFieldIDs(view.Field(i).Type(), owner.Package, fieldPathStep(prefix, i)+".", remaining); err != nil {
			return err
		}
	}

	return nil
}

func (b *builder) collectNestedFieldIDs(t types.Type, pkg, prefix string, remaining *int) error {
	if err := b.ctx.Err(); err != nil {
		return err
	}

	if *remaining == 0 {
		return errors.New("nested field identity limit exceeded")
	}

	*remaining--
	// Named types and aliases have roots of their own. Descend only through
	// anonymous structural types, using the existing objectpath spelling.
	switch t := t.(type) {
	case *types.Map:
		if err := b.collectNestedFieldIDs(t.Key(), pkg, prefix+"K", remaining); err != nil {
			return err
		}

		return b.collectNestedFieldIDs(t.Elem(), pkg, prefix+"E", remaining)
	case interface{ Elem() types.Type }:
		return b.collectNestedFieldIDs(t.Elem(), pkg, prefix+"E", remaining)
	case *types.Struct:
		for i := range t.NumFields() {
			field := t.Field(i).Origin()
			id := fieldPathStep(prefix, i)

			if field.Pkg() != nil && b.symbolNamespace(field.Pkg()) == pkg {
				// An ambiguous provenance must not merge independent fields.
				old, seen := b.nestedFieldIDs[field]
				if !seen {
					b.nestedFieldIDs[field] = id
				} else if old != id {
					b.nestedFieldIDs[field] = ""
				}
			}

			if err := b.collectNestedFieldIDs(t.Field(i).Type(), pkg, id+".", remaining); err != nil {
				return err
			}
		}
	}

	return nil
}

func fieldPathStep(prefix string, index int) string {
	return prefix + "F" + strconv.Itoa(index)
}

func (b *builder) fieldObjectID(field *types.Var) string {
	canonical := b.nestedFieldIDs[field.Origin()]

	path, err := b.fieldPaths.For(field)
	if err != nil {
		return canonical
	}

	legacy := b.symbolNamespace(field.Pkg()) + "#" + symbolObject + ":" + string(path)
	if canonical == "" {
		return legacy
	}

	if legacy != canonical {
		b.rememberSymbolID(legacy, canonical)
	}

	return canonical
}
