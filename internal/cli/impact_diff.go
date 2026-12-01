package cli

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"io"
	"maps"
	"slices"
	"sort"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/index"
	"github.com/skarm/deslop-please/internal/project"
	"github.com/skarm/deslop-please/internal/report"
	"github.com/skarm/deslop-please/internal/rules"
)

type diffImpactResult struct {
	SchemaVersion int              `json:"schemaVersion"`
	Profile       string           `json:"profile"`
	Status        analysis.Status  `json:"status"`
	Depth         int              `json:"depth"`
	Changes       []diffImpact     `json:"changes"`
	Unmapped      []patchEdit      `json:"unmapped"`
	UnknownEdges  bool             `json:"unresolvedRelationshipsObserved"`
	WorkExhausted bool             `json:"workExhausted"`
	Issues        []analysis.Issue `json:"issues"`
}

type diffImpact struct {
	Symbol     string            `json:"symbol"`
	Kind       string            `json:"kind"`
	Location   analysis.Location `json:"location"`
	Dependents []dependent       `json:"dependents"`
	More       bool              `json:"limitReached"`
}

func (s *scope) writeDiffImpact(ctx context.Context, in io.Reader, out io.Writer, r analysis.Report, snapshot rules.Snapshot, patch string, depth, limit int) (int, error) {
	if patch != "-" && s.output != stdoutDestination && samePath(s.output, patch) {
		return exitError, errors.New("report output cannot replace its input Git patch")
	}

	edits, err := readImpactPatch(ctx, patch, in)
	if err != nil {
		return exitError, err
	}

	result, err := buildDiffImpact(ctx, r, snapshot, edits, depth, limit)
	if err != nil {
		return exitError, err
	}

	if result.WorkExhausted && !s.partial {
		return exitError, errors.New("impact work budget exceeded; use --partial for the report")
	}

	if err := s.write(ctx, out, func(w io.Writer) error {
		if s.format == report.FormatJSON {
			return report.WriteJSON(w, result)
		}

		return result.writeText(w)
	}); err != nil {
		return exitError, err
	}

	if result.Status != analysis.Complete {
		return exitError, nil
	}

	return exitOK, nil
}

func buildDiffImpact(ctx context.Context, r analysis.Report, snapshot rules.Snapshot, edits []patchEdit, depth, limit int) (diffImpactResult, error) {
	const maxTargets = 256

	g := snapshot.Graphs.Symbols
	result := diffImpactResult{
		SchemaVersion: 1, Profile: g.Profile(), Status: r.Status, Depth: depth,
		Changes: []diffImpact{}, Unmapped: []patchEdit{}, Issues: r.Issues,
	}

	changed, unmapped, err := changedSymbols(ctx, snapshot, edits)
	if err != nil {
		return result, err
	}

	if len(changed) > maxTargets {
		return result, fmt.Errorf("impact Git patch selects more than %d symbols; narrow the patch or package scope", maxTargets)
	}

	result.Unmapped = unmapped
	if len(changed) != 0 {
		result.UnknownEdges = unresolvedImpactCalls(snapshot.Index)
	}

	for _, id := range slices.Sorted(maps.Keys(changed)) {
		symbol := changed[id]

		paths, err := g.Dependents(ctx, id, depth, limit, maxImpactEdges)
		if err != nil {
			return result, err
		}

		result.Changes = append(result.Changes, diffImpact{
			Symbol: id, Kind: symbol.Kind, Location: symbol.Location,
			Dependents: impactDependents(paths.Paths), More: paths.LimitReached,
		})
		result.UnknownEdges = result.UnknownEdges || paths.Unresolved
		result.WorkExhausted = result.WorkExhausted || paths.WorkExhausted
	}

	if result.WorkExhausted {
		result.Status = analysis.Partial
	}

	return result, nil
}

func changedSymbols(ctx context.Context, snapshot rules.Snapshot, edits []patchEdit) (map[string]index.Symbol, []patchEdit, error) {
	changed := make(map[string]index.Symbol)
	unmapped := make([]patchEdit, 0)

	if len(edits) == 0 {
		return changed, unmapped, ctx.Err()
	}

	byFile := make(map[string][]int)

	for i, edit := range edits {
		if !edit.Deleted {
			previous := byFile[edit.Path]
			if len(previous) != 0 {
				end := edits[previous[len(previous)-1]].lastLine()
				// A deletion is anchored after its line, so it can follow an edit on that line.
				if end > edit.Line || end == edit.Line && edit.LineCount != 0 {
					return nil, nil, errors.New("git patch changes are out of order or overlap within a file")
				}
			}

			byFile[edit.Path] = append(previous, i)
		}
	}

	byObject := make(map[types.Object]index.Symbol)

	for _, symbol := range snapshot.Index.Symbols {
		if symbol.Object != nil && len(byFile[symbol.Location.Path]) != 0 {
			byObject[symbol.Object] = symbol
		}
	}

	mapped := make([]bool, len(edits))

	for pkg := range snapshot.Project.TargetPackages() {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}

		markPackageChanges(pkg, byObject, byFile, edits, mapped, changed)
	}

	for i, edit := range edits {
		if !mapped[i] {
			unmapped = append(unmapped, edit)
		}
	}

	return changed, unmapped, ctx.Err()
}

func markPackageChanges(pkg project.Package, symbols map[types.Object]index.Symbol, byFile map[string][]int, edits []patchEdit, mapped []bool, changed map[string]index.Symbol) {
	if pkg.Raw.Fset == nil || pkg.Raw.TypesInfo == nil {
		return
	}

	selected := make(map[string][]int)

	for _, file := range pkg.Files {
		if matches := byFile[file.Path]; len(matches) != 0 {
			selected[file.Physical] = matches
		}
	}

	if len(selected) == 0 {
		return
	}

	fset := pkg.Raw.Fset
	for _, file := range pkg.Raw.Syntax {
		lines := selected[fset.PositionFor(file.Package, false).Filename]
		if len(lines) == 0 {
			continue
		}

		visitDeclarations(file, func(name *ast.Ident, start, end token.Pos) {
			symbol, ok := symbols[pkg.Raw.TypesInfo.Defs[name]]
			if !ok {
				return
			}

			first, last := fset.PositionFor(start, false).Line, fset.PositionFor(end-1, false).Line
			startAt := sort.Search(len(lines), func(i int) bool { return edits[lines[i]].lastLine() >= first })

			for _, i := range lines[startAt:] {
				if edits[i].Line > last {
					break
				}

				if edits[i].touches(first, last) {
					mapped[i] = true
					changed[symbol.ID] = symbol
				}
			}
		})
	}
}

func (e patchEdit) lastLine() int { return e.Line + max(0, e.LineCount-1) }

func (e patchEdit) touches(first, last int) bool {
	if e.LineCount == 0 {
		return first <= e.Line && e.Line < last
	}

	return e.Line <= last && e.lastLine() >= first
}

func visitDeclarations(file *ast.File, visit func(*ast.Ident, token.Pos, token.Pos)) {
	for _, declaration := range file.Decls {
		switch decl := declaration.(type) {
		case *ast.FuncDecl:
			start := decl.Pos()
			if decl.Doc != nil {
				start = decl.Doc.Pos()
			}

			visit(decl.Name, start, decl.End())
		case *ast.GenDecl:
			for _, spec := range decl.Specs {
				if typ, ok := spec.(*ast.TypeSpec); ok {
					visitTypeSpec(decl, typ, visit)
				}
			}
		}
	}
}

func visitTypeSpec(decl *ast.GenDecl, typ *ast.TypeSpec, visit func(*ast.Ident, token.Pos, token.Pos)) {
	start, end := typ.Pos(), typ.End()
	if !decl.Lparen.IsValid() {
		start = decl.Pos()
		if decl.Doc != nil {
			start = decl.Doc.Pos()
		}
	} else if typ.Doc != nil {
		start = typ.Doc.Pos()
	}

	if typ.Comment != nil {
		end = typ.Comment.End()
	}

	visit(typ.Name, start, end)
}

func (r diffImpactResult) writeText(w io.Writer) error {
	if _, err := fmt.Fprintf(w, "Git diff impact · %s · %d changed symbol(s)\n", r.Status, len(r.Changes)); err != nil {
		return err
	}

	for _, issue := range r.Issues {
		if _, err := fmt.Fprintln(w, report.SafeText(issue.Message)); err != nil {
			return err
		}
	}

	for _, change := range r.Changes {
		if _, err := fmt.Fprintf(w, "\n%s:%d: %s\n", report.SafeText(change.Location.Path), change.Location.Line, report.SafeText(change.Symbol)); err != nil {
			return err
		}

		if err := writeImpactDependents(w, change.Dependents, change.More); err != nil {
			return err
		}
	}

	for _, edit := range r.Unmapped {
		if edit.Deleted {
			if _, err := fmt.Fprintf(w, "Deleted Go file: %s\n", report.SafeText(edit.Path)); err != nil {
				return err
			}
		} else if _, err := fmt.Fprintf(w, "Unmapped Git change at %s:%d\n", report.SafeText(edit.Path), edit.Line); err != nil {
			return err
		}
	}

	return writeImpactLimits(w, r.WorkExhausted, r.UnknownEdges)
}
