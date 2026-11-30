package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/index"
	"github.com/skarm/deslop-please/internal/report"
	"github.com/skarm/deslop-please/internal/rules"
)

const maxImpactEdges = 100_000

type dependent struct {
	ID    string   `json:"id"`
	Depth int      `json:"depth"`
	Path  []string `json:"witness"`
}

type impactResult struct {
	SchemaVersion int              `json:"schemaVersion"`
	Profile       string           `json:"profile"`
	Status        analysis.Status  `json:"status"`
	Kind          string           `json:"kind"`
	Target        string           `json:"target"`
	Depth         int              `json:"depth"`
	Dependents    []dependent      `json:"dependents"`
	More          bool             `json:"limitReached"`
	UnknownEdges  bool             `json:"unresolvedRelationshipsObserved"`
	WorkExhausted bool             `json:"workExhausted"`
	Issues        []analysis.Issue `json:"issues"`
}

func impactCommand(ctx context.Context, args []string, in io.Reader, out io.Writer) (int, error) {
	const (
		defaultImpactDepth = 4
		maxImpactDepth     = 32
		defaultImpactLimit = 50
		maxImpactLimit     = 1000
	)

	f := newFlags("impact")

	var s scope
	s.registerProjectReport(f)
	target := f.String("symbol", "", "stable graph node ID")
	diff := f.String("diff", "", "Git patch file, or - to read the patch from stdin")
	kind := f.String("kind", graphSymbols, "symbols, packages or owners")
	depth := f.Int("depth", defaultImpactDepth, "maximum dependency distance (1–"+strconv.Itoa(maxImpactDepth)+")")

	limit := f.Int("limit", defaultImpactLimit, "maximum dependents to include (1–"+strconv.Itoa(maxImpactLimit)+")")
	if done, err := parse(f, args, out); done || err != nil {
		return exitOK, err
	}

	if (*target == "") == (*diff == "") {
		return exitError, errors.New("impact requires exactly one of --symbol or --diff")
	}

	if *depth < 1 || *depth > maxImpactDepth || *limit < 1 || *limit > maxImpactLimit {
		return exitError, fmt.Errorf("impact requires depth from 1 to %d and limit from 1 to %d", maxImpactDepth, maxImpactLimit)
	}

	if !slices.Contains([]string{graphSymbols, graphPackages, graphOwners}, *kind) || !slices.Contains([]string{report.FormatText, report.FormatJSON}, s.format) {
		return exitError, errors.New("impact requires kind symbols, packages or owners, and format text or json")
	}

	if *diff != "" && *kind != graphSymbols {
		return exitError, errors.New("impact --diff requires --kind=symbols")
	}

	return s.withGraphSnapshot(ctx, f, func(ctx context.Context, r analysis.Report, snapshot rules.Snapshot, _ config.Config) (int, error) {
		if *diff != "" {
			return s.writeDiffImpact(ctx, in, out, r, snapshot, *diff, *depth, *limit)
		}

		result, err := buildImpact(ctx, r, snapshot, *target, *kind, *depth, *limit)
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
	})
}

func buildImpact(ctx context.Context, r analysis.Report, snapshot rules.Snapshot, target, kind string, depth, limit int) (impactResult, error) {
	target = snapshot.Index.CanonicalSymbolID(target)
	g := snapshot.Graphs.Symbols

	switch kind {
	case graphPackages:
		g = snapshot.Graphs.Packages
		if symbol, ok := snapshot.Index.Symbols[target]; ok {
			target = symbol.Package
		}
	case graphOwners:
		g = snapshot.Graphs.Owners
		for _, exists := g.Node(target); !exists; _, exists = g.Node(target) {
			symbol := snapshot.Index.Symbols[target]
			if symbol.Owner == "" {
				break
			}

			target = symbol.Owner
		}
	}

	if _, exists := g.Node(target); !exists {
		return impactResult{}, errors.New("impact target is absent from the selected graph")
	}

	result := impactResult{
		SchemaVersion: 1, Profile: g.Profile(), Status: r.Status, Kind: kind, Target: target,
		Depth: depth, Dependents: []dependent{}, Issues: r.Issues,
	}
	if kind == graphSymbols {
		result.UnknownEdges = unresolvedImpactCalls(snapshot.Index)
	}

	reachable, err := g.Dependents(ctx, result.Target, result.Depth, limit, maxImpactEdges)
	if err != nil {
		return impactResult{}, err
	}

	result.Dependents = impactDependents(reachable.Paths)

	result.More = reachable.LimitReached
	result.UnknownEdges = result.UnknownEdges || reachable.Unresolved

	result.WorkExhausted = reachable.WorkExhausted
	if result.WorkExhausted {
		result.Status = analysis.Partial
	}

	return result, nil
}

func unresolvedImpactCalls(i *index.Index) bool {
	for _, fn := range i.Functions {
		if slices.ContainsFunc(fn.Calls, func(call index.Call) bool { return call.Certainty != analysis.Direct }) {
			return true
		}
	}

	return false
}

func impactDependents(paths [][]string) []dependent {
	result := make([]dependent, 0, len(paths))
	for _, path := range paths {
		result = append(result, dependent{path[0], len(path) - 1, path})
	}

	return result
}

func (r impactResult) writeText(w io.Writer) error {
	if _, err := fmt.Fprintf(w, "%s impact of %s · %s\n", r.Kind, report.SafeText(r.Target), r.Status); err != nil {
		return err
	}

	for _, issue := range r.Issues {
		if _, err := fmt.Fprintln(w, report.SafeText(issue.Message)); err != nil {
			return err
		}
	}

	if err := writeImpactDependents(w, r.Dependents, r.More); err != nil {
		return err
	}

	return writeImpactLimits(w, r.WorkExhausted, r.UnknownEdges)
}

func writeImpactDependents(w io.Writer, dependents []dependent, more bool) error {
	for _, d := range dependents {
		if _, err := fmt.Fprintf(w, "%d  %s  [%s]\n", d.Depth, report.SafeText(d.ID), report.SafeText(strings.Join(d.Path, " "))); err != nil {
			return err
		}
	}

	if more {
		if _, err := fmt.Fprintln(w, "Additional dependents omitted at the requested limit."); err != nil {
			return err
		}
	}

	return nil
}

func writeImpactLimits(w io.Writer, workExhausted, unknownEdges bool) error {
	if workExhausted {
		if _, err := fmt.Fprintln(w, "Impact work budget exceeded. Additional dependents may be missing."); err != nil {
			return err
		}
	}

	if unknownEdges {
		if _, err := fmt.Fprintln(w, "Possible or unresolved relationships are outside the confirmed paths."); err != nil {
			return err
		}
	}

	return nil
}
