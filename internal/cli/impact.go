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

func impactCommand(ctx context.Context, args []string, out io.Writer) (int, error) {
	const (
		defaultImpactDepth = 4
		maxImpactDepth     = 32
		defaultImpactLimit = 50
		maxImpactLimit     = 1000
	)

	f := newFlags("impact")

	var s scope
	s.registerProject(f)
	s.registerReport(f)
	target := f.String("symbol", "", "stable graph node ID")
	kind := f.String("kind", graphSymbols, "symbols, packages or owners")
	depth := f.Int("depth", defaultImpactDepth, "maximum dependency distance (1–"+strconv.Itoa(maxImpactDepth)+")")

	limit := f.Int("limit", defaultImpactLimit, "maximum dependents to include (1–"+strconv.Itoa(maxImpactLimit)+")")
	if done, err := parse(f, args, out); done || err != nil {
		return exitOK, err
	}

	if *target == "" || *depth < 1 || *depth > maxImpactDepth || *limit < 1 || *limit > maxImpactLimit {
		return exitError, fmt.Errorf("impact requires --symbol, depth from 1 to %d and limit from 1 to %d", maxImpactDepth, maxImpactLimit)
	}

	if !slices.Contains([]string{graphSymbols, graphPackages, graphOwners}, *kind) || !slices.Contains([]string{report.FormatText, report.FormatJSON}, s.format) {
		return exitError, errors.New("impact requires kind symbols, packages or owners, and format text or json")
	}

	cfg, source, err := s.resolve(f)
	if err != nil {
		return exitError, err
	}

	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	r, snapshot, err := s.load(ctx, cfg, source, s.projectOptions(), index.BuildGraphs)
	if err != nil {
		return exitError, err
	}

	if r.Status != analysis.Complete && !s.partial {
		return exitError, incomplete(r)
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
		for _, fn := range snapshot.Index.Functions {
			if slices.ContainsFunc(fn.Calls, func(call index.Call) bool { return call.Certainty != analysis.Direct }) {
				result.UnknownEdges = true
				break
			}
		}
	}

	reachable, err := g.Dependents(ctx, result.Target, result.Depth, limit, maxImpactEdges)
	if err != nil {
		return impactResult{}, err
	}

	for _, path := range reachable.Paths {
		result.Dependents = append(result.Dependents, dependent{path[0], len(path) - 1, path})
	}

	result.More = reachable.LimitReached
	result.UnknownEdges = result.UnknownEdges || reachable.Unresolved

	result.WorkExhausted = reachable.WorkExhausted
	if result.WorkExhausted {
		result.Status = analysis.Partial
	}

	return result, nil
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

	for _, d := range r.Dependents {
		if _, err := fmt.Fprintf(w, "%d  %s  [%s]\n", d.Depth, report.SafeText(d.ID), report.SafeText(strings.Join(d.Path, " "))); err != nil {
			return err
		}
	}

	if r.More {
		if _, err := fmt.Fprintln(w, "Additional dependents omitted at the requested limit."); err != nil {
			return err
		}
	}

	if r.WorkExhausted {
		if _, err := fmt.Fprintln(w, "Impact work budget exceeded. Additional dependents may be missing."); err != nil {
			return err
		}
	}

	if r.UnknownEdges {
		if _, err := fmt.Fprintln(w, "Possible or unresolved relationships are outside the confirmed paths."); err != nil {
			return err
		}
	}

	return nil
}
