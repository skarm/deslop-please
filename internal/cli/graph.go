package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strconv"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/graph"
	"github.com/skarm/deslop-please/internal/index"
	"github.com/skarm/deslop-please/internal/report"
	"github.com/skarm/deslop-please/internal/rules"
)

const (
	graphPackages = "packages"
	graphSymbols  = "symbols"
	graphOwners   = "owners"
	graphGroups   = "groups"
)

type dependencyGraphSnapshot struct {
	SchemaVersion int                  `json:"schemaVersion"`
	Kind          string               `json:"kind"`
	Status        analysis.Status      `json:"status"`
	Profile       string               `json:"profile"`
	Scope         string               `json:"scope,omitempty"`
	Coverage      *rules.GroupCoverage `json:"coverage,omitempty"`
	Nodes         []graph.Node         `json:"nodes"`
	Edges         []graph.Edge         `json:"edges"`
	Issues        []analysis.Issue     `json:"issues"`
}

func graphCommand(ctx context.Context, args []string, out io.Writer) (int, error) {
	const defaultDepth = 3

	if len(args) > 0 && args[0] == "diff" {
		return graphDiffCommand(ctx, args[1:], out)
	}

	f := newFlags("graph")

	var s scope
	s.registerProjectReport(f)
	f.Lookup(flagFormat).Usage = "json or dot for dependency graphs, json, yaml or svg for calls"
	kind := f.String("kind", graphPackages, "packages, symbols, owners, groups or calls")
	symbol := f.String(graphSymbolFlag, "", "unique function or method name, or a stable ID from graph --kind=symbols (calls only)")

	depth := f.Int(graphDepthFlag, defaultDepth, "maximum call distance from --symbol (1–"+strconv.Itoa(index.MaxCallDepth)+", default "+strconv.Itoa(defaultDepth)+")")
	if done, err := parse(f, args, out); done || err != nil {
		return exitOK, err
	}

	if err := resolveGraphFormat(f, &s, *kind, *symbol, *depth); err != nil {
		return exitError, err
	}

	return s.withGraphSnapshot(ctx, f, func(ctx context.Context, r analysis.Report, snapshot rules.Snapshot, cfg config.Config) (int, error) {
		var err error
		if *kind == report.CallGraphKind {
			err = writeCallGraph(ctx, s, out, r, snapshot, *symbol, *depth)
		} else {
			err = writeDependencyGraph(ctx, s, out, r, snapshot, *kind, cfg.Groups)
		}

		if err != nil {
			return exitError, err
		}

		if r.Status != analysis.Complete {
			return exitError, nil
		}

		return exitOK, nil
	})
}

const (
	graphSymbolFlag = "symbol"
	graphDepthFlag  = "depth"
)

func resolveGraphFormat(f *flag.FlagSet, s *scope, kind, symbol string, depth int) error {
	set := make(map[string]struct{})

	f.Visit(func(opt *flag.Flag) { set[opt.Name] = struct{}{} })

	_, hasSymbol := set[graphSymbolFlag]
	_, hasDepth := set[graphDepthFlag]

	if kind == report.CallGraphKind {
		if _, exists := set[flagFormat]; !exists {
			s.format = report.FormatSVG
		}

		if !slices.Contains([]string{report.FormatJSON, report.FormatYAML, report.FormatSVG}, s.format) {
			return errors.New("graph --kind=calls requires format json, yaml or svg")
		}

		if hasSymbol && symbol == "" {
			return errors.New("graph --symbol requires a function or method name or a full ID")
		}

		if hasDepth && (symbol == "" || depth < 1 || depth > index.MaxCallDepth) {
			return fmt.Errorf("graph --depth requires --symbol and a depth from 1 to %d", index.MaxCallDepth)
		}

		return nil
	}

	if _, exists := set[flagFormat]; !exists {
		s.format = report.FormatJSON
	}

	if !slices.Contains([]string{graphPackages, graphSymbols, graphOwners, graphGroups}, kind) {
		return errors.New("graph requires kind packages, symbols, owners, groups or calls")
	}

	if !slices.Contains([]string{report.FormatJSON, report.FormatDOT}, s.format) {
		return errors.New("graph supports yaml or svg with --kind=calls and json or dot with dependency graph kinds")
	}

	if hasSymbol || hasDepth {
		return errors.New("graph --symbol and --depth require --kind=calls")
	}

	return nil
}

func writeCallGraph(ctx context.Context, s scope, out io.Writer, r analysis.Report, snapshot rules.Snapshot, symbol string, depth int) error {
	const (
		maxSVGNodes = 200
		maxSVGEdges = 1000
	)

	var limits index.CallViewLimits
	if s.format == report.FormatSVG {
		limits = index.CallViewLimits{Nodes: maxSVGNodes, Edges: maxSVGEdges}
	}

	var (
		calls index.CallView
		err   error
	)
	if symbol == "" {
		calls, err = snapshot.Index.PackageCallView(ctx, snapshot.Graphs.Symbols, limits)
	} else {
		calls, err = snapshot.Index.FunctionCallView(ctx, snapshot.Graphs.Symbols, symbol, depth, limits)
	}

	if s.format == report.FormatSVG && errors.Is(err, index.ErrCallViewLimit) {
		hint := "narrow the package patterns"
		if symbol != "" {
			hint = "reduce --depth or narrow the package patterns"
		}

		return fmt.Errorf("call graph exceeds SVG limits (%d nodes, %d edges), so %s", limits.Nodes, limits.Edges, hint)
	}

	if err != nil {
		return err
	}

	render := func(w io.Writer) error {
		if s.format == report.FormatSVG {
			return report.WriteCallSVG(ctx, w, calls, r.Status)
		}

		return report.WriteCallData(ctx, w, s.format, calls, r.Status, r.Issues)
	}
	if err := s.write(ctx, out, render); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		return err
	}

	return nil
}

func writeDependencyGraph(ctx context.Context, s scope, out io.Writer, r analysis.Report, snapshot rules.Snapshot, kind string, groups []config.Group) error {
	g := snapshot.Graphs.Packages

	var (
		scopeID  string
		coverage *rules.GroupCoverage
	)

	switch kind {
	case graphSymbols:
		g = snapshot.Graphs.Symbols
	case graphOwners:
		g = snapshot.Graphs.Owners
	case graphGroups:
		g = snapshot.Groups.Graph()
		if g == nil {
			return errors.New("group graph requires configured groups")
		}

		scopeID = groupGraphScope(r.Coverage.Patterns, groups)

		groupCoverage, err := snapshot.Groups.Coverage(ctx)
		if err != nil {
			return err
		}

		coverage = &groupCoverage
	}

	return s.write(ctx, out, func(w io.Writer) error {
		switch s.format {
		case report.FormatDOT:
			if err := report.WriteDOT(w, kind, g, r.Status); err != nil || coverage == nil {
				return err
			}

			return writeDOTGroupCoverage(w, *coverage)
		default:
			return report.WriteJSON(w, dependencyGraphSnapshot{
				SchemaVersion: 1, Kind: kind, Status: r.Status, Profile: g.Profile(), Scope: scopeID,
				Coverage: coverage, Nodes: g.Nodes(), Edges: g.Edges(), Issues: r.Issues,
			})
		}
	})
}
