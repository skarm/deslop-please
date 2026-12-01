package cli

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/graph"
	"github.com/skarm/deslop-please/internal/index"
	"github.com/skarm/deslop-please/internal/inputfile"
	"github.com/skarm/deslop-please/internal/report"
)

type groupGraphDiff struct {
	SchemaVersion int                `json:"schemaVersion"`
	Kind          string             `json:"kind"`
	Profile       string             `json:"profile"`
	Added         []graph.Edge       `json:"added"`
	Removed       []graph.Edge       `json:"removed"`
	Coverage      *groupCoverageDiff `json:"coverage,omitempty"`
}

func graphDiffCommand(ctx context.Context, args []string, out io.Writer) (int, error) {
	f := newFlags("graph diff")
	before := f.String("before", "", "earlier graph --kind=groups JSON snapshot")
	after := f.String("after", "", "later graph --kind=groups JSON snapshot")

	var s scope
	f.StringVar(&s.format, flagFormat, report.FormatText, "text or json")
	f.StringVar(&s.output, flagOutput, stdoutDestination, "output file, or - for stdout")

	if done, err := parse(f, args, out); done || err != nil {
		return exitOK, err
	}

	if f.NArg() != 0 || *before == "" || *after == "" {
		return exitError, errors.New("graph diff requires --before and --after JSON snapshot files")
	}

	if s.format != report.FormatText && s.format != report.FormatJSON {
		return exitError, errors.New("graph diff format must be text or json")
	}

	if err := checkReportOutputName(s.output); err != nil {
		return exitError, err
	}

	if s.output != stdoutDestination && (samePath(s.output, *before) || samePath(s.output, *after)) {
		return exitError, errors.New("graph diff output cannot replace an input snapshot")
	}

	result, err := compareGroupGraphs(ctx, *before, *after)
	if err != nil {
		return exitError, err
	}

	if err := s.write(ctx, out, func(w io.Writer) error {
		if s.format == report.FormatJSON {
			return report.WriteJSON(w, result)
		}

		return result.writeText(w)
	}); err != nil {
		return exitError, err
	}

	return exitOK, nil
}

func compareGroupGraphs(ctx context.Context, before, after string) (groupGraphDiff, error) {
	base, baseKeys, err := readGroupGraph(ctx, before)
	if err != nil {
		return groupGraphDiff{}, fmt.Errorf("before snapshot: %w", err)
	}

	current, currentKeys, err := readGroupGraph(ctx, after)
	if err != nil {
		return groupGraphDiff{}, fmt.Errorf("after snapshot: %w", err)
	}

	if base.Profile != current.Profile {
		return groupGraphDiff{}, errors.New("group graph snapshots have different build profiles")
	}

	if base.Scope != "" && current.Scope != "" && base.Scope != current.Scope {
		return groupGraphDiff{}, errors.New("group graph snapshots have different package patterns or group selectors")
	}

	return groupGraphDiff{
		SchemaVersion: 1,
		Kind:          "group-diff",
		Profile:       base.Profile,
		Added:         newGroupEdges(current.Edges, baseKeys),
		Removed:       newGroupEdges(base.Edges, currentKeys),
		Coverage:      diffGroupCoverage(base.Coverage, current.Coverage),
	}, ctx.Err()
}

func groupGraphScope(patterns []string, groups []config.Group) string {
	groupIDs := make([]string, len(groups))
	for i, group := range groups {
		selectors := slices.Compact(slices.Sorted(slices.Values(group.Packages)))
		groupIDs[i] = analysis.Fingerprint(group.ID, analysis.Fingerprint(selectors...))
	}

	slices.Sort(groupIDs)

	packages := slices.Compact(slices.Sorted(slices.Values(patterns)))

	return analysis.Fingerprint("group-graph-scope-v1", analysis.Fingerprint(packages...), analysis.Fingerprint(groupIDs...))
}

func readGroupGraph(ctx context.Context, path string) (dependencyGraphSnapshot, map[graph.EdgeKey]struct{}, error) {
	const (
		maxSnapshotMiB   = 16
		maxSnapshotBytes = maxSnapshotMiB << 20
	)

	var snapshot dependencyGraphSnapshot

	if err := ctx.Err(); err != nil {
		return snapshot, nil, err
	}

	f, err := inputfile.Open(path)
	if err != nil {
		return snapshot, nil, errors.New("cannot open group graph snapshot as a regular file")
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxSnapshotBytes+1))
	if err != nil || len(data) > maxSnapshotBytes {
		return snapshot, nil, fmt.Errorf("cannot read group graph snapshot or it exceeds %d MiB", maxSnapshotMiB)
	}

	if err := json.Unmarshal(data, &snapshot); err != nil {
		return snapshot, nil, errors.New("invalid group graph snapshot JSON")
	}

	if snapshot.SchemaVersion != 1 || snapshot.Kind != graphGroups {
		return snapshot, nil, errors.New("expected a schema version 1 graph --kind=groups JSON snapshot")
	}

	if snapshot.Status != analysis.Complete {
		return snapshot, nil, errors.New("group graph snapshot must be complete")
	}

	if snapshot.Profile == "" || len(snapshot.Nodes) == 0 || snapshot.Edges == nil {
		return snapshot, nil, errors.New("group graph snapshot requires a profile, nodes and edges")
	}

	if snapshot.Scope != "" && !analysis.ValidFingerprint(snapshot.Scope) {
		return snapshot, nil, errors.New("group graph snapshot has an invalid scope fingerprint")
	}

	if err := validateGroupCoverage(snapshot.Coverage); err != nil {
		return snapshot, nil, err
	}

	keys, err := groupGraphEdgeKeys(ctx, snapshot)

	return snapshot, keys, err
}

func groupGraphEdgeKeys(ctx context.Context, s dependencyGraphSnapshot) (map[graph.EdgeKey]struct{}, error) {
	groups := make(map[string]bool, len(s.Nodes))
	keys := make(map[graph.EdgeKey]struct{}, len(s.Edges))

	for _, node := range s.Nodes {
		if node.ID == "" || groups[node.ID] {
			return nil, errors.New("group graph snapshot contains an empty or duplicate group ID")
		}

		groups[node.ID] = true
	}

	for _, edge := range s.Edges {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if !groups[edge.From] || !groups[edge.To] || edge.From == edge.To || edge.Kind != index.EdgeImport || edge.Certainty != graph.Direct {
			return nil, errors.New("group graph snapshot contains an invalid group import edge")
		}

		if _, exists := keys[edge.EdgeKey]; exists {
			return nil, errors.New("group graph snapshot contains a duplicate group import edge")
		}

		if len(edge.Sites) == 0 || edge.Count < len(edge.Sites) {
			return nil, errors.New("group graph snapshot contains invalid import evidence")
		}

		for _, site := range edge.Sites {
			if site.Origin == "" || site.Target == "" {
				return nil, errors.New("group graph snapshot import evidence requires both package paths")
			}

			withPosition := site.Path != "" && site.Line > 0 && site.Column > 0
			withoutPosition := site.Path == "" && site.Line == 0 && site.Column == 0

			if !withPosition && !withoutPosition {
				return nil, errors.New("group graph snapshot import evidence has an invalid source position")
			}
		}

		keys[edge.EdgeKey] = struct{}{}
	}

	return keys, ctx.Err()
}

func newGroupEdges(edges []graph.Edge, other map[graph.EdgeKey]struct{}) []graph.Edge {
	changed := make([]graph.Edge, 0)

	for _, edge := range edges {
		if _, exists := other[edge.EdgeKey]; !exists {
			changed = append(changed, edge)
		}
	}

	slices.SortFunc(changed, func(a, b graph.Edge) int {
		return cmp.Or(cmp.Compare(a.From, b.From), cmp.Compare(a.To, b.To))
	})

	return changed
}

func (d groupGraphDiff) writeText(w io.Writer) error {
	var err error

	printf := func(format string, args ...any) {
		if err == nil {
			_, err = fmt.Fprintf(w, format, args...)
		}
	}
	printf("Group dependencies · %d added · %d removed\n", len(d.Added), len(d.Removed))

	for _, change := range []struct {
		marker string
		edges  []graph.Edge
	}{{"+", d.Added}, {"-", d.Removed}} {
		for _, edge := range change.edges {
			printf("%s %s -> %s (import count %d)\n", change.marker, report.SafeText(edge.From), report.SafeText(edge.To), edge.Count)

			for _, site := range edge.Sites {
				printf("    %s -> %s", report.SafeText(site.Origin), report.SafeText(site.Target))

				if site.Path != "" {
					printf(" at %s:%d:%d", report.SafeText(site.Path), site.Line, site.Column)
				}

				printf("\n")
			}

			if edge.SitesTruncated || edge.Count > len(edge.Sites) {
				printf("    Some import observations have no retained site\n")
			}
		}
	}

	d.Coverage.writeText(printf)

	return err
}
