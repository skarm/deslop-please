package rules

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/graph"
	"github.com/skarm/deslop-please/internal/index"
)

// IssueUnmatchedGroupSelector marks a group selector absent from the package graph.
const IssueUnmatchedGroupSelector = "group-selector"

// matchGroup resolves one semantic import path against validated group
// selectors. Overlapping selectors in a single group count as one match.
func matchGroup(importPath string, groups []config.Group) (string, error) {
	match := ""

	for _, group := range groups {
		for _, pattern := range group.Patterns {
			if !pattern.Match(importPath) {
				continue
			}

			if match != "" {
				return "", fmt.Errorf("package %q matches more than one architecture group", importPath)
			}

			match = group.ID

			break
		}
	}

	return match, nil
}

// GroupContext holds configured package membership and its projection from the
// same immutable package graph.
type GroupContext struct {
	packages    *graph.Graph
	projection  *graph.Graph
	membership  map[string]string
	importPairs map[[2]string]int
}

// GroupCoverage describes group membership among selected local production packages.
type GroupCoverage struct {
	GroupedPackages   int      `json:"groupedPackages"`
	UngroupedPackages []string `json:"ungroupedPackages"`
}

// Graph returns the projected import graph when groups are configured.
func (g *GroupContext) Graph() *graph.Graph {
	if g == nil {
		return nil
	}

	return g.projection
}

// Coverage counts selected production packages using the membership of the group graph.
func (g *GroupContext) Coverage(ctx context.Context) (GroupCoverage, error) {
	coverage := GroupCoverage{UngroupedPackages: []string{}}

	for _, node := range g.packages.Nodes() {
		if err := ctx.Err(); err != nil {
			return GroupCoverage{}, err
		}

		if node.External || node.ContextOnly {
			continue
		}

		if _, grouped := g.membership[node.ID]; grouped {
			coverage.GroupedPackages++
		} else {
			coverage.UngroupedPackages = append(coverage.UngroupedPackages, node.ID)
		}
	}

	return coverage, ctx.Err()
}

// UnmatchedSelectors reports configured selectors with no member in the package
// graph, including packages loaded as dependency context.
func (g *GroupContext) UnmatchedSelectors(ctx context.Context, groups []config.Group) ([]analysis.Issue, error) {
	if g == nil {
		return nil, ctx.Err()
	}

	members := make(map[string][]string, len(groups))
	for path, id := range g.membership {
		members[id] = append(members[id], path)
	}

	var issues []analysis.Issue

	for _, group := range groups {
		for i, pattern := range group.Patterns {
			if err := ctx.Err(); err != nil {
				return nil, err
			}

			if !slices.ContainsFunc(members[group.ID], pattern.Match) {
				issues = append(issues, analysis.Issue{
					Kind:    IssueUnmatchedGroupSelector,
					Message: fmt.Sprintf("architecture group %q selector %q matches no package in the selected build profile and scope", group.ID, group.Packages[i]),
				})
			}
		}
	}

	return issues, ctx.Err()
}

// BuildGroups folds direct package imports into explicit architecture groups.
// It preserves projected edge counts and the source packages of retained
// evidence. An unmatched-package policy also applies with no configured groups.
func BuildGroups(ctx context.Context, packages *graph.Graph, cfg config.Config) (*GroupContext, error) {
	if len(cfg.Groups) == 0 && cfg.Unmatched != config.UnmatchedWarn && cfg.Unmatched != config.UnmatchedError {
		return nil, nil
	}

	if packages == nil {
		return nil, errors.New("package graph is unavailable")
	}

	resolved := make(map[string]string)
	selectedGroups := make(map[string]struct{}, len(cfg.Groups))

	for _, node := range packages.Nodes() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		group, err := matchGroup(node.ID, cfg.Groups)
		if err != nil {
			return nil, err
		}

		selected := !node.External && !node.ContextOnly
		if group != "" {
			resolved[node.ID] = group
			if selected {
				selectedGroups[group] = struct{}{}
			}
		} else if selected && cfg.Unmatched == config.UnmatchedError {
			return nil, fmt.Errorf("package %q has no architecture group", node.ID)
		}
	}

	if len(cfg.Groups) == 0 {
		return &GroupContext{packages: packages}, ctx.Err()
	}

	builder, err := graph.NewBuilder(packages.Profile(), graph.Limits{})
	if err != nil {
		return nil, err
	}

	for _, group := range cfg.Groups {
		_, selected := selectedGroups[group.ID]
		if err := builder.AddNode(graph.Node{ID: group.ID, ContextOnly: !selected}); err != nil {
			return nil, err
		}
	}

	importPairs := make(map[[2]string]int)

	for _, edge := range packages.Edges() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		from, to := resolved[edge.From], resolved[edge.To]
		if !packageImport(edge) || from == "" || to == "" || from == to {
			continue
		}

		if err := mergeProjectedEdge(builder, edge, from, to); err != nil {
			return nil, err
		}

		// The package graph has one direct import edge per ordered package pair.
		importPairs[[2]string{from, to}]++
	}

	projection, err := builder.Build(ctx)
	if err != nil {
		return nil, err
	}

	return &GroupContext{packages: packages, projection: projection, membership: resolved, importPairs: importPairs}, nil
}

func packageImport(edge graph.Edge) bool {
	return edge.Kind == index.EdgeImport && edge.Certainty == graph.Direct
}

func layerCycles(ctx context.Context, grouping *GroupContext, keepPreviousPath bool) ([]analysis.Finding, error) {
	groups := grouping.projection

	components, err := groups.StronglyConnected(ctx)
	if err != nil {
		return nil, err
	}

	var findings []analysis.Finding

	findingOf := make(map[string]int)

	for _, members := range components {
		if len(members) < 2 || firstSelectedNode(groups, members) == "" {
			continue
		}

		witness, err := grouping.layerCycleWitness(ctx, members)
		if err != nil {
			return nil, err
		}

		if keepPreviousPath {
			witness.previousPath, err = groups.Cycle(ctx, members)
			if err != nil {
				return nil, err
			}
		}

		finding, err := cycleFindingWithWitness(ctx, groups, members, "group", "Import dependencies among configured architecture groups form a cycle", analysis.Fact, witness)
		if err != nil {
			return nil, err
		}

		for _, member := range members {
			findingOf[member] = len(findings)
		}

		findings = append(findings, finding)
	}

	err = addProjectedComparison(ctx, grouping.packages, findings, findingOf, packageImport, func(edge graph.Edge) (string, string) {
		return grouping.membership[edge.From], grouping.membership[edge.To]
	})

	return findings, err
}

func (g *GroupContext) layerCycleWitness(ctx context.Context, members []string) (cycleWitness, error) {
	inside := make(map[string]bool, len(members))
	for _, member := range members {
		inside[member] = true
	}

	var (
		anchor [2]string
		fewest int
	)

	// Both members and outgoing edges are already sorted by ID.
	for _, from := range members {
		for _, edge := range g.projection.Outgoing(from) {
			if err := ctx.Err(); err != nil {
				return cycleWitness{}, err
			}

			pair := [2]string{from, edge.To}
			if count := g.importPairs[pair]; inside[edge.To] && count > 0 && (fewest == 0 || count < fewest) {
				anchor, fewest = pair, count
			}
		}
	}

	path, err := g.projection.CycleThrough(ctx, members, anchor[0], anchor[1])

	return cycleWitness{path: path, anchorPackagePairs: fewest}, err
}

type boundaryVisit struct {
	target string
	edge   graph.Edge
	depth  int
	parent int
}

func checkBoundaries(ctx context.Context, groups *GroupContext, cfg config.Config, options boundaryOptions) ([]analysis.Finding, error) {
	const (
		defaultTransitiveDepth = 8
	)

	packages, resolved := groups.packages, groups.membership

	policy := make(map[string]config.Boundary, len(cfg.Boundaries))
	for _, boundary := range cfg.Boundaries {
		policy[boundary.From] = boundary
	}

	out := make(map[string][]graph.Edge)

	for _, edge := range packages.Edges() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if packageImport(edge) {
			out[edge.From] = append(out[edge.From], edge)
		}
	}

	depthLimit := 1
	if options.Transitive {
		depthLimit = defaultTransitiveDepth
		if options.MaxDepth != nil {
			depthLimit = *options.MaxDepth
		}
	}

	var findings []analysis.Finding

	totalWalkEdges := 0

	for _, source := range packages.Nodes() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if source.External || source.ContextOnly {
			continue
		}

		group := resolved[source.ID]
		if group == "" && cfg.Unmatched == config.UnmatchedWarn {
			findings = append(findings, analysis.Finding{
				Subject: source.ID, Package: source.ID, Identity: "unmatched",
				Message: "Package has no configured architecture group", Severity: analysis.Warning,
				Category: analysis.Fact, Confidence: analysis.Direct,
			})
		}

		boundary, enforced := policy[group]
		if !enforced {
			continue
		}

		var err error

		findings, err = walkBoundary(ctx, source.ID, packages.Profile(), boundary, out, resolved, depthLimit, options.Transitive, &totalWalkEdges, findings)
		if err != nil {
			return findings, err
		}
	}

	return findings, ctx.Err()
}

func walkBoundary(ctx context.Context, source, profile string, boundary config.Boundary, out map[string][]graph.Edge, resolved map[string]string, depthLimit int, transitive bool, totalWalkEdges *int, findings []analysis.Finding) ([]analysis.Finding, error) {
	const maxBoundaryWalkEdges = 100_000

	visits := []boundaryVisit{{target: source}}
	seen := map[string]struct{}{source: {}}
	violations := make(map[string]int)

	for head := 0; head < len(visits); head++ {
		visit := visits[head]
		if visit.depth >= depthLimit {
			continue
		}

		for _, edge := range out[visit.target] {
			if err := ctx.Err(); err != nil {
				return nil, err
			}

			if transitive {
				*totalWalkEdges++
				if *totalWalkEdges > maxBoundaryWalkEdges {
					markBoundaryEvidenceIncomplete(findings)
					return findings, fmt.Errorf("%w: transitive boundary evidence", graph.ErrLimit)
				}
			}

			if _, exists := seen[edge.To]; exists {
				continue
			}

			seen[edge.To] = struct{}{}
			next := boundaryVisit{target: edge.To, edge: edge, depth: visit.depth + 1, parent: head}
			visits = append(visits, next)

			to := resolved[next.target]
			if !deniedGroup(boundary, to) {
				continue
			}

			findings = recordBoundaryViolation(findings, visits, violations, source, boundary.From, to, profile)
		}
	}

	return findings, nil
}

func markBoundaryEvidenceIncomplete(findings []analysis.Finding) {
	for i := range findings {
		if findings[i].Comparison != nil {
			findings[i].Comparison.Complete = false
		}
	}
}

func recordBoundaryViolation(findings []analysis.Finding, visits []boundaryVisit, violations map[string]int, source, group, to, profile string) []analysis.Finding {
	next := visits[len(visits)-1]
	edge := next.edge

	which, seenGroup := violations[to]
	if !seenGroup {
		which = len(findings)
		violations[to] = which
		findings = append(findings, newBoundaryFinding(source, group, to, profile, visits))
	}

	finding := &findings[which]

	finding.Metrics["prohibitedPackages"]++
	if seenGroup && len(finding.Evidence) < maxRelationshipEvidence {
		evidence := edgeEvidence(profile, edge, "policy-target", "group-boundary")
		evidence.Reason = "Additional prohibited package reachable at depth " + strconv.Itoa(next.depth)
		addLocatedEvidence(finding, evidence)
	}

	addComparisonKey(finding.Comparison, analysis.Fingerprint("boundary-target", source, next.target))

	if next.depth == 1 {
		addComparisonKey(finding.Comparison, relationshipKey(edge))
	}

	return findings
}

func deniedGroup(boundary config.Boundary, target string) bool {
	if target == "" || target == boundary.From {
		return false
	}

	if slices.Contains(boundary.Deny, target) {
		return true
	}

	return boundary.Allow != nil && !slices.Contains(boundary.Allow, target)
}

// newBoundaryFinding uses the shortest witness to the just-discovered
// prohibited package. The visit order is breadth-first with stable ties.
func newBoundaryFinding(subject, fromGroup, toGroup, profile string, visits []boundaryVisit) analysis.Finding {
	last := visits[len(visits)-1]

	message := "Imports from group " + fromGroup + " reach prohibited group " + toGroup
	if last.depth == 1 {
		message = "Group " + fromGroup + " imports prohibited group " + toGroup
	}

	finding := analysis.Finding{
		Subject: subject, Package: subject, Identity: "target-group:" + toGroup, Message: message,
		Category: analysis.Fact, Confidence: analysis.Direct,
		Comparison: &analysis.Comparison{Version: analysis.ComparisonVersion, Complete: true},
		Metrics:    map[string]float64{"witnessLength": float64(last.depth)},
	}
	witness := make([]graph.Edge, last.depth)

	for at := len(visits) - 1; at != 0; at = visits[at].parent {
		visit := visits[at]
		witness[visit.depth-1] = visit.edge
	}

	for i, edge := range witness {
		evidence := edgeEvidence(profile, edge, "policy-import", "group-boundary")
		evidence.Reason = "Import " + strconv.Itoa(i+1) + " of " + strconv.Itoa(len(witness)) + " from " + edge.From + " to " + edge.To
		addLocatedEvidence(&finding, evidence)
	}

	return finding
}
