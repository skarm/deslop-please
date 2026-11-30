package rules

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/graph"
	"github.com/skarm/deslop-please/internal/index"
)

const (
	maxRelationshipEvidence = 16
	maxComparisonKeys       = 2_048

	minTangleNodes = 2
	maxTangleNodes = 200_000
	maxTangleEdges = 500_000

	minTransitiveBoundaryDepth = 2
	maxTransitiveBoundaryDepth = 32
)

type cycleOptions struct {
	Profile string `json:"profile,omitempty"`
}

type tangleOptions struct {
	Profile    string   `json:"profile,omitempty"`
	MinNodes   *int     `json:"minNodes,omitempty"`
	MinEdges   *int     `json:"minEdges,omitempty"`
	MinDensity *float64 `json:"minDensity,omitempty"`
}

type boundaryOptions struct {
	Transitive bool `json:"transitive,omitempty"`
	MaxDepth   *int `json:"maxDepth,omitempty"`
}

func decodeRelationshipOptions(data jsontext.Value, dst any) error {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}

	return config.Decode(data, dst)
}

func parseCycleOptions(data jsontext.Value) (cycleOptions, error) {
	options := cycleOptions{Profile: profileGo}
	if err := decodeRelationshipOptions(data, &options); err != nil {
		return options, err
	}

	if options.Profile != profileGo && options.Profile != profileUpstream {
		return options, errors.New("module-cycle profile must be go or upstream")
	}

	return options, nil
}

func parseTangleOptions(data jsontext.Value) (tangleOptions, error) {
	options := tangleOptions{Profile: profileGo}
	if err := decodeRelationshipOptions(data, &options); err != nil {
		return options, err
	}

	if options.Profile != profileGo && options.Profile != profileUpstream {
		return options, errors.New("tangle profile must be go or upstream")
	}

	if options.Profile == profileUpstream && (options.MinNodes != nil || options.MinEdges != nil || options.MinDensity != nil) {
		return options, errors.New("tangle upstream profile has fixed thresholds")
	}

	if options.MinNodes != nil && (*options.MinNodes < minTangleNodes || *options.MinNodes > maxTangleNodes) {
		return options, fmt.Errorf("tangle minNodes must be between %d and %d", minTangleNodes, maxTangleNodes)
	}

	if options.MinEdges != nil && (*options.MinEdges < 1 || *options.MinEdges > maxTangleEdges) {
		return options, fmt.Errorf("tangle minEdges must be between 1 and %d", maxTangleEdges)
	}

	if options.MinDensity != nil && (*options.MinDensity < 0 || *options.MinDensity > 1) {
		return options, errors.New("tangle minDensity must be between 0 and 1")
	}

	return options, nil
}

func parseBoundaryOptions(data jsontext.Value) (boundaryOptions, error) {
	var options boundaryOptions
	if err := decodeRelationshipOptions(data, &options); err != nil {
		return options, err
	}

	if options.MaxDepth != nil && (!options.Transitive || *options.MaxDepth < minTransitiveBoundaryDepth || *options.MaxDepth > maxTransitiveBoundaryDepth) {
		return options, fmt.Errorf("cross-layer-access maxDepth requires transitive mode and must be between %d and %d",
			minTransitiveBoundaryDepth, maxTransitiveBoundaryDepth)
	}

	return options, nil
}

func validateGraphOptions(id string, data jsontext.Value) error {
	switch id {
	case ruleModuleCycle:
		_, err := parseCycleOptions(data)
		return err
	case ruleTangle:
		_, err := parseTangleOptions(data)
		return err
	case ruleLayerCycle:
		return decodeRelationshipOptions(data, &struct{}{})
	case ruleCrossLayerAccess:
		_, err := parseBoundaryOptions(data)
		return err
	default:
		return errors.New("unknown relationship rule")
	}
}

// graphRules evaluates one relationship rule over graphs from the same build
// profile. A configured policy that has no inputs can explicitly skip.
func graphRules(ctx context.Context, id string, packages, owners *graph.Graph, groups *GroupContext, cfg config.Config, data jsontext.Value) ([]analysis.Finding, []analysis.Item, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, false, err
	}

	var (
		findings []analysis.Finding
		err      error
	)

	switch id {
	case ruleModuleCycle:
		var options cycleOptions

		options, err = parseCycleOptions(data)
		if err == nil {
			findings, err = importCycles(ctx, packages, options.Profile == profileUpstream)
		}
	case ruleTangle:
		var options tangleOptions

		options, err = parseTangleOptions(data)
		if err == nil {
			findings, err = tangles(ctx, owners, options)
		}
	case ruleLayerCycle:
		if err := validateGraphOptions(id, data); err != nil {
			return nil, nil, false, err
		}

		if len(cfg.Groups) == 0 {
			return nil, nil, true, nil
		}

		if packages == nil || groups == nil || groups.packages != packages {
			return nil, nil, false, errors.New("layer cycle requires package and group graphs in the same build profile")
		}

		keepPreviousPath := slices.ContainsFunc(cfg.Suppressions, func(s config.Suppression) bool {
			return s.Rule == ruleLayerCycle && s.Path != ""
		})
		findings, err = layerCycles(ctx, groups, keepPreviousPath)
	case ruleCrossLayerAccess:
		options, err := parseBoundaryOptions(data)
		if err != nil {
			return nil, nil, false, err
		}

		if len(cfg.Boundaries) == 0 && cfg.Unmatched != config.UnmatchedWarn && cfg.Unmatched != config.UnmatchedError {
			return nil, nil, true, nil
		}

		if packages == nil || groups == nil || groups.packages != packages {
			return nil, nil, false, errors.New("cross-layer access requires group context for the package graph")
		}

		findings, err = checkBoundaries(ctx, groups, cfg, options)

		return findings, nil, false, err
	default:
		err = errors.New("unknown relationship rule")
	}

	return findings, nil, false, err
}

func importCycles(ctx context.Context, packages *graph.Graph, upstream bool) ([]analysis.Finding, error) {
	if packages == nil {
		return nil, errors.New("package graph is unavailable")
	}

	kind := "package-import"
	message := "Go package imports form a cycle in this build profile"

	include := packageImport
	if upstream {
		include = func(edge graph.Edge) bool { return edge.Kind == index.EdgeSymbolUse && edge.Certainty == graph.Direct }
	}

	selected, err := confirmedLocalGraph(ctx, packages, include)
	if err != nil {
		return nil, err
	}

	imports := selected
	if upstream {
		selected, err = siblingGraph(ctx, selected)
		if err != nil {
			return nil, err
		}

		kind = "module-subtree"
		message = "Symbol dependencies among sibling Go package subtrees form a cycle"
	}

	components, err := selected.StronglyConnected(ctx)
	if err != nil {
		return nil, err
	}

	var findings []analysis.Finding

	findingOf := make(map[string]int)

	for _, members := range components {
		focus := firstSelectedNode(selected, members)
		if focus == "" || len(members) == 1 && !slices.Contains(selected.Successors(members[0]), members[0]) {
			continue
		}

		finding, err := cycleFinding(ctx, selected, members, kind, message, analysis.Fact)
		if err != nil {
			return nil, err
		}

		if upstream {
			for _, member := range members {
				findingOf[member] = len(findings)
			}
		} else {
			finding.Package = focus
		}

		findings = append(findings, finding)
	}

	if upstream {
		err = addProjectedComparison(ctx, imports, findings, findingOf, include, func(edge graph.Edge) (string, string) {
			from, to, _ := siblingProjection(imports, edge)
			return from, to
		})
	}

	return findings, err
}

func firstSelectedNode(g *graph.Graph, members []string) string {
	for _, member := range members {
		node, _ := g.Node(member)
		if !node.ContextOnly && !node.External {
			return member
		}
	}

	return ""
}

func tangles(ctx context.Context, owners *graph.Graph, options tangleOptions) ([]analysis.Finding, error) {
	const (
		defaultMinNodes              = 3
		defaultMinEdges              = 4
		defaultMinDensity            = 0.35
		upstreamSinglePackageCeiling = 7
	)

	if owners == nil {
		return nil, errors.New("owner graph is unavailable")
	}

	selected, err := confirmedLocalGraph(ctx, owners, func(edge graph.Edge) bool { return edge.Certainty == graph.Direct })
	if err != nil {
		return nil, err
	}

	components, err := selected.StronglyConnected(ctx)
	if err != nil {
		return nil, err
	}

	minNodes, minEdges, minDensity := defaultMinNodes, defaultMinEdges, defaultMinDensity
	if options.MinNodes != nil {
		minNodes = *options.MinNodes
	}

	if options.MinEdges != nil {
		minEdges = *options.MinEdges
	}

	if options.MinDensity != nil {
		minDensity = *options.MinDensity
	}

	var findings []analysis.Finding

	for _, members := range components {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if len(members) < minTangleNodes {
			continue
		}

		metrics, err := selected.Metrics(ctx, members)
		if err != nil {
			return nil, err
		}

		homes := make(map[string]struct{})

		for _, member := range members {
			node, _ := selected.Node(member)
			if node.Package != "" {
				homes[node.Package] = struct{}{}
			}
		}

		threshold := minEdges
		if len(members) == minTangleNodes && minNodes == minTangleNodes && options.MinEdges == nil {
			// An opted-in mutual pair needs one direct edge in each direction.
			threshold = 2
		}

		matches := len(members) >= minNodes && metrics.Edges >= threshold && metrics.Density >= minDensity
		if options.Profile == profileUpstream {
			// Go requires methods to be declared in their receiver's
			// package. A reference's source package is its owner's home.
			matches = len(homes) > 1 || len(members) > upstreamSinglePackageCeiling
		}

		if !matches {
			continue
		}

		finding, err := cycleFinding(ctx, selected, members, "owner", "Owners have mutually reachable direct dependencies", analysis.Candidate)
		if err != nil {
			return nil, err
		}

		finding.Hypothesis = "Review which shared decisions require these owners to depend on one another."
		node, _ := selected.Node(members[0])
		finding.Package = node.Package
		finding.Metrics["edges"] = float64(metrics.Edges)
		finding.Metrics["density"] = metrics.Density
		finding.Metrics["reciprocity"] = metrics.Reciprocity
		finding.Metrics["ownerPackages"] = float64(len(homes))
		findings = append(findings, finding)
	}

	return findings, nil
}

func confirmedLocalGraph(ctx context.Context, source *graph.Graph, include func(graph.Edge) bool) (*graph.Graph, error) {
	nodes, edges := source.Nodes(), source.Edges()

	rebuild := false
	for _, node := range nodes {
		rebuild = rebuild || node.External
	}

	for _, edge := range edges {
		rebuild = rebuild || !include(edge)
	}

	if !rebuild {
		return source, ctx.Err()
	}

	builder, err := graph.NewBuilder(source.Profile(), graph.Limits{})
	if err != nil {
		return nil, err
	}

	for _, node := range nodes {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if !node.External {
			if err := builder.AddNode(node); err != nil {
				return nil, err
			}
		}
	}

	for _, edge := range edges {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		from, _ := source.Node(edge.From)

		to, _ := source.Node(edge.To)
		if include(edge) && !from.External && !to.External {
			if err := builder.MergeEdge(edge); err != nil {
				return nil, err
			}
		}
	}

	return builder.Build(ctx)
}

type cycleWitness struct {
	path               []string
	previousPath       []string
	anchorPackagePairs int
}

func cycleFinding(ctx context.Context, g *graph.Graph, members []string, scope, message string, category analysis.Category) (analysis.Finding, error) {
	path, err := g.Cycle(ctx, members)
	if err != nil {
		return analysis.Finding{}, err
	}

	return cycleFindingWithWitness(ctx, g, members, scope, message, category, cycleWitness{path: path})
}

func cycleFindingWithWitness(ctx context.Context, g *graph.Graph, members []string, scope, message string, category analysis.Category, witness cycleWitness) (analysis.Finding, error) {
	if len(witness.path) < 2 {
		return analysis.Finding{}, errors.New("confirmed cyclic component has no witness")
	}

	inside := make(map[string]struct{}, len(members))

	finding := analysis.Finding{
		Subject: members[0], Identity: scope, Message: message, Category: category, Confidence: analysis.Direct,
		Metrics: map[string]float64{
			analysis.MetricCycleMembers: float64(len(members)), analysis.MetricCycleWitnessLength: float64(len(witness.path) - 1),
		},
		Comparison: &analysis.Comparison{Version: analysis.ComparisonVersion, Complete: true},
	}
	for i, member := range members {
		if err := ctx.Err(); err != nil {
			return analysis.Finding{}, err
		}

		inside[member] = struct{}{}
		addComparisonKey(finding.Comparison, analysis.Fingerprint("cycle-member", member))

		if i < maxRelationshipEvidence {
			finding.Evidence = append(finding.Evidence, analysis.Evidence{
				Kind: analysis.EvidenceCycleMember, Subject: member, Profile: g.Profile(), Scope: scope, Certainty: analysis.Direct,
			})
		}
	}

	relationshipCount := 0

	var frequent []graph.Edge

	for _, member := range members {
		for _, edge := range g.Outgoing(member) {
			if err := ctx.Err(); err != nil {
				return analysis.Finding{}, err
			}

			if _, exists := inside[edge.To]; !exists || len(members) > 1 && edge.From == edge.To {
				continue
			}

			relationshipCount++

			addComparisonKey(finding.Comparison, relationshipKey(edge))

			at, _ := slices.BinarySearchFunc(frequent, edge, compareRelationshipFrequency)
			if at < maxRelationshipEvidence {
				frequent = slices.Insert(frequent, at, edge)
				frequent = frequent[:min(maxRelationshipEvidence, len(frequent))]
			}
		}
	}

	for _, edge := range frequent {
		evidence := edgeEvidence(g.Profile(), edge, analysis.EvidenceCycleRelationship, scope)
		evidence.Reason = edge.Kind + " relationship with " + strconv.Itoa(edge.Count) + " observations"
		finding.Evidence = append(finding.Evidence, evidence)
	}

	finding.Metrics[analysis.MetricCycleRelationships] = float64(relationshipCount)

	if witness.anchorPackagePairs > 0 {
		finding.Metrics[analysis.MetricCycleAnchorPackagePairs] = float64(witness.anchorPackagePairs)
	}

	finding.LegacySuppressionPath = legacyCycleSuppressionPath(g, scope, witness, finding.Evidence)

	addCycleWitness(&finding, g, scope, witness)

	if finding.Location == nil {
		finding.Location = firstLocatedEvidence(finding.Evidence)
	}

	return finding, ctx.Err()
}

func legacyCycleSuppressionPath(g *graph.Graph, scope string, witness cycleWitness, componentEvidence []analysis.Evidence) string {
	if len(witness.previousPath) == 0 || slices.Equal(witness.previousPath, witness.path) {
		return ""
	}

	var previous analysis.Finding

	addCycleWitness(&previous, g, scope, cycleWitness{path: witness.previousPath})

	location := previous.Location
	if location == nil {
		location = firstLocatedEvidence(componentEvidence)
	}

	if location == nil {
		return ""
	}

	return location.Path
}

func firstLocatedEvidence(evidence []analysis.Evidence) *analysis.Location {
	for _, entry := range evidence {
		if entry.Location != nil {
			return entry.Location
		}
	}

	return nil
}

func addCycleWitness(finding *analysis.Finding, g *graph.Graph, scope string, witness cycleWitness) {
	path := witness.path

	shownSteps := min(len(path)-1, maxRelationshipEvidence)
	for i := range shownSteps {
		for _, edge := range g.Outgoing(path[i]) {
			if edge.To != path[i+1] {
				continue
			}

			evidence := edgeEvidence(g.Profile(), edge, analysis.EvidenceCycleStep, scope)

			evidence.Order = i + 1
			if evidence.Subject != path[i] || evidence.Target != path[i+1] {
				evidence.PathFrom, evidence.PathTo = path[i], path[i+1]
			}

			evidence.Reason = "Witness step " + strconv.Itoa(i+1) + " of " + strconv.Itoa(len(path)-1) + " from " + path[i] + " to " + path[i+1]
			if i == 0 && witness.anchorPackagePairs > 0 {
				evidence.Reason += " · " + strconv.Itoa(witness.anchorPackagePairs) + " package pair(s)"
			}

			addLocatedEvidence(finding, evidence)

			break
		}
	}

	if shownSteps < len(path)-1 {
		finding.Evidence = append(finding.Evidence, analysis.Evidence{
			Kind: analysis.EvidenceCycleWitnessLimit, Subject: finding.Subject, Profile: g.Profile(), Scope: scope, Certainty: analysis.Direct,
			Reason: "Showing the first " + strconv.Itoa(shownSteps) + " witness edges of " + strconv.Itoa(len(path)-1),
		})
	}
}

func compareRelationshipFrequency(a, b graph.Edge) int {
	return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.From, b.From),
		cmp.Compare(a.To, b.To), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Certainty, b.Certainty))
}

func addLocatedEvidence(finding *analysis.Finding, evidence analysis.Evidence) {
	finding.Evidence = append(finding.Evidence, evidence)
	if evidence.Location == nil {
		return
	}

	if finding.Location == nil {
		finding.Location = evidence.Location
	} else {
		finding.Related = append(finding.Related, *evidence.Location)
	}
}

func relationshipKey(edge graph.Edge) string {
	return analysis.Fingerprint("relationship", edge.From, edge.To, edge.Kind, string(edge.Certainty))
}

func addComparisonKey(comparison *analysis.Comparison, key string) {
	if len(comparison.Keys) == maxComparisonKeys {
		comparison.Complete = false
		return
	}

	comparison.Keys = append(comparison.Keys, key)
}

func edgeEvidence(profile string, edge graph.Edge, kind, scope string) analysis.Evidence {
	evidence := analysis.Evidence{
		Kind: kind, Subject: edge.From, Target: edge.To, Profile: profile, Scope: scope, Certainty: analysis.Certainty(edge.Certainty),
		Reason: edge.Kind,
	}
	if len(edge.Sites) != 0 {
		site := edge.Sites[0]
		if site.Path != "" {
			evidence.Location = &analysis.Location{Path: site.Path, Line: site.Line, Column: site.Column}
		}

		if site.Origin != "" {
			evidence.Subject, evidence.Target = site.Origin, site.Target
		}
	}

	return evidence
}

func siblingGraph(ctx context.Context, source *graph.Graph) (*graph.Graph, error) {
	builder, err := graph.NewBuilder(source.Profile(), graph.Limits{})
	if err != nil {
		return nil, err
	}

	nodes := make(map[string]graph.Node)

	edges := source.Edges()
	for _, edge := range edges {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		left, right, module := siblingProjection(source, edge)
		if left == "" {
			continue
		}

		for _, branch := range [2]struct{ id, pkg string }{{left, edge.From}, {right, edge.To}} {
			node, exists := nodes[branch.id]
			if !exists {
				node = graph.Node{ID: branch.id, Module: module, ContextOnly: true}
			}

			original, _ := source.Node(branch.pkg)
			node.ContextOnly = node.ContextOnly && original.ContextOnly
			nodes[branch.id] = node
		}
	}

	for _, node := range nodes {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if err := builder.AddNode(node); err != nil {
			return nil, err
		}
	}

	for _, edge := range edges {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		left, right, _ := siblingProjection(source, edge)
		if left == "" {
			continue
		}

		if err := mergeProjectedEdge(builder, edge, left, right); err != nil {
			return nil, err
		}
	}

	return builder.Build(ctx)
}

func siblingProjection(source *graph.Graph, edge graph.Edge) (from, to, module string) {
	left, _ := source.Node(edge.From)

	right, _ := source.Node(edge.To)
	if left.Module == "" || left.Module != right.Module {
		return "", "", ""
	}

	from, to = siblingSubtrees(left.ID, right.ID, left.Module)

	return from, to, left.Module
}

func addProjectedComparison(ctx context.Context, source *graph.Graph, findings []analysis.Finding, findingOf map[string]int, include func(graph.Edge) bool, projectPair func(graph.Edge) (string, string)) error {
	if len(findings) == 0 {
		return ctx.Err()
	}

	for _, edge := range source.Edges() {
		if err := ctx.Err(); err != nil {
			return err
		}

		if !include(edge) {
			continue
		}

		from, to := projectPair(edge)
		if from == to {
			continue
		}

		i, cyclicFrom := findingOf[from]

		j, cyclicTo := findingOf[to]
		if cyclicFrom && cyclicTo && i == j {
			finding := &findings[i]
			addComparisonKey(finding.Comparison, analysis.Fingerprint("package-evidence", edge.From, edge.To, edge.Kind, string(edge.Certainty)))
			finding.Metrics["packageRelationships"]++
		}
	}

	return ctx.Err()
}

// siblingSubtrees returns the roots of the two import-path subtrees immediately
// below the endpoints' common ancestor. It returns empty roots if either
// endpoint is outside the module's subpackages or the paths do not diverge.
func siblingSubtrees(from, to, module string) (string, string) {
	prefix := module + "/"
	left, okLeft := strings.CutPrefix(from, prefix)

	right, okRight := strings.CutPrefix(to, prefix)
	if !okLeft || !okRight {
		return "", ""
	}

	leftParts, rightParts := strings.Split(left, "/"), strings.Split(right, "/")
	for i := range min(len(leftParts), len(rightParts)) {
		if leftParts[i] != rightParts[i] {
			return prefix + strings.Join(leftParts[:i+1], "/"), prefix + strings.Join(rightParts[:i+1], "/")
		}
	}

	return "", ""
}

func mergeProjectedEdge(builder *graph.Builder, edge graph.Edge, from, to string) error {
	if len(edge.Sites) == 0 {
		edge.Sites = []graph.Site{{Origin: edge.From, Target: edge.To}}
	} else {
		for i := range edge.Sites {
			if edge.Sites[i].Origin == "" {
				edge.Sites[i].Origin, edge.Sites[i].Target = edge.From, edge.To
			}
		}
	}

	edge.From, edge.To = from, to

	return builder.MergeEdge(edge)
}
