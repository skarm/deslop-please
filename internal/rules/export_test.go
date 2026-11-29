package rules

import (
	"context"
	"encoding/json/jsontext"
	"maps"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/graph"
	"github.com/skarm/deslop-please/internal/index"
)

// These entry points expose individual rule stages to the external tests.
func Conjoined(ctx context.Context, i *index.Index) ([]analysis.Finding, error) {
	return conjoined(ctx, i)
}

func DecisionLeakage(ctx context.Context, i *index.Index, data jsontext.Value) ([]analysis.Finding, []analysis.Item, bool, error) {
	return decisionLeakage(ctx, i, data)
}

func ParameterForwardingRule(ctx context.Context, i *index.Index, data jsontext.Value) ([]analysis.Finding, []analysis.Item, error) {
	return parameterForwardingRule(ctx, i, data)
}

func Repetition(ctx context.Context, i *index.Index, data jsontext.Value) ([]analysis.Finding, error) {
	return repetition(ctx, i, data)
}

func Specialization(ctx context.Context, s Snapshot, cfg config.Config, data jsontext.Value) ([]analysis.Finding, bool, error) {
	return specialization(ctx, s, cfg, data)
}

func WorkflowRules(ctx context.Context, rule Selection, s Snapshot, cfg config.Config) ([]analysis.Finding, []analysis.Item, bool, error) {
	return workflowRules(ctx, rule, s, cfg)
}

func ContractFacts(ctx context.Context, i *index.Index) ([]analysis.Item, error) {
	return contractFacts(ctx, i)
}

func FindClones(ctx context.Context, i *index.Index, opts cloneOptions, hash func([]byte) string) ([]analysis.Finding, error) {
	return findClones(ctx, i, opts, hash)
}

func ParameterForwarding(ctx context.Context, i *index.Index, data jsontext.Value) ([]analysis.Item, error) {
	return parameterForwarding(ctx, i, data)
}

func Depth(ctx context.Context, id string, i *index.Index, options jsontext.Value) ([]analysis.Finding, []analysis.Item, error) {
	return depth(ctx, id, i, options)
}

func Encapsulation(ctx context.Context, id string, i *index.Index, cfg config.Config, options jsontext.Value) ([]analysis.Finding, []analysis.Item, bool, error) {
	return encapsulation(ctx, id, i, cfg.Groups, options)
}

func APILeaks(ctx context.Context, i *index.Index, cfg config.Config, opt apiLeakOptions, patterns []config.Pattern) ([]analysis.Finding, []analysis.Item, error) {
	return apiLeaks(ctx, i, cfg.Groups, opt, patterns)
}

func CheckBoundaries(ctx context.Context, groups *GroupContext, cfg config.Config, options boundaryOptions) ([]analysis.Finding, error) {
	return checkBoundaries(ctx, groups, cfg, options)
}

func DeniedGroup(boundary config.Boundary, target string) bool {
	return deniedGroup(boundary, target)
}

func GraphRules(ctx context.Context, id string, packages, owners *graph.Graph, groups *GroupContext, cfg config.Config, data jsontext.Value) ([]analysis.Finding, []analysis.Item, bool, error) {
	return graphRules(ctx, id, packages, owners, groups, cfg, data)
}

func FileMetrics(ctx context.Context, profile string, i *index.Index, opt structureOptions) ([]analysis.Item, error) {
	return fileMetrics(ctx, profile, i, opt)
}

func RunStructure(ctx context.Context, rule Selection, s Snapshot, cfg config.Config) ([]analysis.Finding, []analysis.Item, bool, error) {
	return runStructure(ctx, rule, s, cfg)
}

type CloneOptions = cloneOptions

type APILeakOptions = apiLeakOptions

type BoundaryOptions = boundaryOptions

type StructureOptions = structureOptions

const MaxRelationshipEvidence = maxRelationshipEvidence

const MaxComparisonKeys = maxComparisonKeys

func GroupMembership(groups *GroupContext) map[string]string {
	return maps.Clone(groups.membership)
}
