// Package rules provides the built-in architectural checks and their configuration.
package rules

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"slices"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
)

// Descriptor describes a built-in rule or review topic and its default behavior.
type Descriptor struct {
	ID         string            `json:"id"`
	Version    string            `json:"version"`
	Mode       string            `json:"mode"`
	Severity   analysis.Severity `json:"severity,omitempty"`
	Default    bool              `json:"enabledByDefault"`
	Available  bool              `json:"available"`
	Summary    string            `json:"summary"`
	Categories []string          `json:"categories"`
	Requires   []string          `json:"requires"`
}

const (
	modeDiagnostic = "diagnostic"
	modeInventory  = "inventory"
	modeReviewOnly = "review-only"

	profileGo       = "go"
	profileUpstream = "upstream"

	categoryInventory = "inventory"
)

const (
	ruleAPILeak               = "api-leak"
	ruleBranchRepetition      = "branch-repetition"
	ruleCallerWorkflow        = "caller-workflow"
	ruleConjoinedFunctions    = "conjoined-functions"
	ruleCrossLayerAccess      = "cross-layer-access"
	ruleDecisionLeakage       = "decision-leakage"
	ruleDeepNesting           = "deep-nesting"
	ruleDependencyHub         = "dependency-hub"
	ruleFieldLeak             = "field-leak"
	ruleFragmentedPackage     = "fragmented-package"
	ruleGodPackage            = "god-package"
	ruleGodType               = "god-type"
	ruleInterfaceBloat        = "interface-bloat"
	ruleLayerCycle            = "layer-cycle"
	ruleLongFile              = "long-file"
	ruleLowCohesion           = "low-cohesion"
	ruleModuleCycle           = "module-cycle"
	ruleNearRepetition        = "near-repetition"
	ruleOverAbstraction       = "over-abstraction"
	ruleOverexposure          = "overexposure"
	rulePassThrough           = "pass-through"
	rulePassThroughParameter  = "pass-through-parameter"
	ruleShallowModule         = "shallow-module"
	ruleSpecialGeneralMixture = "special-general-mixture"
	ruleTangle                = "tangle"
	ruleTemporalDecomposition = "temporal-decomposition"
	ruleWideDirectory         = "wide-directory"
)

type ruleDefinition struct {
	Descriptor
	// Inline metadata avoids allocating slices for rules a lookup skips.
	categories         [2]string
	requires           [3]string
	explanation        string
	validate           func(string, jsontext.Value) error
	run                func(context.Context, Selection, Snapshot, config.Config) ([]analysis.Finding, []analysis.Item, bool, error)
	usesDecisionPolicy bool
}

const (
	workflowExplanation  = "Uses resolved straight-line calls. Length, caller count and per-owner budgets are configurable. overexposure uses explicit commonScenarios with optionalSlots or repeated setup. temporal-decomposition also needs shared representation observations or a configured decision."
	sizeExplanation      = "Records source metrics in the selected build profile. advisory enables threshold navigation. The upstream profile of long-file and wide-directory retains the original numeric boundaries. Source size stays outside fail-on."
	structureExplanation = "Records structural facts about coupling, delegation, surface area or components. Use the underlying relationships and caller context during review."
)

// catalog binds each public rule ID to its metadata, validation, and execution.
func catalog(yield func(ruleDefinition) bool) {
	for _, rule := range [...]ruleDefinition{
		{
			ID: ruleAPILeak, Version: "2", Available: true, Default: true, Mode: modeDiagnostic, Severity: analysis.Warning, Summary: "Check configured public API boundaries.",
			categories:  [2]string{string(analysis.Fact), string(analysis.Candidate)},
			explanation: "Requires an exported API and resolved types. Configure forbiddenPackages or forbiddenGroups for policy findings. Set accessorCandidates to collect advisory candidates for direct mutable field accessors.",
			validate:    validateEncapsulationOptions, run: runEncapsulation,
		},
		{
			ID: ruleBranchRepetition, Version: "1", Available: true, Mode: modeDiagnostic, Severity: analysis.Info, Summary: "Find repeated typed statements in sibling branches.",
			explanation: "Compares typed statement windows in alternatives of one if chain, switch, or type switch. Statement limits and search budgets follow the repetition options.",
			validate:    validateRepetitionOptions, run: runBranchRepetition,
		},
		{
			ID: ruleCallerWorkflow, Version: "1", Available: true, Mode: modeInventory, Summary: "Record repeated sequences of directly resolved calls.",
			explanation: workflowExplanation,
			validate:    validateWorkflowOptions, run: workflowRules,
		},
		{
			ID: ruleConjoinedFunctions, Version: "2", Available: true, Mode: modeDiagnostic, Severity: analysis.Info, Summary: "Find direct calls with shared representation knowledge.",
			explanation: "Looks for direct callers and callees that access common representation field declarations, or repeated workflows that share a configured decision. Review the state invariants and caller lifecycle to establish whether the coupling is intentional.",
			run:         runConjoined, usesDecisionPolicy: true,
		},
		{
			ID: "contract", Version: "1", Available: true, Mode: modeInventory, Summary: "Record observed documentation and signature facts.",
			explanation: "Records attached GoDoc, resolved local links to private declarations and observable signature or call facts. Written obligations and naming require contextual review.",
			run:         runContract,
		},
		{
			ID: ruleCrossLayerAccess, Version: "1", Default: true, Available: true, Mode: modeDiagnostic, Severity: analysis.Warning, Summary: "Check imports against configured group boundaries.",
			categories: [2]string{string(analysis.Fact)}, requires: [3]string{analysis.CapabilityPackageGraph},
			explanation: "Requires configured groups and direct import metadata. Deny takes precedence. Set transitive to true to search bounded paths, with maxDepth controlling the search distance.",
			validate:    validateGraphOptions, run: runRelationships,
		},
		{
			ID: ruleDecisionLeakage, Version: "2", Available: true, Mode: modeDiagnostic, Severity: analysis.Info, Summary: "Locate configured design decisions shared across owners.",
			explanation: "Matches configured decisions by owner, allowedConsumers and anchors for references, typed predicates, argument literals or struct tags. Locations and stable symbol identifiers remain visible while literal values stay internal.",
			validate:    validateKnowledgeOptions, run: runDecisions,
		},
		{
			ID: ruleDeepNesting, Version: "1", Available: true, Default: true, Mode: modeInventory, Summary: "Measure directory depth relative to the Go module.",
			explanation: sizeExplanation,
			validate:    validateStructureOptions, run: runStructure,
		},
		{
			ID: ruleDependencyHub, Version: "1", Available: true, Default: true, Mode: modeInventory, Summary: "Measure incoming and outgoing package dependencies.",
			requires:    [3]string{analysis.CapabilityPackageGraph},
			explanation: structureExplanation,
			validate:    validateStructureOptions, run: runStructure,
		},
		{
			ID: ruleFieldLeak, Version: "2", Available: true, Default: true, Mode: modeDiagnostic, Severity: analysis.Info, Summary: "Find state access across representation owners.",
			explanation: "Requires resolved fields, owning types and access sites. The Go profile uses boundary, minReadOwners and representationFields. The upstream profile also requires working receiver logic, untouched value-bearing state and checks for proven SCC peers. Mutable storage evidence can support an advisory candidate. An exposed data transfer object can be an intentional contract.",
			validate:    validateEncapsulationOptions, run: runEncapsulation,
		},
		{
			ID: ruleFragmentedPackage, Version: "1", Available: true, Default: true, Mode: modeInventory, Summary: "Record small package surfaces and delegation.",
			explanation: structureExplanation,
			validate:    validateStructureOptions, run: runStructure,
		},
		{
			ID: ruleGodPackage, Version: "1", Available: true, Default: true, Mode: modeInventory, Summary: "Record package surface, implementation size and coupling.",
			requires:    [3]string{analysis.CapabilitySemanticIndex, analysis.CapabilityPackageGraph, analysis.CapabilityOwnerGraph},
			explanation: structureExplanation,
			validate:    validateStructureOptions, run: runStructure,
		},
		{
			ID: ruleGodType, Version: "1", Available: true, Default: true, Mode: modeInventory, Summary: "Record named type surface and shared field use.",
			explanation: structureExplanation,
			validate:    validateStructureOptions, run: runStructure,
		},
		{
			ID: ruleInterfaceBloat, Version: "1", Available: true, Default: true, Mode: modeDiagnostic, Severity: analysis.Info, Summary: "Compare observed interface use across consumer packages.",
			explanation: "Requires resolved interface methods and calls from multiple consumer packages. Options are minMethods, minConsumers and maxUsedFraction. Consumers outside the selected scope can rely on additional methods.",
			validate:    validateDepthOptions, run: runDepth,
		},
		{
			ID: ruleLayerCycle, Version: "1", Default: true, Available: true, Mode: modeDiagnostic, Severity: analysis.Info, Summary: "Find reciprocal dependencies between configured groups.",
			categories: [2]string{string(analysis.Fact)}, requires: [3]string{analysis.CapabilityPackageGraph},
			explanation: "Requires configured package groups and resolved imports. The group graph retains contributing package imports even when the Go package graph is acyclic.",
			validate:    validateGraphOptions, run: runRelationships,
		},
		{
			ID: ruleLongFile, Version: "1", Available: true, Default: true, Mode: modeInventory, Summary: "Measure source lines and executable statements.",
			explanation: sizeExplanation,
			validate:    validateStructureOptions, run: runStructure,
		},
		{
			ID: ruleLowCohesion, Version: "1", Available: true, Default: true, Mode: modeInventory, Summary: "Find connected components of related package owners.",
			requires:    [3]string{analysis.CapabilitySemanticIndex, analysis.CapabilityOwnerGraph},
			explanation: structureExplanation,
			validate:    validateStructureOptions, run: runStructure,
		},
		{
			ID: ruleModuleCycle, Version: "1", Default: true, Available: true, Mode: modeDiagnostic, Severity: analysis.Info, Summary: "Find import cycles in the selected build profile.",
			categories: [2]string{string(analysis.Fact)}, requires: [3]string{analysis.CapabilityObservedImports},
			explanation: "Requires the package import graph. Go import cycles are build errors and keep the report partial. The profile option accepts go or upstream. The upstream profile projects resolved symbol references onto sibling package paths within the same module. A narrow scan selects which cycles to report and preserves the surrounding production context.",
			validate:    validateGraphOptions, run: runRelationships,
		},
		{
			ID: ruleNearRepetition, Version: "1", Available: true, Mode: modeDiagnostic, Severity: analysis.Info, Summary: "Find repeated typed statements with one additional call.",
			explanation: "Compares sequences of 5 to 20 typed statements in independent functions. One fragment has a directly resolved, standalone call in the middle. maxVariants and maxPairs bound the search.",
			validate:    validateNearRepetitionOptions, run: runNearRepetition,
		},
		{
			ID: ruleOverAbstraction, Version: "1", Available: true, Default: true, Mode: modeInventory, Summary: "Measure directly observed delegation chains.",
			explanation: structureExplanation,
			validate:    validateStructureOptions, run: runStructure,
		},
		{
			ID: ruleOverexposure, Version: "2", Available: true, Mode: modeDiagnostic, Severity: analysis.Info, Summary: "Find repeated client setup in configured common scenarios.",
			explanation: workflowExplanation,
			validate:    validateWorkflowOptions, run: workflowRules,
		},
		{
			ID: "package-inventory", Version: "1", Default: true, Available: true, Mode: modeInventory, Summary: "Record packages in the selected build profile.",
			requires:    [3]string{analysis.CapabilityPackages},
			explanation: "Requires package metadata. Reports selected packages and compiled source counts. The report identifies incomplete loading separately.",
			run:         runPackageInventory,
		},
		{
			ID: rulePassThrough, Version: "1", Available: true, Default: true, Mode: modeDiagnostic, Severity: analysis.Info, Summary: "Find wrappers that directly forward their contract and have observed callers.",
			explanation: "Requires resolved direct delegation and a visible caller. minDelegates and minFraction control aggregation by owner. Stable facades and compatibility entry points may justify forwarding.",
			validate:    validateDepthOptions, run: runDepth,
		},
		{
			ID: rulePassThroughParameter, Version: "1", Available: true, Mode: modeInventory, Summary: "Trace directly forwarded parameter slots.",
			categories:  [2]string{categoryInventory, string(analysis.Candidate)},
			explanation: "Records minIntermediate or more forwarding steps up to maxDepth. Direct non-variadic slots are traced by semantic identity. Context and transaction chains are observations for review. Set advisory to true to report a candidate for other chains whose terminal use is observed.",
			validate:    validateWorkflowOptions, run: runParameters,
		},
		{
			ID: "repetition", Version: "3", Available: true, Mode: modeDiagnostic, Severity: analysis.Info, Summary: "Find structurally equivalent typed statements.",
			explanation: "Compares bounded typed statement windows with scope-aware local identity. minStatements, maxStatements, maxWindowsPerOwner, maxOccurrencesPerGroup and maxComparisons bound the search. Review whether equivalent sequences share a reason to change.",
			validate:    validateRepetitionOptions, run: runRepetition,
		},
		{ID: "review-comments", Version: "1", Available: true, Mode: modeReviewOnly, Summary: "Review whether comments preserve the information callers and maintainers need.", explanation: "Read the contract from the caller's perspective. Check what the comment adds, including error semantics, units or ownership. Review whether references to implementation details support a genuine obligation. See docs/review.md."},
		{ID: "review-error-contract", Version: "1", Available: true, Mode: modeReviewOnly, Summary: "Review recovery obligations and meaningful errors at the boundary.", explanation: "Identify which failures callers must distinguish, including cancellation, permission denial and conflicts. Compare idempotence or local recovery with explicitly returning the failure. Test errors.Is and any resource guarantees. See docs/review.md."},
		{ID: "review-naming", Version: "1", Available: true, Mode: modeReviewOnly, Summary: "Review names against responsibility, scope, and reader expectations.", explanation: "Use the reader's scope and the responsibility of the named unit. A short Go identifier can be clear within a short scope. If several descriptions compete, review whether the abstraction has multiple responsibilities. See docs/review.md."},
		{ID: "review-obviousness", Version: "1", Available: true, Mode: modeReviewOnly, Summary: "Review whether callers can predict behavior from the contract.", explanation: "Start with a concrete call site. Check hidden ordering, defaults, cleanup or cross-package decisions against the public contract. Use semantic facts as evidence during review. See docs/review.md."},
		{
			ID: ruleShallowModule, Version: "1", Available: true, Default: true, Mode: modeDiagnostic, Severity: analysis.Info, Summary: "Inspect callable surface and delegation as depth evidence.",
			explanation: "Records independent surface and implementation measures. Use profile upstream for the shown/hidden compatibility threshold or accessorCandidates to inspect trivial accessors. Review which decisions the API hides for callers.",
			validate:    validateDepthOptions, run: runDepth,
		},
		{
			ID: ruleSpecialGeneralMixture, Version: "1", Available: true, Mode: modeDiagnostic, Severity: analysis.Warning, Summary: "Check dependency direction between general and specialized groups.",
			categories: [2]string{string(analysis.Fact)}, requires: [3]string{analysis.CapabilityPackageGraph, analysis.CapabilitySemanticIndex},
			explanation: "Checks explicit genericGroups and specializedGroups against package imports. exemptions record allowed boundaries with a reason.",
			validate:    validateKnowledgeOptions, run: runSpecialization,
		},
		{
			ID: ruleTangle, Version: "1", Default: true, Available: true, Mode: modeDiagnostic, Severity: analysis.Info, Summary: "Find strongly connected clusters of architectural owners.",
			requires:    [3]string{analysis.CapabilitySemanticIndex, analysis.CapabilityOwnerGraph},
			explanation: "Requires the semantic owner graph. The Go profile checks strongly connected components using minNodes, minEdges and minDensity. Evidence includes a cycle and the retained relationship sites. The upstream profile uses the 7/8 boundary and module spread.",
			validate:    validateGraphOptions, run: runRelationships,
		},
		{
			ID: ruleTemporalDecomposition, Version: "1", Available: true, Mode: modeDiagnostic, Severity: analysis.Info, Summary: "Find repeated workflows that share a design decision.",
			explanation: workflowExplanation,
			validate:    validateWorkflowOptions, run: workflowRules, usesDecisionPolicy: true,
		},
		{
			ID: ruleWideDirectory, Version: "1", Available: true, Default: true, Mode: modeInventory, Summary: "Measure directory breadth for the selected compilation.",
			explanation: sizeExplanation,
			validate:    validateStructureOptions, run: runStructure,
		},
	} {
		if !yield(rule) {
			return
		}
	}
}

// List returns the descriptors of all built-in rules and review topics.
func List() []Descriptor {
	var descriptors []Descriptor

	for rule := range catalog {
		descriptors = append(descriptors, rule.descriptor())
	}

	return descriptors
}

// Lookup returns the descriptor for id and reports whether it exists.
func Lookup(id string) (Descriptor, bool) {
	if rule, ok := lookupRule(id); ok {
		return rule.descriptor(), true
	}

	return Descriptor{}, false
}

// Explain summarizes a rule's evidence, options, and scope of inference.
// It returns an empty string for an unknown ID.
func Explain(id string) string {
	rule, _ := lookupRule(id)
	return rule.explanation
}

func lookupRule(id string) (ruleDefinition, bool) {
	for rule := range catalog {
		if rule.ID == id {
			return rule, true
		}
	}

	return ruleDefinition{}, false
}

func (rule ruleDefinition) descriptor() Descriptor {
	d := rule.Descriptor
	if d.Mode == modeReviewOnly {
		d.Categories = []string{"review"}
		d.Requires = []string{}

		return d
	}

	switch {
	case rule.categories[0] != "":
		d.Categories = catalogStrings(rule.categories[:])
	case d.Mode == modeInventory:
		d.Categories = []string{categoryInventory}
	default:
		d.Categories = []string{string(analysis.Candidate)}
	}

	d.Requires = rule.requiredCapabilities()

	return d
}

func (rule ruleDefinition) requiredCapabilities() []string {
	if rule.Mode == modeReviewOnly {
		return []string{}
	}

	if rule.requires[0] == "" {
		return []string{analysis.CapabilitySemanticIndex}
	}

	return catalogStrings(rule.requires[:])
}

// catalogStrings copies the entries from a fixed list with trailing empty slots.
func catalogStrings(values []string) []string {
	if end := slices.Index(values, ""); end >= 0 {
		values = values[:end]
	}

	return slices.Clone(values)
}

// ValidateOptions checks the JSON options supported by a built-in scan rule.
func ValidateOptions(id string, data jsontext.Value) error {
	rule, ok := lookupRule(id)
	if !ok {
		return errors.New("unknown rule identifier")
	}

	if rule.Mode == modeReviewOnly {
		return fmt.Errorf("%s is a review topic and cannot be configured as a scan rule", id)
	}

	if rule.validate != nil {
		return rule.validate(id, data)
	}

	body := bytes.TrimSpace(data)
	if len(body) == 0 || len(body) >= 2 && body[0] == '{' && body[len(body)-1] == '}' &&
		len(bytes.TrimSpace(body[1:len(body)-1])) == 0 {
		return nil
	}

	return fmt.Errorf("rule %s has no supported options", id)
}

// ValidateGroupOptions checks references from configured rule options to
// architecture groups. Scans check them when the corresponding rule runs.
func ValidateGroupOptions(cfg config.Config) error {
	api, _, err := readAPILeakOptions(cfg.Rules[ruleAPILeak].Options)
	if err != nil {
		return err
	}

	if err := api.validateGroups(cfg.Groups); err != nil {
		return err
	}

	special, err := parseSpecialization(cfg.Rules[ruleSpecialGeneralMixture].Options)
	if err != nil {
		return err
	}

	return special.validateGroups(cfg.Groups)
}

func validateRepetitionOptions(_ string, data jsontext.Value) error {
	_, err := repetitionOptions(data)
	return err
}

func validateNearRepetitionOptions(_ string, data jsontext.Value) error {
	_, err := parseNearRepetitionOptions(data)
	return err
}
