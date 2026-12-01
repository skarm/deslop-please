package rules

import (
	"context"
	"encoding/json/jsontext"
	"fmt"
	"runtime"
	"slices"
	"sync"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/graph"
	"github.com/skarm/deslop-please/internal/index"
	"github.com/skarm/deslop-please/internal/project"
)

const (
	cancelCheckInterval = 1024
	upstreamLayoutInput = "full Go source layout"
)

// Snapshot holds the read-only inputs available to rules for one Go build profile.
type Snapshot struct {
	Project *project.Project
	Index   *index.Index
	Graphs  index.Graphs
	Groups  *GroupContext

	UpstreamModules     *graph.Graph
	UpstreamModuleError error
}

// Selection holds a scan rule's effective descriptor and configured options.
type Selection struct {
	Descriptor
	Options    jsontext.Value
	override   analysis.Severity
	definition *ruleDefinition
}

// NeedsUpstreamModuleContext is true only for explicitly selected compatibility
// analysis, which computes modules from semantic references across the build.
func (s Selection) NeedsUpstreamModuleContext() bool {
	if s.ID != ruleModuleCycle {
		return false
	}

	options, err := parseCycleOptions(s.Options)

	return err == nil && options.Profile == profileUpstream
}

func definitionFor(selection Selection) ruleDefinition {
	if selection.definition != nil && selection.definition.ID == selection.ID {
		return *selection.definition
	}

	// Some callers construct selections directly instead of using Select.
	definition, _ := lookupRule(selection.ID)

	return definition
}

// Select resolves the rules enabled for a scan. A nonempty included list
// replaces the configured selection, and excluded rules are always removed.
func Select(cfg config.Config, included, excluded []string) ([]Selection, error) {
	var selected []Selection

	for d := range catalog {
		entry := cfg.Rules[d.ID]

		enabled := d.Default
		if entry.Enabled != nil {
			enabled = *entry.Enabled
		}

		if len(included) != 0 {
			enabled = slices.Contains(included, d.ID)
		}

		if !enabled || slices.Contains(excluded, d.ID) {
			continue
		}

		if d.Mode == modeReviewOnly {
			return nil, fmt.Errorf("%s is a review topic and cannot be selected for a scan", d.ID)
		}

		if !d.Available {
			return nil, fmt.Errorf("rule %s is pending", d.ID)
		}

		selection := Selection{Descriptor: d.descriptor(), Options: entry.Options, definition: &d}
		if selection.NeedsUpstreamModuleContext() {
			selection.Version = "2"
			selection.Requires = []string{analysis.CapabilitySemanticModuleContext}
		}

		if selection.ID == rulePassThroughParameter {
			options, err := parameterOptions(selection.Options)
			if err != nil {
				return nil, err
			}

			if options.Advisory {
				selection.Mode = modeDiagnostic
				selection.Severity = analysis.Info
			}
		}

		if entry.Severity != nil {
			selection.override = analysis.Severity(*entry.Severity)
		}

		selected = append(selected, selection)
	}

	return selected, nil
}

// firstMissingCapability checks the actual snapshot so developer tools and
// embedders do not need to duplicate the report's description of coverage.
func (s Snapshot) firstMissingCapability(required []string, needsUpstreamLayout bool) string {
	if needsUpstreamLayout && (s.Project == nil || s.Project.LayoutFiles == nil) {
		return upstreamLayoutInput
	}

	for _, capability := range required {
		switch capability {
		case analysis.CapabilityPackages:
			if s.Project != nil {
				continue
			}
		case analysis.CapabilityObservedImports:
			if s.Project != nil && s.Graphs.Packages != nil {
				continue
			}
		case analysis.CapabilityPackageGraph:
			if s.Project != nil && s.Project.Complete && s.Graphs.Packages != nil {
				continue
			}
		case analysis.CapabilityOwnerGraph:
			if s.Project != nil && s.Project.Complete && s.Graphs.Owners != nil {
				continue
			}
		case analysis.CapabilitySemanticIndex:
			if s.Project != nil && s.Project.Complete && s.Index != nil && s.Index.Complete {
				continue
			}
		case analysis.CapabilitySemanticModuleContext:
			if s.Project != nil && s.UpstreamModules != nil {
				continue
			}
		}

		return capability
	}

	return ""
}

type evaluation struct {
	status    analysis.RuleStatus
	findings  []analysis.Finding
	inventory []analysis.Item
	failed    bool
}

// Evaluate appends results in selection order and records unavailable inputs
// and rule failures in the report. It uses up to jobs workers, treating values
// below one as one.
func Evaluate(ctx context.Context, report *analysis.Report, snapshot Snapshot, cfg config.Config, selected []Selection, jobs int) error {
	results := make([]evaluation, len(selected))
	run := func(i int) {
		results[i] = evaluateRule(ctx, selected[i], snapshot, cfg)
	}

	workers := min(max(jobs, 1), runtime.GOMAXPROCS(0), len(selected))
	if workers == 1 {
		for i := range selected {
			if err := ctx.Err(); err != nil {
				return err
			}

			run(i)
		}
	} else if workers > 1 {
		queue := make(chan int)

		var group sync.WaitGroup
		for range workers {
			group.Go(func() {
				for i := range queue {
					if ctx.Err() == nil {
						run(i)
					}
				}
			})
		}

	feed:
		for i := range selected {
			select {
			case <-ctx.Done():
				break feed
			case queue <- i:
			}
		}

		close(queue)
		group.Wait()
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	for _, output := range results {
		report.Rules = append(report.Rules, output.status)
		report.Findings = append(report.Findings, output.findings...)

		report.Inventory = append(report.Inventory, output.inventory...)
		if output.failed {
			report.Status = analysis.Partial
		}
	}

	return nil
}

func evaluateRule(ctx context.Context, rule Selection, snapshot Snapshot, cfg config.Config) evaluation {
	definition := definitionFor(rule)

	required := rule.Requires
	if required == nil {
		definition.Mode = rule.Mode
		required = definition.requiredCapabilities()
	}

	result := evaluation{status: analysis.RuleStatus{ID: rule.ID, Version: rule.Version, Status: analysis.RuleRan}}
	if missing := snapshot.firstMissingCapability(required, rule.NeedsUpstreamLayoutContext()); missing != "" {
		result.status.Status = analysis.RuleSkippedIncomplete

		result.status.Reason = "required input unavailable: " + missing
		if missing == analysis.CapabilitySemanticModuleContext && snapshot.UpstreamModuleError != nil {
			result.status.Reason = snapshot.UpstreamModuleError.Error()
		}

		if missing == upstreamLayoutInput && snapshot.Project != nil && snapshot.Project.LayoutError != nil {
			result.status.Reason = snapshot.Project.LayoutError.Error()
		}

		result.failed = true

		return result
	}

	if definition.run == nil {
		result.status.Status = analysis.RuleFailed
		result.status.Reason = "rule implementation is unavailable"
		result.failed = true

		return result
	}

	findings, inventory, skipped, err := definition.run(ctx, rule, snapshot, cfg)
	if err != nil {
		result.status.Status = analysis.RuleFailed
		result.status.Reason = err.Error()
		result.failed = true
	} else if skipped {
		result.status.Status = analysis.RuleSkippedNotConfigured
		result.status.Reason = "required project policy is absent"
	}

	for n := range findings {
		f := &findings[n]

		f.RuleID, f.RuleVersion = rule.ID, rule.Version
		if f.Severity == "" {
			f.Severity = rule.Severity
		}

		if rule.override != "" {
			f.Severity = rule.override
		}

		f.Profiles = []string{snapshot.Project.Profile.ID}
		for j := range f.Evidence {
			if f.Evidence[j].Profile == "" {
				f.Evidence[j].Profile = snapshot.Project.Profile.ID
			}
		}
	}

	for n := range inventory {
		inventory[n].RuleID = rule.ID
		for j := range inventory[n].Evidence {
			if inventory[n].Evidence[j].Profile == "" {
				inventory[n].Evidence[j].Profile = snapshot.Project.Profile.ID
			}
		}
	}

	result.findings, result.inventory = findings, inventory

	return result
}

func runRelationships(ctx context.Context, rule Selection, s Snapshot, cfg config.Config) ([]analysis.Finding, []analysis.Item, bool, error) {
	switch rule.ID {
	case ruleModuleCycle:
		packages := s.Graphs.Packages
		if rule.NeedsUpstreamModuleContext() {
			if s.UpstreamModuleError != nil {
				return nil, nil, false, s.UpstreamModuleError
			}

			packages = s.UpstreamModules
		}

		return graphRules(ctx, rule.ID, packages, s.Graphs.Owners, s.Groups, cfg, rule.Options)
	case ruleTangle:
		options, err := parseTangleOptions(rule.Options)
		if err != nil {
			return nil, nil, false, err
		}

		owners := s.Graphs.Owners
		if options.Profile == profileUpstream {
			owners, err = index.BuildUpstreamOwners(ctx, s.Index, s.Project.Profile.ID)
			if err != nil {
				return nil, nil, false, err
			}
		}

		findings, err := tangles(ctx, owners, options)

		return findings, nil, false, err
	default:
		return graphRules(ctx, rule.ID, s.Graphs.Packages, s.Graphs.Owners, s.Groups, cfg, rule.Options)
	}
}

func runEncapsulation(ctx context.Context, rule Selection, s Snapshot, cfg config.Config) ([]analysis.Finding, []analysis.Item, bool, error) {
	return encapsulation(ctx, rule.ID, s.Index, cfg.Groups, rule.Options)
}

func runDepth(ctx context.Context, rule Selection, s Snapshot, _ config.Config) ([]analysis.Finding, []analysis.Item, bool, error) {
	findings, items, err := depth(ctx, rule.ID, s.Index, rule.Options)
	return findings, items, false, err
}

func runStructure(ctx context.Context, rule Selection, s Snapshot, _ config.Config) ([]analysis.Finding, []analysis.Item, bool, error) {
	items, err := structure(ctx, rule.ID, s.Project, s.Index, s.Graphs.Packages, s.Graphs.Owners, rule.Options)
	return nil, items, false, err
}

func runDecisions(ctx context.Context, rule Selection, s Snapshot, _ config.Config) ([]analysis.Finding, []analysis.Item, bool, error) {
	return decisionLeakage(ctx, s.Index, rule.Options)
}

func runSpecialization(ctx context.Context, rule Selection, s Snapshot, cfg config.Config) ([]analysis.Finding, []analysis.Item, bool, error) {
	findings, skipped, err := specialization(ctx, s, cfg, rule.Options)
	return findings, nil, skipped, err
}

func runParameters(ctx context.Context, rule Selection, s Snapshot, _ config.Config) ([]analysis.Finding, []analysis.Item, bool, error) {
	findings, items, err := parameterForwardingRule(ctx, s.Index, rule.Options)
	return findings, items, false, err
}

func runContract(ctx context.Context, _ Selection, s Snapshot, _ config.Config) ([]analysis.Finding, []analysis.Item, bool, error) {
	items, err := contractFacts(ctx, s.Index)
	return nil, items, false, err
}

func runConjoined(ctx context.Context, rule Selection, s Snapshot, cfg config.Config) ([]analysis.Finding, []analysis.Item, bool, error) {
	findings, err := conjoined(ctx, s.Index)
	if err != nil {
		return nil, nil, false, err
	}

	additional, _, _, err := workflowRules(ctx, rule, s, cfg)

	return append(findings, additional...), nil, false, err
}

func runRepetition(ctx context.Context, rule Selection, s Snapshot, _ config.Config) ([]analysis.Finding, []analysis.Item, bool, error) {
	findings, err := repetition(ctx, s.Index, rule.Options)
	return findings, nil, false, err
}

func runNearRepetition(ctx context.Context, rule Selection, s Snapshot, _ config.Config) ([]analysis.Finding, []analysis.Item, bool, error) {
	findings, err := nearRepetition(ctx, s.Index, rule.Options)
	return findings, nil, false, err
}

func runBranchRepetition(ctx context.Context, rule Selection, s Snapshot, _ config.Config) ([]analysis.Finding, []analysis.Item, bool, error) {
	findings, err := branchRepetition(ctx, s.Index, rule.Options)
	return findings, nil, false, err
}

func runPackageInventory(ctx context.Context, _ Selection, s Snapshot, _ config.Config) ([]analysis.Finding, []analysis.Item, bool, error) {
	items := make([]analysis.Item, 0, s.Project.PackageCount())

	for pkg := range s.Project.TargetPackages() {
		if err := ctx.Err(); err != nil {
			return nil, nil, false, err
		}

		items = append(items, analysis.Item{
			Kind: "package", Subject: pkg.ID, Package: pkg.ImportPath,
			Values: map[string]float64{"compiledFiles": float64(len(pkg.Files))}, Detail: pkg.Variant,
		})
	}

	if err := ctx.Err(); err != nil {
		return nil, nil, false, err
	}

	return nil, items, false, nil
}
