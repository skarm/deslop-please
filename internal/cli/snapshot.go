package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"slices"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/index"
	"github.com/skarm/deslop-please/internal/project"
	"github.com/skarm/deslop-please/internal/rules"
)

func (s *scope) withGraphSnapshot(ctx context.Context, f *flag.FlagSet, finish func(context.Context, analysis.Report, rules.Snapshot, config.Config) (int, error)) (int, error) {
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

	return finish(ctx, r, snapshot, cfg)
}

func (s *scope) projectOptions() project.Options {
	return project.Options{
		Root: s.root, Patterns: s.patterns, Tags: s.tags, GOOS: s.goos, GOARCH: s.goarch,
		Tests: s.tests, Workspace: s.workspace, Offline: s.offline, Vendor: s.vendor,
	}
}

func (s *scope) load(ctx context.Context, cfg config.Config, source string, options project.Options, buildGraphs func(context.Context, *project.Project, *index.Index) (index.Graphs, error)) (analysis.Report, rules.Snapshot, error) {
	r := analysis.NewReport(version())

	p, err := project.Load(ctx, options)
	if err != nil {
		return r, rules.Snapshot{}, err
	}

	if err := checkCompilationOutput(ctx, p, s.output); err != nil {
		return r, rules.Snapshot{}, err
	}

	r.Coverage = analysis.Coverage{
		Profile: p.Profile.ID, GoVersion: p.Profile.GoVersion, ConfigSource: source,
		Patterns: slices.Clone(p.Patterns), Packages: []string{}, Capabilities: []string{analysis.CapabilityPackages},
		Build: &analysis.BuildProfile{
			GOOS: p.Profile.GOOS, GOARCH: p.Profile.GOARCH, Tags: append([]string{}, p.Profile.Tags...),
			Tests: p.Profile.Tests, Workspace: p.Profile.Workspace, Offline: p.Profile.Offline, Vendor: p.Profile.Vendor, CGO: p.Profile.CGO,
		},
	}
	for pkg := range p.TargetPackages() {
		r.Coverage.Packages = append(r.Coverage.Packages, pkg.ID)
	}

	for _, path := range p.CGOSkippedPackages {
		r.Coverage.SkippedPackages = append(r.Coverage.SkippedPackages, analysis.SkippedPackage{
			Package: path, Reason: "cgo is disabled (CGO_ENABLED=0)",
		})
	}

	r.Issues = appendProjectIssues(r.Issues, p.Issues)
	if !p.Complete {
		r.Status = analysis.Partial
	}

	if p.Complete {
		r.Coverage.Capabilities = append(r.Coverage.Capabilities, analysis.CapabilityTypedSyntax)
	}

	semantic, err := index.Build(ctx, p)
	if err != nil {
		return r, rules.Snapshot{}, err
	}

	graphs, err := buildGraphs(ctx, p, semantic)
	if err != nil {
		return r, rules.Snapshot{}, err
	}

	r.Coverage.Capabilities = append(r.Coverage.Capabilities, analysis.CapabilityObservedImports)
	if p.Complete {
		r.Coverage.Capabilities = append(r.Coverage.Capabilities, analysis.CapabilitySemanticIndex, analysis.CapabilityDependencyGraphs, analysis.CapabilityPackageGraph, analysis.CapabilityOwnerGraph)
	}

	groups, err := rules.BuildGroups(ctx, graphs.Packages, cfg)
	if err != nil {
		return r, rules.Snapshot{}, err
	}

	if s.strictGroups && p.Complete {
		issues, err := groups.UnmatchedSelectors(ctx, cfg.Groups)
		if err != nil {
			return r, rules.Snapshot{}, err
		}

		if len(issues) != 0 {
			r.Status = analysis.Partial
			r.Issues = append(r.Issues, issues...)

			if !s.partial {
				return r, rules.Snapshot{}, fmt.Errorf("analysis is incomplete: %s", issues[0].Message)
			}
		}
	}

	return r, rules.Snapshot{Project: p, Index: semantic, Graphs: graphs, Groups: groups}, nil
}

func appendProjectIssues(dst []analysis.Issue, issues []project.Issue) []analysis.Issue {
	for _, issue := range issues {
		var location *analysis.Location
		if issue.Path != "" && issue.Line > 0 && issue.Column > 0 {
			location = &analysis.Location{Path: issue.Path, Line: issue.Line, Column: issue.Column}
		}

		dst = append(dst, analysis.Issue{Kind: issue.Kind, Package: issue.Package, Location: location, Message: issue.Message})
	}

	return dst
}

func incomplete(r analysis.Report) error {
	if len(r.Issues) > 0 {
		return fmt.Errorf("analysis is incomplete: %s (use --partial for the report)", r.Issues[0].Message)
	}

	for _, rule := range r.Rules {
		if rule.Status == analysis.RuleFailed || rule.Status == analysis.RuleSkippedIncomplete {
			return fmt.Errorf("analysis is incomplete: %s: %s", rule.ID, rule.Reason)
		}
	}

	return errors.New("analysis is incomplete; use --partial for the report")
}
