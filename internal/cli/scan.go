package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/baseline"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/index"
	"github.com/skarm/deslop-please/internal/project"
	"github.com/skarm/deslop-please/internal/report"
	"github.com/skarm/deslop-please/internal/rules"
)

func scan(ctx context.Context, args []string, out io.Writer) (int, error) {
	f := newFlags("scan")

	var s scope
	s.register(f)

	if done, err := parse(f, args, out); done || err != nil {
		return exitOK, err
	}

	if !slices.Contains([]string{report.FormatText, report.FormatJSON, report.FormatSARIF}, s.format) {
		return exitError, errors.New("scan format must be text, json or sarif")
	}

	return s.withAnalysis(ctx, f, func(ctx context.Context, r analysis.Report) (int, error) {
		if s.baseline != "" {
			base, err := baseline.Load(s.baseline)
			if err != nil {
				return exitError, err
			}

			if err := base.Apply(ctx, &r); err != nil {
				return exitError, err
			}
		}

		return s.render(ctx, out, r)
	})
}

func (s *scope) withAnalysis(ctx context.Context, f *flag.FlagSet, finish func(context.Context, analysis.Report) (int, error)) (int, error) {
	cfg, source, err := s.resolve(f)
	if err != nil {
		return exitError, err
	}

	selected, err := rules.Select(cfg, commaList(s.include), commaList(s.exclude))
	if err != nil {
		return exitError, err
	}

	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	r, err := s.analyze(ctx, cfg, source, selected)
	if err != nil {
		return exitError, err
	}

	return finish(ctx, r)
}

func (s *scope) analyze(ctx context.Context, cfg config.Config, source string, selected []rules.Selection) (analysis.Report, error) {
	options := s.projectOptions()
	options.LayoutContext = slices.ContainsFunc(selected, rules.Selection.NeedsUpstreamLayoutContext)

	r, snapshot, err := s.load(ctx, cfg, source, options, index.BuildRuleGraphs)
	if err != nil {
		return r, err
	}

	if slices.ContainsFunc(selected, rules.Selection.NeedsUpstreamModuleContext) {
		widened := loadUpstreamModules(ctx, &snapshot, s.patterns)
		if widened != nil {
			if err := checkCompilationOutput(ctx, widened, s.output); err != nil {
				return r, err
			}

			if !widened.Complete {
				r.Status = analysis.Partial
				r.Issues = appendProjectIssues(r.Issues, widened.Issues)
			}
		} else if snapshot.UpstreamModuleError != nil && s.partial && s.output != stdoutDestination {
			// A failed expanded load has no inventory to check against an
			// existing destination. New reports can still be written.
			if _, err := os.Lstat(s.output); !errors.Is(err, os.ErrNotExist) {
				return r, fmt.Errorf("cannot replace output without the expanded Go input inventory: %w", snapshot.UpstreamModuleError)
			}
		}

		if snapshot.UpstreamModules != nil {
			r.Coverage.Capabilities = append(r.Coverage.Capabilities, analysis.CapabilitySemanticModuleContext)
		}
	}

	if err := rules.Evaluate(ctx, &r, snapshot, cfg, selected, s.jobs); err != nil {
		return r, err
	}

	if err := r.Normalize(); err != nil {
		return r, err
	}

	for _, finding := range r.Findings {
		if finding.Hypothesis == "" {
			continue
		}

		hint := analysis.ReviewHint{RuleID: finding.RuleID, Subject: finding.Subject, Question: finding.Hypothesis}
		for _, evidence := range finding.Evidence {
			hint.EvidenceIDs = append(hint.EvidenceIDs, evidence.ID)
		}

		r.ReviewHints = append(r.ReviewHints, hint)
	}

	suppressions := slices.Clone(cfg.Suppressions)
	for i := range suppressions {
		suppressions[i].Subject = snapshot.Index.CanonicalSymbolID(suppressions[i].Subject)
	}

	if err := baseline.Suppress(ctx, &r, suppressions, s.asOf); err != nil {
		return r, err
	}

	if err := rules.SetDiagnosticScope(&r.Coverage, snapshot.Project, cfg, selected); err != nil {
		return r, err
	}

	return r, nil
}

// loadUpstreamModules supplies the compatibility graph without extending the
// selected report scope. The caller checks output safety against the second load.
func loadUpstreamModules(ctx context.Context, snapshot *rules.Snapshot, requestedPatterns []string) *project.Project {
	selected, semantic := snapshot.Project, snapshot.Index
	if !selected.Complete || !semantic.Complete {
		snapshot.UpstreamModuleError = errors.New("upstream module-cycle requires complete Go symbol information")
		return nil
	}

	widened, err := project.LoadProductionContext(ctx, selected, requestedPatterns)
	if err != nil {
		snapshot.UpstreamModuleError = err
		return widened
	}

	universe := selected
	if widened != nil {
		universe = widened

		semantic, err = index.Build(ctx, widened)
		if err != nil {
			snapshot.UpstreamModuleError = fmt.Errorf("upstream module-cycle context: %w", err)
			return widened
		}
	}

	snapshot.UpstreamModules, snapshot.UpstreamModuleError = index.BuildUpstreamModuleGraph(ctx, selected, universe, semantic)

	return widened
}

func (s *scope) render(ctx context.Context, out io.Writer, r analysis.Report) (int, error) {
	if err := ctx.Err(); err != nil {
		return exitError, err
	}

	if r.Status != analysis.Complete && !s.partial {
		return exitError, incomplete(r)
	}

	if s.output != stdoutDestination && s.baseline != "" && samePath(s.output, s.baseline) {
		return exitError, errors.New("report output cannot replace its input baseline")
	}

	if err := s.write(ctx, out, func(w io.Writer) error { return report.Write(w, s.format, r) }); err != nil {
		return exitError, err
	}

	if r.Status != analysis.Complete {
		return exitError, nil
	}

	threshold := analysis.Severity(s.failOn).Rank()

	for _, finding := range r.Findings {
		if finding.Suppression == analysis.SuppressionSuppressed {
			continue
		}

		if s.baseline != "" && finding.Baseline != analysis.BaselineNew && finding.Baseline != analysis.BaselineWorsened {
			continue
		}

		if threshold > 0 && finding.Severity.Rank() >= threshold {
			return exitFindings, nil
		}
	}

	return exitOK, nil
}
