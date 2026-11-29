package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/baseline"
	"github.com/skarm/deslop-please/internal/report"
	"github.com/skarm/deslop-please/internal/rules"
)

const (
	baselineCreate = "create"
	baselineCheck  = "check"
	baselinePrune  = "prune"
)

func baselineCommand(ctx context.Context, args []string, out io.Writer) (int, error) {
	if len(args) == 0 || isHelpFlag(args[0]) {
		_, err := fmt.Fprintln(out, "Usage: deslop baseline create|check|prune [options]")
		return exitOK, err
	}

	mode := args[0]
	if !slices.Contains([]string{baselineCreate, baselineCheck, baselinePrune}, mode) {
		return exitError, errors.New("baseline command must be create, check or prune")
	}

	f := newFlags("baseline " + mode)

	var s scope
	if mode == baselineCheck {
		s.register(f)
	} else {
		s.registerProject(f)
		s.registerRules(f)
		f.StringVar(&s.format, flagFormat, report.FormatJSON, "snapshot format (json)")

		if mode == baselinePrune {
			f.StringVar(&s.baseline, "baseline", "", "input baseline to prune")
		}
	}

	if done, err := parse(f, args[1:], out); done || err != nil {
		return exitOK, err
	}

	if err := s.validateBaselineFlags(f, mode); err != nil {
		return exitError, err
	}

	return s.withAnalysis(ctx, f, func(ctx context.Context, r analysis.Report) (int, error) {
		return s.finishBaseline(ctx, out, mode, r)
	})
}

func (s *scope) finishBaseline(ctx context.Context, out io.Writer, mode string, r analysis.Report) (int, error) {
	var (
		base baseline.File
		err  error
	)

	switch mode {
	case baselineCheck:
		return s.checkBaseline(ctx, out, r)
	case baselineCreate:
		base, err = baseline.Create(r)
	case baselinePrune:
		base, err = baseline.Load(s.baseline)
		if err == nil {
			base, err = base.Prune(ctx, r)
		}
	}

	if err != nil {
		return exitError, err
	}

	if err := ctx.Err(); err != nil {
		return exitError, err
	}

	data, err := base.Marshal()
	if err != nil {
		return exitError, err
	}

	if err := s.write(ctx, out, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	}); err != nil {
		return exitError, err
	}

	return exitOK, nil
}

func (s *scope) checkBaseline(ctx context.Context, out io.Writer, r analysis.Report) (int, error) {
	// Invalid group selectors make the policy incomplete. Emit the requested
	// partial report before a scope mismatch can hide the configuration issue.
	if slices.ContainsFunc(r.Issues, func(issue analysis.Issue) bool {
		return issue.Kind == rules.IssueUnmatchedGroupSelector
	}) {
		return s.render(ctx, out, r)
	}

	base, err := baseline.Load(s.baseline)
	if err != nil {
		return exitError, err
	}

	if err := base.Apply(ctx, &r); err != nil {
		return exitError, err
	}

	return s.render(ctx, out, r)
}

func (s *scope) validateBaselineFlags(f *flag.FlagSet, mode string) error {
	if mode == baselineCheck && !slices.Contains([]string{report.FormatText, report.FormatJSON, report.FormatSARIF}, s.format) {
		return errors.New("baseline check format must be text, json or sarif")
	}

	if mode != baselineCheck && s.format != report.FormatJSON {
		return fmt.Errorf("baseline %s format must be json", mode)
	}

	if mode != baselineCreate && s.baseline == "" {
		return errors.New("baseline check and prune require --baseline")
	}

	explicitOutput := false

	f.Visit(func(option *flag.Flag) { explicitOutput = explicitOutput || option.Name == flagOutput })

	if mode != baselineCheck && !explicitOutput {
		return errors.New("baseline create and prune require explicit --output")
	}

	return nil
}
