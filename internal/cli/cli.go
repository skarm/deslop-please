// Package cli implements the command line and its exit-code contract.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/project"
	"github.com/skarm/deslop-please/internal/report"
	"github.com/skarm/deslop-please/internal/rules"
)

const (
	exitOK          = 0
	exitFindings    = 1
	exitError       = 2
	exitInterrupted = 130
)

// These flag names are also used to detect explicit overrides.
const (
	flagConfig       = "config"
	flagOutput       = "output"
	flagFormat       = "format"
	flagFailOn       = "fail-on"
	flagGOOS         = "goos"
	flagGOARCH       = "goarch"
	flagTags         = "tags"
	flagTimeout      = "timeout"
	flagJobs         = "jobs"
	flagTests        = "tests"
	flagWorkspace    = "workspace"
	flagPartial      = "partial"
	flagOffline      = "offline"
	flagVendor       = "vendor"
	flagStrictGroups = "strict-groups"
)

const usage = `Usage: deslop <command> [options]

Commands:
  scan [options] [--] [PATTERN ...]
  baseline create|check|prune [options]
  graph [--kind packages|symbols|owners|groups] [--format json|dot] [options]
  graph --kind calls [--format json|yaml|svg] [--symbol NAME|ID [--depth N]] [options]
  graph diff --before FILE --after FILE [--format text|json] [--output FILE]
  impact --symbol ID [--kind symbols|packages|owners] [options]
  impact --diff PATCH_OR_DASH [options]
  rules list [--format text|json]
  rules explain RULE_ID
  config validate [--root DIR] [--config FILE]
  version [--format text|json]

Place flags before positional arguments. Use <command> --help for options.
`

func version() string {
	if releaseVersion != "" {
		return releaseVersion
	}

	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}

	return "devel"
}

// Run executes the CLI with arguments that exclude the program name. It writes
// command output to out, reports errors to stderr, and returns the exit status.
func Run(ctx context.Context, args []string, out, stderr io.Writer) int {
	return RunWithInput(ctx, args, nil, out, stderr)
}

// RunWithInput executes the CLI with an input stream for commands that read stdin.
// The caller owns in and may need to unblock a pending read after cancellation.
func RunWithInput(ctx context.Context, args []string, in io.Reader, out, stderr io.Writer) int {
	status, err := exitError, ctx.Err()
	if err == nil {
		status, err = dispatch(ctx, args, in, out)
	}

	ctxErr := ctx.Err()
	if errors.Is(ctxErr, context.Canceled) {
		return exitInterrupted
	}

	if err == nil {
		err = ctxErr
	}

	if err != nil {
		// This path already returns a failure status for the command.
		_, _ = fmt.Fprintln(stderr, "deslop:", err)
		return exitError
	}

	return status
}

func dispatch(ctx context.Context, args []string, in io.Reader, out io.Writer) (int, error) {
	if len(args) == 0 || args[0] == "help" || isHelpFlag(args[0]) {
		_, err := io.WriteString(out, usage)
		return exitOK, err
	}

	command, args := args[0], args[1:]
	switch command {
	case "version":
		return exitOK, showVersion(args, out)
	case "rules":
		return exitOK, showRules(args, out)
	case "config":
		return exitOK, validateConfig(args, out)
	case "scan":
		return scan(ctx, args, out)
	case "graph":
		return graphCommand(ctx, args, out)
	case "baseline":
		return baselineCommand(ctx, args, out)
	case "impact":
		return impactCommand(ctx, args, in, out)
	default:
		return exitError, errors.New("unknown command; see deslop --help")
	}
}

func isHelpFlag(arg string) bool {
	return arg == "-h" || arg == "--help" || arg == "-help"
}

func newFlags(name string) *flag.FlagSet {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(io.Discard)

	return f
}

func parse(f *flag.FlagSet, args []string, out io.Writer) (bool, error) {
	err := f.Parse(args)
	if !errors.Is(err, flag.ErrHelp) {
		return false, err
	}

	if _, err := fmt.Fprintf(out, "Usage: deslop %s [options]\n", f.Name()); err != nil {
		return true, err
	}

	var writeErr error

	f.VisitAll(func(option *flag.Flag) {
		if writeErr == nil {
			_, writeErr = fmt.Fprintf(out, "  --%-15s %s\n", option.Name, option.Usage)
		}
	})

	return true, writeErr
}

func showVersion(args []string, out io.Writer) error {
	f := newFlags("version")

	format := f.String(flagFormat, report.FormatText, "text or json")
	if done, err := parse(f, args, out); done || err != nil {
		return err
	}

	if f.NArg() != 0 || !slices.Contains([]string{report.FormatText, report.FormatJSON}, *format) {
		return errors.New("usage: deslop version [--format text|json]")
	}

	if *format == report.FormatJSON {
		return json.NewEncoder(out).Encode(struct {
			Version string `json:"version"`
			Go      string `json:"go"`
		}{version(), runtime.Version()})
	}

	_, err := fmt.Fprintf(out, "deslop %s (%s)\n", version(), runtime.Version())

	return err
}

func showRules(args []string, out io.Writer) error {
	if len(args) == 0 || isHelpFlag(args[0]) {
		_, err := fmt.Fprintln(out, "Usage: deslop rules list [--format text|json] | rules explain RULE_ID")
		return err
	}

	switch args[0] {
	case "list":
		f := newFlags("rules list")

		format := f.String(flagFormat, report.FormatText, "text or json")
		if done, err := parse(f, args[1:], out); done || err != nil {
			return err
		}

		if f.NArg() != 0 || !slices.Contains([]string{report.FormatText, report.FormatJSON}, *format) {
			return errors.New("usage: deslop rules list [--format text|json]")
		}

		if *format == report.FormatJSON {
			return json.NewEncoder(out).Encode(rules.List())
		}

		for _, rule := range rules.List() {
			status := rule.Mode
			if !rule.Available {
				status = "pending"
			}

			if _, err := fmt.Fprintf(out, "%-25s %-11s %s\n", rule.ID, status, rule.Summary); err != nil {
				return err
			}
		}

		return nil
	case "explain":
		if len(args) == 2 && isHelpFlag(args[1]) {
			_, err := fmt.Fprintln(out, "Usage: deslop rules explain RULE_ID")
			return err
		}

		if len(args) != 2 {
			return errors.New("usage: deslop rules explain RULE_ID")
		}

		rule, ok := rules.Lookup(args[1])
		if !ok {
			return errors.New("unknown rule identifier; see deslop rules list")
		}

		if !rule.Available {
			return fmt.Errorf("rule %s is pending", rule.ID)
		}

		_, err := fmt.Fprintf(out, "%s (%s)\n%s\n%s\n", rule.ID, rule.Mode, rule.Summary, rules.Explain(rule.ID))

		return err
	default:
		return errors.New("usage: deslop rules list | rules explain RULE_ID")
	}
}

func validateConfig(args []string, out io.Writer) error {
	if len(args) == 0 || isHelpFlag(args[0]) {
		_, err := fmt.Fprintln(out, "Usage: deslop config validate [--root DIR] [--config FILE]")
		return err
	}

	if args[0] != "validate" {
		return errors.New("usage: deslop config validate [--root DIR] [--config FILE]")
	}

	f := newFlags("config validate")
	root := f.String("root", ".", "project root")

	file := f.String(flagConfig, "", "explicit configuration path")
	if done, err := parse(f, args[1:], out); done || err != nil {
		return err
	}

	if f.NArg() != 0 {
		return errors.New("config validate accepts no positional arguments")
	}

	explicitEmpty := false

	f.Visit(func(option *flag.Flag) {
		if option.Name == flagConfig && *file == "" {
			explicitEmpty = true
		}
	})

	if explicitEmpty || *root == "" {
		return errors.New("root and explicit config must not be empty")
	}

	cfg, source, err := config.Load(*root, *file, rules.ValidateOptions)
	if err != nil {
		return err
	}

	if err := project.ValidateBuildProfile(project.Options{GOOS: cfg.Scan.GOOS, GOARCH: cfg.Scan.GOARCH, Tags: cfg.Scan.Tags}); err != nil {
		return err
	}

	if err := rules.ValidateGroupOptions(cfg); err != nil {
		return err
	}

	_, err = fmt.Fprintf(out, "Configuration valid (%s).\n", source)

	return err
}

type scope struct {
	root, file, output, format, include, exclude, baseline, asOf string
	failOn, goos, goarch, tagArgs                                string
	timeout                                                      time.Duration
	jobs                                                         int
	tests, workspace, partial, offline, vendor                   bool
	strictGroups                                                 bool
	patterns, tags                                               []string
}

func (s *scope) register(f *flag.FlagSet) {
	s.registerProjectReport(f)
	s.registerRules(f)
	f.StringVar(&s.failOn, flagFailOn, s.failOn, "minimum finding severity for exit 1, or none")
	f.StringVar(&s.baseline, "baseline", "", "compare findings to a saved baseline")
	f.StringVar(&s.asOf, "as-of", "", "UTC date for suppressions (YYYY-MM-DD)")
}

func (s *scope) registerProjectReport(f *flag.FlagSet) {
	s.registerProject(f)
	s.registerReport(f)
}

func (s *scope) registerReport(f *flag.FlagSet) {
	f.StringVar(&s.format, flagFormat, report.FormatText, "report format")
	f.BoolVar(&s.partial, flagPartial, false, "emit a report on incomplete analysis")
}

func (s *scope) registerRules(f *flag.FlagSet) {
	f.StringVar(&s.include, "rules", "", "comma-separated rule IDs to run")
	f.StringVar(&s.exclude, "exclude-rules", "", "comma-separated rule IDs to omit")
	f.IntVar(&s.jobs, flagJobs, s.jobs, "maximum parallel rule evaluations")
}

func (s *scope) registerProject(f *flag.FlagSet) {
	const (
		defaultScanTimeout = 2 * time.Minute
		defaultScanJobsCap = 8
	)

	s.failOn = string(analysis.Warning)
	s.jobs = min(runtime.GOMAXPROCS(0), defaultScanJobsCap)

	f.StringVar(&s.root, "root", ".", "Go project root")
	f.StringVar(&s.file, flagConfig, "", "explicit configuration path")
	f.StringVar(&s.output, flagOutput, stdoutDestination, "output file, or - for stdout")
	f.StringVar(&s.goos, flagGOOS, "", "target GOOS")
	f.StringVar(&s.goarch, flagGOARCH, "", "target GOARCH")
	f.StringVar(&s.tagArgs, flagTags, "", "comma-separated build tags")
	f.DurationVar(&s.timeout, flagTimeout, defaultScanTimeout, "analysis deadline, at most one hour")
	f.BoolVar(&s.tests, flagTests, false, "load test variants")
	f.BoolVar(&s.workspace, flagWorkspace, false, "use go.work in the selected root")
	f.BoolVar(&s.offline, flagOffline, true, "use only locally available dependencies")
	f.BoolVar(&s.vendor, flagVendor, false, "use vendored dependencies")
	f.BoolVar(&s.strictGroups, flagStrictGroups, false, "require each group selector to match a package in scope")
}

func (s *scope) resolve(f *flag.FlagSet) (config.Config, string, error) {
	if s.root == "" || s.output == "" {
		return config.Config{}, "", errors.New("root and output must not be empty")
	}

	root, err := filepath.Abs(s.root)
	if err != nil {
		return config.Config{}, "", errors.New("cannot resolve project root")
	}

	s.root = root

	for _, p := range f.Args() {
		if p == "" || strings.HasPrefix(p, "-") {
			return config.Config{}, "", errors.New("place options before the first package pattern")
		}

		s.patterns = append(s.patterns, p)
	}

	set := make(map[string]struct{})

	f.Visit(func(opt *flag.Flag) { set[opt.Name] = struct{}{} })

	if _, explicit := set[flagConfig]; explicit && s.file == "" {
		return config.Config{}, "", errors.New("explicit config must not be empty")
	}

	cfg, source, err := config.Load(root, s.file, rules.ValidateOptions)
	if err != nil {
		return config.Config{}, "", err
	}

	// Snapshot commands accept only complete analysis, even when the config
	// enables partial reports for other commands.
	cfg.Scan.Partial = cfg.Scan.Partial && f.Lookup(flagPartial) != nil
	s.applyScanDefaults(cfg.Scan, set)

	if err := s.validate(); err != nil {
		return cfg, "", err
	}

	return cfg, source, nil
}

func (s *scope) applyScanDefaults(scan config.Scan, set map[string]struct{}) {
	switches := map[string]*bool{
		flagTests: &s.tests, flagWorkspace: &s.workspace,
		flagPartial: &s.partial, flagVendor: &s.vendor, flagStrictGroups: &s.strictGroups,
	}
	for key, value := range map[string]bool{
		flagTests: scan.Tests, flagWorkspace: scan.Workspace,
		flagPartial: scan.Partial, flagVendor: scan.Vendor, flagStrictGroups: scan.StrictGroups,
	} {
		if _, exists := set[key]; !exists {
			*switches[key] = value
		}
	}

	if _, explicit := set[flagOffline]; !explicit && scan.Offline != nil {
		s.offline = *scan.Offline
	}

	for _, value := range []struct {
		name, configured string
		dest             *string
	}{
		{flagGOOS, scan.GOOS, &s.goos},
		{flagGOARCH, scan.GOARCH, &s.goarch},
	} {
		if _, explicit := set[value.name]; !explicit && value.configured != "" {
			*value.dest = value.configured
		}
	}

	s.tags = slices.Clone(scan.Tags)
	if _, exists := set[flagTags]; exists {
		s.tags = commaList(s.tagArgs)
	}

	if _, explicit := set[flagFailOn]; !explicit && scan.FailOn != nil {
		s.failOn = *scan.FailOn
	}

	if _, explicit := set[flagTimeout]; !explicit && scan.Timeout != nil {
		s.timeout, _ = time.ParseDuration(*scan.Timeout)
	}

	if _, explicit := set[flagJobs]; !explicit && scan.Jobs != nil {
		s.jobs = *scan.Jobs
	}
}

func (s *scope) validate() error {
	if s.jobs < config.MinJobs || s.jobs > config.MaxJobs {
		return fmt.Errorf("jobs must be between %d and %d", config.MinJobs, config.MaxJobs)
	}

	if s.failOn == "" {
		return errors.New("fail-on must be none, info, warning or error")
	}

	if err := (config.Scan{FailOn: &s.failOn, Timeout: new(s.timeout.String())}).Validate(); err != nil {
		return err
	}

	if s.asOf != "" {
		if _, err := time.Parse(time.DateOnly, s.asOf); err != nil {
			return errors.New("as-of must be a YYYY-MM-DD date")
		}
	}

	for _, ids := range []string{s.include, s.exclude} {
		for _, id := range commaList(ids) {
			if _, ok := rules.Lookup(id); !ok {
				return errors.New("unknown rule identifier; see deslop rules list")
			}
		}
	}

	return nil
}

func commaList(s string) []string {
	if s == "" {
		return nil
	}

	return strings.Split(s, ",")
}
