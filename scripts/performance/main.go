//go:build performanceprobe

// Command performance measures the default analysis pipeline on a local Go project.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/index"
	"github.com/skarm/deslop-please/internal/project"
	"github.com/skarm/deslop-please/internal/report"
	"github.com/skarm/deslop-please/internal/rules"
)

type usage struct {
	cpu time.Duration
	rss uint64
}

type resourceMetrics struct {
	CPUMilliseconds float64 `json:"cpuMs"`
	PeakRSSBytes    uint64  `json:"peakRssBytes"`
}

type stage struct {
	Name             string           `json:"name"`
	WallMilliseconds float64          `json:"wallMs"`
	AllocatedBytes   uint64           `json:"allocatedBytes"`
	Allocations      uint64           `json:"allocations"`
	HeapBytes        uint64           `json:"heapBytes"`
	Self             *resourceMetrics `json:"self,omitempty"`
	Children         *resourceMetrics `json:"children,omitempty"`
}

type result struct {
	GOOS       string          `json:"goos"`
	GOARCH     string          `json:"goarch"`
	ProbeGo    string          `json:"probeGoVersion"`
	Go         string          `json:"goVersion,omitempty"`
	GOMAXPROCS int             `json:"gomaxprocs"`
	Jobs       int             `json:"jobs"`
	Patterns   []string        `json:"patterns"`
	Targets    int             `json:"targetPackages"`
	Findings   int             `json:"findings"`
	Status     analysis.Status `json:"status"`
	Stages     []stage         `json:"stages"`
}

func measure(name string, run func() error) (stage, error) {
	var before, after runtime.MemStats

	runtime.ReadMemStats(&before)

	selfBefore, childrenBefore := processUsage()
	start := time.Now()
	err := run()
	wall := time.Since(start)
	selfAfter, childrenAfter := processUsage()

	runtime.ReadMemStats(&after)

	return stage{
		Name: name, WallMilliseconds: milliseconds(wall),
		AllocatedBytes: after.TotalAlloc - before.TotalAlloc,
		Allocations:    after.Mallocs - before.Mallocs, HeapBytes: after.HeapAlloc,
		Self: summarizeUsage(selfBefore, selfAfter), Children: summarizeUsage(childrenBefore, childrenAfter),
	}, err
}

func milliseconds(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

func summarizeUsage(before, after *usage) *resourceMetrics {
	if before == nil || after == nil {
		return nil
	}

	return &resourceMetrics{CPUMilliseconds: milliseconds(after.cpu - before.cpu), PeakRSSBytes: after.rss}
}

func run(ctx context.Context, args []string, out, errOut io.Writer) error {
	const (
		defaultJobs    = 1
		defaultTimeout = 2 * time.Minute
	)

	flags := flag.NewFlagSet("performance", flag.ContinueOnError)
	flags.SetOutput(errOut)
	root := flags.String("root", "", "analysis root")
	jobs := flags.Int("jobs", defaultJobs, "maximum parallel rule evaluations")
	timeout := flags.Duration("timeout", defaultTimeout, "analysis deadline")

	if err := flags.Parse(args); err != nil {
		return err
	}

	if *root == "" || *jobs < 1 || *timeout <= 0 {
		return errors.New("provide a root, at least one worker, and a positive timeout")
	}

	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	r := analysis.NewReport("performance-probe")
	stats := result{
		GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, ProbeGo: runtime.Version(),
		GOMAXPROCS: runtime.GOMAXPROCS(0), Jobs: *jobs, Status: analysis.Failed,
	}
	cfg := config.Config{SchemaVersion: config.SchemaVersion}

	selected, err := rules.Select(cfg, nil, nil)
	if err != nil {
		return err
	}

	var (
		p        *project.Project
		semantic *index.Index
		graphs   index.Graphs
		groups   *rules.GroupContext
	)

	encoder := json.NewEncoder(out)

	for _, step := range []struct {
		name string
		run  func() error
	}{
		{"load", func() error {
			var err error

			p, err = project.Load(ctx, project.Options{Root: *root, Offline: true, Patterns: flags.Args()})
			if err != nil {
				return err
			}

			stats.Patterns, stats.Go = p.Patterns, p.Profile.GoVersion

			for _, pkg := range p.Packages {
				if pkg.Target {
					stats.Targets++

					r.Coverage.Packages = append(r.Coverage.Packages, pkg.ID)
				}
			}

			if !p.Complete {
				stats.Status = analysis.Partial

				return fmt.Errorf("load incomplete with %d issues", len(p.Issues))
			}

			r.Coverage.Profile, r.Coverage.Patterns, r.Coverage.GoVersion = p.Profile.ID, p.Patterns, p.Profile.GoVersion

			return nil
		}},
		{"index", func() error {
			var err error

			semantic, err = index.Build(ctx, p)

			return err
		}},
		{"graphs", func() error {
			var err error

			graphs, err = index.BuildRuleGraphs(ctx, p, semantic)
			if err != nil {
				return err
			}

			groups, err = rules.BuildGroups(ctx, graphs.Packages, cfg)

			return err
		}},
		{"rules", func() error {
			snapshot := rules.Snapshot{Project: p, Index: semantic, Graphs: graphs, Groups: groups}
			return rules.Evaluate(ctx, &r, snapshot, cfg, selected, *jobs)
		}},
		{"report", func() error {
			if err := r.Normalize(); err != nil {
				return err
			}

			return report.WriteJSON(io.Discard, r)
		}},
	} {
		observation, err := measure(step.name, step.run)

		stats.Stages = append(stats.Stages, observation)

		if err == nil {
			err = ctx.Err()
		}

		if err != nil {
			return errors.Join(fmt.Errorf("%s: %w", step.name, err), encoder.Encode(stats))
		}
	}

	stats.Status, stats.Findings = r.Status, len(r.Findings)

	if err := encoder.Encode(stats); err != nil {
		return err
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if stats.Status != analysis.Complete {
		return errors.New("analysis incomplete")
	}

	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stdout, os.Stderr)

	stop()

	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
