package cli

import (
	"context"
	"io"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
)

func ResolveScanForTest(args []string) (config.Scan, string, error) {
	f := newFlags("scan")

	var s scope
	s.register(f)

	if err := f.Parse(args); err != nil {
		return config.Scan{}, "", err
	}

	_, source, err := s.resolve(f)

	settings := config.Scan{
		Jobs: &s.jobs, FailOn: &s.failOn, Tests: s.tests, Offline: &s.offline, Timeout: new(s.timeout.String()),
	}

	return settings, source, err
}

func RenderScanForTest(ctx context.Context, w io.Writer, r analysis.Report) (int, error) {
	s := scope{output: "-", format: "json", failOn: "none"}
	return s.render(ctx, w, r)
}

func SamePathForTest(a, b string) bool {
	return samePath(a, b)
}

func WriteFileForTest(ctx context.Context, path string, render func(io.Writer) error) error {
	return writeFile(ctx, path, render)
}

type (
	ImpactResultForTest = impactResult
	DependentForTest    = dependent
)

func WriteImpactTextForTest(r ImpactResultForTest, w io.Writer) error {
	return r.writeText(w)
}
