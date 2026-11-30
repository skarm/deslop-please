package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/project"
	"github.com/skarm/deslop-please/internal/report"
)

const stdoutDestination = "-"

func (s *scope) write(ctx context.Context, stdout io.Writer, render func(io.Writer) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if s.output == stdoutDestination {
		if err := render(stdout); err != nil {
			return err
		}

		return ctx.Err()
	}

	if s.file != "" && samePath(s.output, s.file) {
		return errors.New("output cannot replace the input configuration")
	}

	return writeFile(ctx, s.output, render)
}

// checkCompilationOutput rejects reserved output names and compares file
// identities to protect inputs reached through path aliases.
func checkCompilationOutput(ctx context.Context, p *project.Project, output string) error {
	if output == stdoutDestination {
		return nil
	}

	if err := checkReportOutputName(output); err != nil {
		return err
	}

	destination, err := os.Stat(output)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if err != nil {
		return errors.New("cannot inspect output destination")
	}

	contained, err := p.ContainsCompilationInput(ctx, destination)
	if err != nil {
		return err
	}

	if contained {
		return errors.New("output cannot replace a Go compilation input")
	}

	return nil
}

func checkReportOutputName(output string) error {
	switch strings.ToLower(filepath.Base(output)) {
	case project.ModuleFile, project.ModuleSumFile, project.WorkspaceFile, project.WorkspaceSumFile, config.DefaultFilename:
		return errors.New("output cannot replace Go project or configuration files")
	}

	if strings.EqualFold(filepath.Ext(output), project.SourceExtension) {
		return errors.New("output cannot replace Go source files")
	}

	return nil
}

func samePath(a, b string) bool {
	x, xe := filepath.Abs(a)

	y, ye := filepath.Abs(b)
	if xe == nil && ye == nil && x == y {
		return true
	}

	aInfo, aErr := os.Stat(a)
	bInfo, bErr := os.Stat(b)

	return aErr == nil && bErr == nil && os.SameFile(aInfo, bInfo)
}

// writeFile commits an explicit output after a successful render and close.
// A canceled render leaves the previous destination intact.
func writeFile(ctx context.Context, path string, render func(io.Writer) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".deslop-*")
	if err != nil {
		return errors.New("cannot create temporary output file")
	}
	defer func() { _ = os.Remove(f.Name()) }()

	writeErr := render(report.StagedFile{File: f})
	closeErr := f.Close()

	if err := ctx.Err(); err != nil {
		return err
	}

	if writeErr != nil || closeErr != nil {
		return errors.New("cannot write output file")
	}

	if err := os.Rename(f.Name(), path); err != nil {
		return errors.New("cannot replace output file")
	}

	return nil
}
