package project

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"golang.org/x/tools/go/packages"
)

// maxInputBytes caps the total bytes in the compilation inventory and syntax loader.
const maxInputBytes = 512 << 20

const vendorModulesFile = "modules.txt"

type compilationFiles struct {
	paths    []string
	maxBytes int64
}

func nonGoInputs(pkg *packages.Package) [2]compilationFiles {
	// Embeds may be larger than other inputs. They still count against the
	// same total because the compiler reads them when producing export data.
	return [2]compilationFiles{{pkg.OtherFiles, maxSourceBytes}, {pkg.EmbedFiles, maxInputBytes}}
}

// ContainsCompilationInput reports whether destination identifies Go metadata,
// source, or another compilation input in the loaded profile. File
// identity detects hard links as well as matching paths. Unresolved embeds
// leave the inventory incomplete for destinations that were not identified.
func (p *Project) ContainsCompilationInput(ctx context.Context, destination fs.FileInfo) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}

	matcher := compilationInputMatcher{ctx, destination, make(map[string]struct{})}
	if match, err := matcher.projectMetadata(p); match || err != nil {
		return match, err
	}

	unresolvedEmbeds := p.unresolvedTestEmbeds

	for _, pkg := range p.Packages {
		if pkg.Raw == nil {
			continue
		}

		unresolvedEmbeds = unresolvedEmbeds || len(pkg.Raw.EmbedPatterns) != 0 && len(pkg.Raw.EmbedFiles) == 0

		if match, err := matcher.packageInputs(pkg.Raw); match || err != nil {
			return match, err
		}
	}

	if unresolvedEmbeds {
		return false, errors.New("cannot replace output without a complete Go compilation input inventory")
	}

	return false, ctx.Err()
}

type compilationInputMatcher struct {
	ctx         context.Context
	destination fs.FileInfo
	seen        map[string]struct{}
}

func (m compilationInputMatcher) projectMetadata(p *Project) (bool, error) {
	if p.Profile.Vendor {
		// Go package metadata omits the vendor manifest.
		if match, err := m.matches(filepath.Join(p.Root, vendorDirectoryName, vendorModulesFile)); match || err != nil {
			return match, err
		}
	}

	if p.Profile.Workspace {
		if match, err := m.matches(filepath.Join(p.Root, WorkspaceFile), filepath.Join(p.Root, WorkspaceSumFile)); match || err != nil {
			return match, err
		}
	}

	for _, module := range p.modules {
		if match, err := m.moduleMetadata(filepath.Join(module.dir, ModuleFile)); match || err != nil {
			return match, err
		}
	}

	return false, nil
}

func (m compilationInputMatcher) packageInputs(pkg *packages.Package) (bool, error) {
	for _, paths := range [][]string{pkg.GoFiles, pkg.CompiledGoFiles, pkg.EmbedFiles, pkg.OtherFiles} {
		if match, err := m.matches(paths...); match || err != nil {
			return match, err
		}
	}

	if module := pkg.Module; module != nil {
		if match, err := m.moduleMetadata(module.GoMod); match || err != nil {
			return match, err
		}

		if module.Replace != nil {
			return m.moduleMetadata(module.Replace.GoMod)
		}
	}

	return false, nil
}

func (m compilationInputMatcher) moduleMetadata(goMod string) (bool, error) {
	if filepath.Base(goMod) == ModuleFile {
		return m.matches(goMod, filepath.Join(filepath.Dir(goMod), ModuleSumFile))
	}

	return m.matches(goMod)
}

func (m compilationInputMatcher) matches(paths ...string) (bool, error) {
	for _, path := range paths {
		if err := m.ctx.Err(); err != nil {
			return false, err
		}

		if _, exists := m.seen[path]; path == "" || exists {
			continue
		}

		m.seen[path] = struct{}{}

		info, err := os.Stat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}

		if err != nil {
			return false, errors.New("cannot inspect Go compilation input")
		}

		if os.SameFile(m.destination, info) {
			return true, nil
		}
	}

	return false, nil
}

func boundCompilation(ctx context.Context, root string, known map[string]*packages.Package) error {
	sizes := make(map[string]int64)
	left := int64(maxInputBytes)

	for _, id := range slices.Sorted(maps.Keys(known)) {
		pkg := known[id]
		if variantOf(pkg) == TestMain {
			continue
		}

		goFiles := pkg.CompiledGoFiles
		if len(goFiles) == 0 {
			goFiles = pkg.GoFiles
		}

		nonGo := nonGoInputs(pkg)
		inputs := [3]compilationFiles{{goFiles, maxSourceBytes}, nonGo[0], nonGo[1]}

		if err := boundCompilationInputs(ctx, root, inputs, sizes, &left); err != nil {
			return err
		}
	}

	return ctx.Err()
}

func boundCompilationInputs(ctx context.Context, root string, inputs [3]compilationFiles, sizes map[string]int64, left *int64) error {
	for _, input := range inputs {
		for _, name := range input.paths {
			if err := ctx.Err(); err != nil {
				return err
			}

			size, measured := sizes[name]
			if !measured {
				var err error

				size, err = compilationInputSize(root, name)
				if err != nil {
					return err
				}
			}

			if size > input.maxBytes || !measured && size > *left {
				return errors.New("source limit exceeded before Go package compilation")
			}

			if !measured {
				sizes[name] = size
				*left -= size
			}
		}
	}

	return nil
}

func compilationInputSize(root, name string) (int64, error) {
	const unavailable = "compilation inputs are unavailable or are not regular files"

	if _, local := relative(root, name); local {
		resolved, err := filepath.EvalSymlinks(name)
		if err != nil {
			return 0, errors.New(unavailable)
		}

		if _, inside := relative(root, resolved); !inside {
			return 0, errors.New("compilation input resolves outside the project root")
		}
	}

	info, err := os.Stat(name)
	if err != nil || !info.Mode().IsRegular() {
		return 0, errors.New(unavailable)
	}

	return info.Size(), nil
}
