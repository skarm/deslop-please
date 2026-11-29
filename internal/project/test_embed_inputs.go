package project

import (
	"context"
	"maps"
	"slices"
)

// Go records test embed patterns and results on the test host's metadata.
// go/packages exposes the compiled variants' combined file list, but omits
// the host's separate test fields. Query them only when a partial test load
// can have an incomplete inventory.
func (p *Project) checkTestEmbedInventory(ctx context.Context, tool *goTool) error {
	if !p.Profile.Tests || p.Complete {
		return nil
	}

	hosts := p.testHostPatterns()
	if len(hosts) == 0 {
		return nil
	}

	const fields = "-json=ImportPath,TestEmbedPatterns,TestEmbedFiles,XTestEmbedPatterns,XTestEmbedFiles"

	patterns := slices.Compact(slices.Sorted(maps.Values(hosts)))
	metadata, err := tool.listMetadata(ctx, p.Root, p.Profile, patterns, "-test", fields)
	p.unresolvedTestEmbeds = err != nil || unresolvedTestEmbedInputs(metadata, hosts)

	return ctx.Err()
}

func (p *Project) testHostPatterns() map[string]string {
	hosts := make(map[string]string)

	for _, pkg := range p.Packages {
		if (pkg.Variant == InternalTest || pkg.Variant == ExternalTest) && pkg.Raw != nil && pkg.Raw.ForTest != "" {
			hosts[pkg.Raw.ForTest] = p.patternForDirectory(pkg.Raw.Dir, pkg.Raw.ForTest)
		}
	}

	return hosts
}

func unresolvedTestEmbedInputs(metadata []packageMetadata, hosts map[string]string) bool {
	for _, pkg := range metadata {
		if _, exists := hosts[pkg.ImportPath]; !exists {
			continue
		}

		if pkg.hasUnresolvedTestEmbeds() {
			return true
		}

		delete(hosts, pkg.ImportPath)
	}

	return len(hosts) != 0
}

func (p packageMetadata) hasUnresolvedTestEmbeds() bool {
	return len(p.TestEmbedPatterns) != 0 && len(p.TestEmbedFiles) == 0 ||
		len(p.XTestEmbedPatterns) != 0 && len(p.XTestEmbedFiles) == 0
}
