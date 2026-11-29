package project

import (
	"context"
	"testing"

	"golang.org/x/tools/go/packages"
)

func BoundCompilationForTest(ctx context.Context, root string, known map[string]*packages.Package) error {
	return boundCompilation(ctx, root, known)
}

func SameScopeForTest(metadata, semantic []*packages.Package) bool {
	return sameScope(metadata, semantic)
}

func SafeErrorPositionForTest(root string, pkg *packages.Package, files map[string]File, raw string) (string, int, int) {
	return safeErrorPosition(root, pkg, files, raw)
}

func ToolConfigForTest(tb testing.TB, root string) (env, flags []string) {
	tb.Helper()

	profile, err := buildProfile(Options{Offline: true})
	if err != nil {
		tb.Fatal(err)
	}

	tool, err := goEnvironment(tb.Context(), root, "off", profile)
	if err != nil {
		tb.Fatal(err)
	}

	tb.Cleanup(tool.cleanup)

	return tool.env, buildFlags(profile)
}
