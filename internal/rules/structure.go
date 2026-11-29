package rules

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/graph"
	"github.com/skarm/deslop-please/internal/index"
	"github.com/skarm/deslop-please/internal/project"
)

const (
	itemMetric                 = "metric"
	metricCompiledGoFiles      = "compiledGoFiles"
	metricExecutableStatements = "executableStatements"
)

type structureOptions struct {
	Advisory      bool   `json:"advisory,omitempty"`
	Profile       string `json:"profile,omitempty"`
	MaxFiles      *int   `json:"maxFiles,omitempty"`
	MaxLines      *int   `json:"maxLines,omitempty"`
	MaxStatements *int   `json:"maxStatements,omitempty"`
	MaxDepth      *int   `json:"maxDepth,omitempty"`
}

// NeedsUpstreamLayoutContext reports whether a rule needs membership beyond
// the selected source files in order to measure an enclosing directory.
func (s Selection) NeedsUpstreamLayoutContext() bool {
	if s.ID != ruleWideDirectory {
		return false
	}

	opt, err := parseStructureOptions(s.ID, s.Options)

	return err == nil && opt.Profile == profileUpstream
}

func validateStructureOptions(id string, data jsontext.Value) error {
	_, err := parseStructureOptions(id, data)
	return err
}

func parseStructureOptions(id string, data jsontext.Value) (structureOptions, error) {
	var opt structureOptions

	size := id == ruleWideDirectory || id == ruleLongFile || id == ruleDeepNesting
	switch id {
	case ruleWideDirectory, ruleLongFile, ruleDeepNesting,
		ruleDependencyHub, ruleGodPackage, ruleGodType, ruleLowCohesion, ruleFragmentedPackage, ruleOverAbstraction:
	default:
		return opt, errors.New("unknown structural rule")
	}

	if len(data) == 0 {
		return opt, nil
	}

	if !size {
		return opt, config.Decode(data, &struct{}{})
	}

	if err := config.Decode(data, &opt); err != nil {
		return opt, err
	}

	if opt.Profile != "" && opt.Profile != profileGo && opt.Profile != profileUpstream {
		return opt, errors.New("size profile must be go or upstream")
	}

	if opt.Profile == profileUpstream {
		if id == ruleDeepNesting {
			return opt, errors.New("deep-nesting has no upstream layout profile")
		}

		if opt.MaxFiles != nil || opt.MaxLines != nil || opt.MaxStatements != nil || opt.MaxDepth != nil {
			return opt, errors.New("upstream layout thresholds are fixed")
		}

		opt.Advisory = true
	}

	for _, field := range []struct {
		name, rule string
		value      *int
		max        int
	}{
		{"maxFiles", ruleWideDirectory, opt.MaxFiles, 200_000},
		{"maxLines", ruleLongFile, opt.MaxLines, 1 << 24},
		{"maxStatements", ruleLongFile, opt.MaxStatements, 1 << 24},
		{"maxDepth", ruleDeepNesting, opt.MaxDepth, 512},
	} {
		if field.value == nil {
			continue
		}

		if field.rule != id {
			return opt, fmt.Errorf("%s is not an option for %s", field.name, id)
		}

		if *field.value < 1 || *field.value > field.max {
			return opt, fmt.Errorf("%s must be in the range 1 to %d", field.name, field.max)
		}
	}

	return opt, nil
}

// structure reports source and graph measurements. Optional size thresholds
// annotate navigation items in inventory and never contribute to fail-on.
func structure(ctx context.Context, id string, p *project.Project, i *index.Index, packages, owners *graph.Graph, data jsontext.Value) ([]analysis.Item, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	opt, err := parseStructureOptions(id, data)
	if err != nil {
		return nil, err
	}

	var items []analysis.Item

	switch id {
	case ruleWideDirectory, ruleDeepNesting:
		items, err = directoryMetrics(ctx, p, i.Files, id, opt)
	case ruleLongFile:
		items, err = fileMetrics(ctx, p.Profile.ID, i, opt)
	case ruleDependencyHub:
		items, err = hubMetrics(ctx, p, packages)
	case ruleLowCohesion, ruleGodPackage:
		items, err = packageMetrics(ctx, id, p, i, packages, owners)
	case ruleGodType:
		items, err = typeMetrics(ctx, p.Profile.ID, i)
	case ruleFragmentedPackage, ruleOverAbstraction:
		items, err = forwardingMetrics(ctx, id, p, i)
	}

	return items, err
}

type directoryMeasure struct {
	first           index.File
	files           int
	directories     map[string]struct{}
	fsDirectories   int
	fsFiles         int
	filesystemKnown bool
}

func directoryMetrics(ctx context.Context, p *project.Project, files []index.File, id string, opt structureOptions) ([]analysis.Item, error) {
	byDirectory := make(map[string]*directoryMeasure)

	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if !sizeFile(file.File, opt) {
			continue
		}

		dir := path.Dir(file.Path)

		data := directoryRecord(byDirectory, dir, file)
		if opt.Profile != profileUpstream {
			data.files++
		}

		if id == ruleDeepNesting {
			continue
		}

		for dir != "." {
			parent := path.Dir(dir)

			data := directoryRecord(byDirectory, parent, file)
			if opt.Profile != profileUpstream {
				data.directories[path.Base(dir)] = struct{}{}
			}

			dir = parent
		}
	}

	if opt.Profile == profileUpstream {
		if err := countDirectoryMembers(ctx, byDirectory, p.LayoutFiles, opt); err != nil {
			return nil, err
		}
	}

	for _, pkg := range p.Packages {
		if dir := byDirectory[pkg.Directory]; dir != nil && pkg.Target && pkg.Variant == project.Production {
			dir.fsDirectories = pkg.Subdirectories
			dir.fsFiles = len(pkg.SourceFiles)
			dir.filesystemKnown = true
		}
	}

	items := make([]analysis.Item, 0, len(byDirectory))
	for _, dir := range slices.Sorted(maps.Keys(byDirectory)) {
		data := byDirectory[dir]

		item := directoryItem(dir, data, id, opt)
		items = append(items, item)
	}

	return items, ctx.Err()
}

func countDirectoryMembers(ctx context.Context, selected map[string]*directoryMeasure, files []project.File, opt structureOptions) error {
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return err
		}

		if !sizeFile(file, opt) {
			continue
		}

		dir := path.Dir(file.Path)
		if record := selected[dir]; record != nil {
			record.files++
		}

		for dir != "." {
			parent := path.Dir(dir)
			if record := selected[parent]; record != nil {
				record.directories[path.Base(dir)] = struct{}{}
			}

			dir = parent
		}
	}

	return nil
}

func directoryItem(dir string, data *directoryMeasure, id string, opt structureOptions) analysis.Item {
	const (
		metricModuleDepth       = "moduleDepth"
		metricDirectoryMembers  = "sourceDirectoryMembers"
		defaultMaxDepth         = 5
		defaultMaxCompiledFiles = 20
		upstreamMaxMembers      = 15
	)

	item := analysis.Item{
		Kind: itemMetric, Subject: dir, Location: firstLine(data.first.Path),
	}
	if path.Dir(data.first.Path) == dir {
		item.Package = data.first.Package
	}

	if id == ruleDeepNesting {
		depth, measured := depthBelow(data.first.ModuleRoot, dir)
		if !measured {
			item.Kind = "unknown"
			item.Detail = "module-relative directory is unavailable"

			return item
		}

		item.Values = map[string]float64{metricModuleDepth: float64(depth)}
		if limit := limitOr(opt.MaxDepth, defaultMaxDepth); opt.Advisory && depth > limit {
			setNavigation(&item, metricModuleDepth, limit)
		}
	} else {
		item.Values = map[string]float64{
			metricCompiledGoFiles: float64(data.files), "sourceSubdirectories": float64(len(data.directories)),
		}
		if data.filesystemKnown {
			item.Values["filesystemGoFiles"] = float64(data.fsFiles)
			item.Values["filesystemSubdirectories"] = float64(data.fsDirectories)
		}

		if opt.Profile == profileUpstream {
			members := data.files + len(data.directories)

			item.Values[metricDirectoryMembers] = float64(members)
			if members > upstreamMaxMembers {
				setNavigation(&item, metricDirectoryMembers, upstreamMaxMembers)
			}
		} else if limit := limitOr(opt.MaxFiles, defaultMaxCompiledFiles); opt.Advisory && data.files > limit {
			setNavigation(&item, metricCompiledGoFiles, limit)
		}
	}

	return item
}

func directoryRecord(entries map[string]*directoryMeasure, dir string, file index.File) *directoryMeasure {
	data := entries[dir]
	if data == nil {
		data = &directoryMeasure{first: file, directories: make(map[string]struct{})}
		entries[dir] = data
	}

	a, b := path.Dir(file.Path) == dir, path.Dir(data.first.Path) == dir
	if a && !b || a == b && file.Path < data.first.Path {
		data.first = file
	}

	return data
}

func depthBelow(moduleRoot, dir string) (int, bool) {
	if moduleRoot == "" {
		return 0, false
	}

	if moduleRoot == dir {
		return 0, true
	}

	if moduleRoot == "." {
		return strings.Count(dir, "/") + 1, true
	}

	relative, ok := strings.CutPrefix(dir, moduleRoot+"/")
	if !ok || relative == "" {
		return 0, false
	}

	return strings.Count(relative, "/") + 1, true
}

type largeDeclaration struct {
	symbol index.Symbol
	weight int
}

type declarations struct {
	counts map[string]float64
	funcs  []largeDeclaration
	types  []largeDeclaration
}

func fileMetrics(ctx context.Context, profile string, i *index.Index, opt structureOptions) ([]analysis.Item, error) {
	eligible := make(map[string]struct{}, len(i.Files))
	for _, file := range i.Files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if sizeFile(file.File, opt) {
			eligible[file.Path] = struct{}{}
		}
	}

	byFile, err := fileDeclarations(ctx, i, eligible)
	if err != nil {
		return nil, err
	}

	items := make([]analysis.Item, 0, len(i.Files))
	for _, file := range i.Files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if _, exists := eligible[file.Path]; !exists {
			continue
		}

		item := fileMetricItem(file, profile, opt, byFile[file.Path])
		items = append(items, item)
	}

	return items, ctx.Err()
}

func fileDeclarations(ctx context.Context, i *index.Index, eligible map[string]struct{}) (map[string]*declarations, error) {
	byFile := make(map[string]*declarations)
	memberCount := make(map[string]int)

	for _, symbol := range i.Symbols {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if _, exists := eligible[symbol.Location.Path]; exists &&
			(symbol.Kind == index.SymbolField || symbol.Kind == index.SymbolMethod || symbol.Kind == index.SymbolInterfaceMethod) {
			memberCount[symbol.Owner]++
		}
	}

	for _, symbol := range i.Symbols {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if symbol.External {
			continue
		}

		if _, exists := eligible[symbol.Location.Path]; !exists {
			continue
		}

		switch {
		case symbol.Kind == index.SymbolFunc, symbol.Kind == index.SymbolMethod, declarationType(symbol),
			symbol.Kind == index.SymbolVar, symbol.Kind == index.SymbolConst:
		default:
			continue
		}

		file := byFile[symbol.Location.Path]
		if file == nil {
			file = &declarations{counts: make(map[string]float64)}
			byFile[symbol.Location.Path] = file
		}

		file.counts[symbol.Kind+"Declarations"]++
		switch symbol.Kind {
		case index.SymbolFunc, index.SymbolMethod:
			file.funcs = topDeclaration(file.funcs, largeDeclaration{symbol, i.Functions[symbol.ID].Statements})
		case index.SymbolType:
			file.types = topDeclaration(file.types, largeDeclaration{symbol, memberCount[symbol.ID]})
		}
	}

	return byFile, nil
}

func fileMetricItem(file index.File, profile string, opt structureOptions, declarations *declarations) analysis.Item {
	const (
		metricPhysicalLines  = "physicalLines"
		defaultMaxLines      = 800
		defaultMaxStatements = 400
		upstreamMaxLines     = 2_000
	)

	item := analysis.Item{
		Kind: itemMetric, Subject: file.Path, Package: file.Package, Location: firstLine(file.Path),
		Values: map[string]float64{
			metricPhysicalLines: float64(file.Lines), metricExecutableStatements: float64(file.Statements),
		},
	}
	if declarations != nil {
		maps.Copy(item.Values, declarations.counts)

		for _, group := range []struct {
			kind  string
			items []largeDeclaration
		}{{"largest-function", declarations.funcs}, {"largest-type", declarations.types}} {
			for _, entry := range group.items {
				item.Evidence = append(item.Evidence, analysis.Evidence{
					Kind: group.kind, Profile: profile, Subject: file.Path, Target: entry.symbol.ID, Certainty: analysis.Direct,
					Location: locationOf(entry.symbol), Reason: "observed size " + strconv.Itoa(entry.weight),
				})
			}
		}
	}

	if opt.Profile == profileUpstream {
		if file.Lines > upstreamMaxLines {
			setNavigation(&item, metricPhysicalLines, upstreamMaxLines)
		}
	} else if opt.Advisory {
		if limit := limitOr(opt.MaxLines, defaultMaxLines); file.Lines > limit {
			setNavigation(&item, metricPhysicalLines, limit)
		}

		if limit := limitOr(opt.MaxStatements, defaultMaxStatements); file.Statements > limit {
			setNavigation(&item, metricExecutableStatements, limit)
		}
	}

	return item
}

func topDeclaration(found []largeDeclaration, decl largeDeclaration) []largeDeclaration {
	const maxDeclarationsByKind = 3

	compare := func(a, b largeDeclaration) int {
		return cmp.Or(cmp.Compare(b.weight, a.weight), cmp.Compare(a.symbol.ID, b.symbol.ID))
	}
	if len(found) == maxDeclarationsByKind && compare(decl, found[maxDeclarationsByKind-1]) > 0 {
		return found
	}

	pos, _ := slices.BinarySearchFunc(found, decl, compare)
	found = slices.Insert(found, pos, decl)

	return found[:min(maxDeclarationsByKind, len(found))]
}

func declarationType(s index.Symbol) bool { return s.Kind == index.SymbolType && s.Owner == "" }

func sizeFile(file project.File, opt structureOptions) bool {
	if file.Generated || file.Test && opt.Profile != profileUpstream {
		return false
	}

	for dir := range strings.SplitSeq(path.Dir(file.Path), "/") {
		if dir == "vendor" || dir == ".git" || dir == "testdata" {
			return false
		}
	}

	return true
}

func firstLine(name string) *analysis.Location {
	return &analysis.Location{Path: name, Line: 1, Column: 1}
}

func locationOf(s index.Symbol) *analysis.Location {
	if s.Location.Path == "" {
		return nil
	}

	return &s.Location
}

func limitOr(configured *int, standard int) int {
	if configured != nil {
		return *configured
	}

	return standard
}

func setNavigation(item *analysis.Item, measured string, threshold int) {
	item.Kind = analysis.ItemNavigation
	item.Values[measured+analysis.NavigationThresholdSuffix] = float64(threshold)
	item.Detail = "source navigation threshold exceeded"
}
