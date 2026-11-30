package rules

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"go/token"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/index"
)

type fieldLeakOptions struct {
	Profile              string   `json:"profile"`
	Boundary             string   `json:"boundary"`
	MinReadOwners        int      `json:"minReadOwners"`
	RepresentationFields []string `json:"representationFields"`
}

type apiLeakOptions struct {
	ForbiddenPackages  []string `json:"forbiddenPackages"`
	ForbiddenGroups    []string `json:"forbiddenGroups"`
	AccessorCandidates bool     `json:"accessorCandidates"`
}

func (o apiLeakOptions) validateGroups(groups []config.Group) error {
	for _, id := range o.ForbiddenGroups {
		if !slices.ContainsFunc(groups, func(g config.Group) bool { return g.ID == id }) {
			return errors.New("api-leak forbiddenGroups refers to an undefined group")
		}
	}

	return nil
}

const (
	fieldBoundaryPackage = "package"
	fieldBoundaryOwner   = "owner"
)

func validateEncapsulationOptions(id string, data jsontext.Value) error {
	switch id {
	case ruleFieldLeak:
		_, err := readFieldLeakOptions(data)
		return err
	case ruleAPILeak:
		_, _, err := readAPILeakOptions(data)
		return err
	default:
		return errors.New("unknown encapsulation rule")
	}
}

func readFieldLeakOptions(data jsontext.Value) (fieldLeakOptions, error) {
	const (
		defaultMinReadOwners   = 3
		maxReadOwnersThreshold = 1024
		maxFieldIDBytes        = 1024
	)

	options := fieldLeakOptions{Profile: profileGo, MinReadOwners: defaultMinReadOwners}
	if len(data) != 0 {
		if err := config.Decode(data, &options); err != nil {
			return options, err
		}
	}

	switch options.Profile {
	case profileGo:
		if options.Boundary == "" {
			options.Boundary = fieldBoundaryPackage
		}
	case profileUpstream:
		if (options.Boundary != "" && options.Boundary != fieldBoundaryOwner) || options.MinReadOwners != defaultMinReadOwners ||
			len(options.RepresentationFields) != 0 {
			return options, errors.New("upstream field-leak uses fixed ownership and guard settings")
		}

		options.Boundary = fieldBoundaryOwner
	default:
		return options, errors.New("field-leak profile must be go or upstream")
	}

	if options.Boundary != fieldBoundaryPackage && options.Boundary != fieldBoundaryOwner {
		return options, errors.New("field-leak boundary must be package or owner")
	}

	if options.MinReadOwners < 1 || options.MinReadOwners > maxReadOwnersThreshold {
		return options, fmt.Errorf("field-leak minReadOwners must be 1 through %d", maxReadOwnersThreshold)
	}

	seen := make(map[string]struct{}, len(options.RepresentationFields))
	for _, field := range options.RepresentationFields {
		pkg, ownerAndField, qualified := strings.Cut(field, "#type:")

		owner, name, anchored := strings.Cut(ownerAndField, ".")
		if _, exists := seen[field]; !qualified || !anchored || pkg == "" || !token.IsIdentifier(owner) || !token.IsIdentifier(name) ||
			len(field) > maxFieldIDBytes || strings.ContainsAny(pkg, "# \t\r\n\x00") || exists {
			return options, errors.New("field-leak representationFields requires unique field symbol IDs")
		}

		seen[field] = struct{}{}
	}

	return options, nil
}

func readAPILeakOptions(data jsontext.Value) (apiLeakOptions, []config.Pattern, error) {
	var options apiLeakOptions
	if len(data) != 0 {
		if err := config.Decode(data, &options); err != nil {
			return options, nil, err
		}
	}

	seen := make(map[string]struct{})
	for _, group := range options.ForbiddenGroups {
		if _, exists := seen[group]; !config.ValidID(group) || exists {
			return options, nil, errors.New("api-leak forbiddenGroups requires unique group IDs")
		}

		seen[group] = struct{}{}
	}

	var patterns []config.Pattern

	for _, selector := range options.ForbiddenPackages {
		pattern, err := config.CompilePattern(selector)
		if err != nil {
			return options, nil, fmt.Errorf("api-leak forbiddenPackages: %w", err)
		}

		patterns = append(patterns, pattern)
	}

	return options, patterns, nil
}

func encapsulation(ctx context.Context, id string, i *index.Index, groups []config.Group, options jsontext.Value) ([]analysis.Finding, []analysis.Item, bool, error) {
	switch id {
	case ruleFieldLeak:
		opt, err := readFieldLeakOptions(options)
		if err != nil {
			return nil, nil, false, err
		}

		findings, inventory, err := fieldLeaks(ctx, i, opt)

		return findings, inventory, false, err
	case ruleAPILeak:
		opt, patterns, err := readAPILeakOptions(options)
		if err != nil {
			return nil, nil, false, err
		}

		findings, inventory, err := apiLeaks(ctx, i, groups, opt, patterns)

		return findings, inventory, false, err
	default:
		return nil, nil, false, errors.New("unknown encapsulation rule")
	}
}

const (
	maxEncapsulationEvidence       = 32
	evidenceOwnerRepresentationUse = "owner-representation-use"
)

type fieldAccess struct {
	class, source, through string
	location               analysis.Location
	shared                 bool
}

type fieldAccessKey struct {
	field, class string
}

func fieldLeaks(ctx context.Context, i *index.Index, opt fieldLeakOptions) ([]analysis.Finding, []analysis.Item, error) {
	var compatibility *upstreamFieldView

	if opt.Profile == profileUpstream {
		var err error

		compatibility, err = buildUpstreamFieldView(ctx, i)
		if err != nil {
			return nil, nil, err
		}
	}

	guards := make(map[string][]analysis.Evidence)

	for _, id := range opt.RepresentationFields {
		id = i.CanonicalSymbolID(id)

		field, exists := i.Symbols[id]
		if !exists || field.Kind != index.SymbolField || !productionSymbol(field) || i.Symbols[field.Owner].Kind != index.SymbolType {
			return nil, nil, errors.New("field-leak representationFields contains an unavailable declaring field")
		}

		guards[id] = []analysis.Evidence{{Kind: "configured-representation", Subject: field.Owner, Target: id, Location: &field.Location, Certainty: analysis.Direct}}
	}

	grouped, err := collectFieldAccesses(ctx, i, opt.Boundary, compatibility, guards)
	if err != nil {
		return nil, nil, err
	}

	if compatibility != nil {
		if err := compatibility.findKept(ctx, i); err != nil {
			return nil, nil, err
		}
	}

	keys := slices.SortedFunc(maps.Keys(grouped), func(a, b fieldAccessKey) int {
		return cmp.Or(cmp.Compare(a.field, b.field), cmp.Compare(a.class, b.class))
	})

	var (
		findings []analysis.Finding
		items    []analysis.Item
	)

	for _, key := range keys {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}

		field := i.Symbols[key.field]
		accesses := grouped[key]
		observation := summarizeFieldAccesses(i, field, accesses, compatibility != nil)

		values := map[string]float64{
			analysis.MetricFieldAccesses: float64(len(accesses)), analysis.MetricFieldOwners: float64(len(observation.owners)),
			"confirmedStorageWrites": float64(observation.definiteWrites),
		}
		items = append(items, analysis.Item{
			Kind: "field-" + key.class, Subject: field.ID, Package: field.Package,
			Location: &field.Location, Values: values, Evidence: observation.evidence,
		})
		guard := guards[key.field]
		qualifies := observation.definiteWrites > 0 || key.class == index.RefRead && len(observation.owners) >= opt.MinReadOwners

		if compatibility != nil {
			guard = compatibility.guard(field)
			qualifies = observation.definiteWrites > 0 || len(observation.addresses) > 0
		}

		if len(guard) == 0 || !qualifies {
			continue
		}

		findings = append(findings, fieldLeakFinding(field, key, observation, guard, values, i.Complete))
	}

	if err := addFieldNeighbors(ctx, i, grouped, findings); err != nil {
		return nil, nil, err
	}

	return findings, items, nil
}

func collectFieldAccesses(ctx context.Context, i *index.Index, boundary string, compatibility *upstreamFieldView, guards map[string][]analysis.Evidence) (map[fieldAccessKey][]fieldAccess, error) {
	grouped := make(map[fieldAccessKey][]fieldAccess)

	for n := range i.References {
		if n%cancelCheckInterval == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}

		ref := &i.References[n]
		if ref.Test || ref.Generated || ref.Certainty != analysis.Direct {
			continue
		}

		target := i.Symbols[ref.Target]

		source := i.Symbols[ref.Source]
		if !productionSymbol(source) {
			continue
		}

		if compatibility != nil && isDirectFieldWrapper(i.Functions[ref.Source]) {
			continue
		}

		add := func(field index.Symbol, class, through string, where analysis.Location, shared bool) {
			recordFieldAccess(i, boundary, compatibility, grouped, source, field, fieldAccess{class, ref.Source, through, where, shared})
		}

		if target.Kind == index.SymbolField {
			if compatibility != nil && ref.OwnReceiver {
				compatibility.observeWorking(target, *ref)
			}

			if ref.OwnReceiver && len(i.Functions[ref.Source].Accessors) == 0 &&
				(ref.InvariantCheck || (ref.Shared && isMutation(ref.Kind))) &&
				len(guards[target.ID]) < maxEncapsulationEvidence {
				// Keep only the location alive when the report outlives the index.
				where := ref.Location
				guards[target.ID] = append(guards[target.ID], analysis.Evidence{
					Kind: evidenceOwnerRepresentationUse, Subject: ref.Source, Target: ref.Target,
					Location: &where, Certainty: analysis.Direct,
				})
			}

			add(target, ref.Kind, "", ref.Location, ref.Shared)
		}

		if ref.Kind != index.RefCall {
			continue
		}

		collectAccessorUses(i, *ref, add)
	}

	return grouped, nil
}

func recordFieldAccess(i *index.Index, boundary string, compatibility *upstreamFieldView, grouped map[fieldAccessKey][]fieldAccess, source, field index.Symbol, access fieldAccess) {
	if field.Kind != index.SymbolField || !productionSymbol(field) || i.Symbols[field.Owner].Kind != index.SymbolType {
		return
	}

	outside := source.Package != field.Package
	if compatibility != nil {
		outside = compatibility.outside(topLevelOwner(i, source), field.Owner)
		if outside {
			compatibility.touched[field.ID] = struct{}{}
		}
	} else if boundary == fieldBoundaryOwner {
		outside = topLevelOwner(i, source) != field.Owner
	}

	if outside {
		key := fieldAccessKey{field.ID, access.class}
		grouped[key] = append(grouped[key], access)
	}
}

func collectAccessorUses(i *index.Index, ref index.Reference, add func(index.Symbol, string, string, analysis.Location, bool)) {
	accessors, provenance := forwardedAccessors(i, ref.Target)
	for _, use := range ref.ResultUses {
		if use.Slot < len(accessors) {
			accessor := accessors[use.Slot]
			if accessor.Operation == index.AccessorReturnAddress || accessor.Operation == index.AccessorReturnMutable {
				add(i.Symbols[accessor.Field], use.Kind, provenance, use.Location, true)
			}
		}
	}

	for _, accessor := range accessors {
		class, shared := accessor.Operation, false
		switch accessor.Operation {
		case index.AccessorSet:
			class, shared = index.RefWrite, true
		case index.AccessorReturnCopy:
			class = index.RefRead
		case index.AccessorReturnAddress, index.AccessorReturnMutable:
			if ref.ResultAccess != "" && ref.ResultAccess != index.RefRead {
				class, shared = ref.ResultAccess, ref.ResultShared
			}
		}

		add(i.Symbols[accessor.Field], class, provenance, ref.Location, shared)
	}
}

type fieldAccessSummary struct {
	owners                      map[string]int
	countBySource               map[string]fieldAccessCounts
	definiteWrites              int
	evidence, writes, addresses []analysis.Evidence
}

type fieldAccessCounts struct{ observed, shared int }

func summarizeFieldAccesses(i *index.Index, field index.Symbol, accesses []fieldAccess, includeAddresses bool) fieldAccessSummary {
	owners := make(map[string]int)
	definiteWrites := 0
	countBySource := make(map[string]fieldAccessCounts)

	var evidence, writes, addresses []analysis.Evidence

	for _, access := range accesses {
		owners[topLevelOwner(i, i.Symbols[access.source])]++

		confirmed := access.shared && isMutation(access.class)
		if confirmed {
			definiteWrites++
		}

		addressed := includeAddresses && access.shared && access.class == index.RefAddress
		counts := countBySource[access.source]

		counts.observed++
		if confirmed || addressed {
			counts.shared++
		}

		countBySource[access.source] = counts

		if len(evidence) < maxEncapsulationEvidence || confirmed && len(writes) < maxEncapsulationEvidence/2 ||
			addressed && len(addresses) < maxEncapsulationEvidence/2 {
			reason := "direct field access"
			if access.through != "" {
				reason = "through " + access.through
			}

			proof := analysis.Evidence{
				Kind: analysis.EvidenceFieldPrefix + access.class, Subject: access.source,
				Target: field.ID, Location: &access.location, Certainty: analysis.Direct, Reason: reason,
			}
			if len(evidence) < maxEncapsulationEvidence {
				evidence = append(evidence, proof)
			}

			if confirmed && len(writes) < maxEncapsulationEvidence/2 {
				writes = append(writes, proof)
			}

			if addressed && len(addresses) < maxEncapsulationEvidence/2 {
				addresses = append(addresses, proof)
			}
		}
	}

	return fieldAccessSummary{owners, countBySource, definiteWrites, evidence, writes, addresses}
}

func fieldLeakFinding(field index.Symbol, key fieldAccessKey, observation fieldAccessSummary, guard []analysis.Evidence, values map[string]float64, complete bool) analysis.Finding {
	var comparison []string

	for source, counts := range observation.countBySource {
		for occurrence := 1; occurrence <= counts.observed; occurrence++ {
			comparison = append(comparison, analysis.Fingerprint(source, key.class, strconv.Itoa(occurrence)))
		}

		// A copy write becoming a storage write retains the observed-access
		// key and adds proof of deterioration without relying on positions.
		for occurrence := 1; occurrence <= counts.shared; occurrence++ {
			comparison = append(comparison, analysis.Fingerprint("field-storage", source, key.class, strconv.Itoa(occurrence)))
		}
	}

	certainty := analysis.Direct
	message := "An external owner writes storage used by the declaring type's representation."

	proof := observation.writes
	if len(observation.addresses) != 0 {
		message = "An external owner takes the address of storage used by the declaring type's representation."
		proof = observation.addresses
	} else if len(observation.writes) == 0 {
		certainty = analysis.Inferred
		message = "Several external owners read a field used by the declaring type's representation."
		proof = observation.evidence
	}

	proof = proof[:min(len(proof), maxEncapsulationEvidence/2)]
	ownerOrder := slices.SortedFunc(maps.Keys(observation.owners), func(a, b string) int {
		return cmp.Or(cmp.Compare(observation.owners[b], observation.owners[a]), cmp.Compare(a, b))
	})

	ownerCounts := make([]analysis.OwnerCount, 0, min(len(ownerOrder), maxEncapsulationEvidence))
	for _, owner := range ownerOrder[:cap(ownerCounts)] {
		ownerCounts = append(ownerCounts, analysis.OwnerCount{Owner: owner, Count: observation.owners[owner]})
	}

	return analysis.Finding{
		Category: analysis.Candidate, Confidence: certainty,
		Subject: field.ID, Package: field.Package, Identity: key.class, Message: message, Location: proof[0].Location,
		Evidence: slices.Concat(proof, guard[:min(len(guard), maxEncapsulationEvidence-len(proof))]), Metrics: values, OwnerCounts: ownerCounts,
		Hypothesis: "Review whether callers need knowledge of the representation or can use an operation that owns its invariant.",
		Comparison: &analysis.Comparison{Version: analysis.ComparisonVersion, Keys: comparison, Complete: complete},
	}
}

func isMutation(class string) bool {
	return class == index.RefWrite || class == index.RefReadWrite
}

func forwardedAccessors(i *index.Index, id string) ([]index.Accessor, string) {
	const (
		maxAccessorChain = 64
		maxShownSteps    = 8
	)
	// Record evidence only if the complete known delegation path reaches an accessor.
	var chain []string

	for range maxAccessorChain {
		fn := i.Functions[id]
		if !productionSymbol(i.Symbols[id]) {
			return nil, ""
		}

		if len(fn.Accessors) == 0 && (fn.ForwardTo == "" || fn.ForwardCertainty != analysis.Direct) {
			return nil, ""
		}

		chain = append(chain, id)
		if len(fn.Accessors) != 0 {
			if len(chain) > maxShownSteps {
				chain = append(chain[:maxShownSteps-1], strconv.Itoa(len(chain)-maxShownSteps)+" more hop(s)", id)
			}

			return fn.Accessors, strings.Join(chain, " → ")
		}

		id = fn.ForwardTo
	}

	return nil, ""
}
