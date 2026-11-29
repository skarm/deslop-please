package rules

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"go/types"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/skarm/deslop-please/internal/analysis"
	"github.com/skarm/deslop-please/internal/config"
	"github.com/skarm/deslop-please/internal/index"
)

type workflowSettings struct {
	MinLength          int              `json:"minLength,omitempty"`
	MaxLength          int              `json:"maxLength,omitempty"`
	MinCallers         int              `json:"minCallers,omitempty"`
	MaxWindowsPerOwner int              `json:"maxWindowsPerOwner,omitempty"`
	CommonScenarios    []commonScenario `json:"commonScenarios,omitempty"`
}

type commonScenario struct {
	ID            string `json:"id"`
	Caller        string `json:"caller"`
	Target        string `json:"target,omitempty"`
	OptionalSlots []int  `json:"optionalSlots,omitempty"`
}

type setupScenario struct {
	id, target string
	caller     config.Pattern
}

func setupScenarios(scenarios []commonScenario) []setupScenario {
	setup := make([]setupScenario, 0, len(scenarios))
	for _, scenario := range scenarios {
		if len(scenario.OptionalSlots) != 0 {
			continue
		}

		caller, _ := config.CompilePattern(scenario.Caller)
		setup = append(setup, setupScenario{scenario.ID, scenario.Target, caller})
	}

	return setup
}

func (s setupScenario) matchesCaller(i *index.Index, id string) bool {
	owner := callerOwner(i, id)

	return s.caller.Match(id) || s.caller.Match(owner) || s.caller.Match(i.Symbols[owner].Package)
}

type forwardingOptions struct {
	MinIntermediate int  `json:"minIntermediate,omitempty"`
	MaxDepth        int  `json:"maxDepth,omitempty"`
	Advisory        bool `json:"advisory,omitempty"`
}

func workflowOptions(data jsontext.Value) (workflowSettings, error) {
	const (
		minWorkflowLength          = 2
		maxWorkflowLength          = 5
		minWorkflowCallers         = 2
		maxWorkflowCallers         = 32
		maxWorkflowWindowsPerOwner = 4096
		defaultWindowsPerOwner     = 256
		maxCommonScenarios         = 128
		maxOptionalSlots           = 16
		maxOptionalSlotIndex       = 255
	)

	opts := workflowSettings{
		MinLength: minWorkflowLength, MaxLength: maxWorkflowLength, MinCallers: minWorkflowCallers,
		MaxWindowsPerOwner: defaultWindowsPerOwner,
	}
	if len(data) > 0 {
		if err := config.Decode(data, &opts); err != nil {
			return opts, err
		}
	}

	if opts.MinLength < minWorkflowLength || opts.MaxLength < opts.MinLength || opts.MaxLength > maxWorkflowLength ||
		opts.MinCallers < minWorkflowCallers || opts.MinCallers > maxWorkflowCallers ||
		opts.MaxWindowsPerOwner < 1 || opts.MaxWindowsPerOwner > maxWorkflowWindowsPerOwner ||
		len(opts.CommonScenarios) > maxCommonScenarios {
		return opts, fmt.Errorf("workflow bounds require lengths %d–%d, %d–%d callers and 1–%d windows per owner",
			minWorkflowLength, maxWorkflowLength, minWorkflowCallers, maxWorkflowCallers, maxWorkflowWindowsPerOwner)
	}

	ids := make(map[string]struct{})
	for _, s := range opts.CommonScenarios {
		if _, exists := ids[s.ID]; !config.ValidID(s.ID) || exists {
			return opts, errors.New("common scenario IDs must be valid and unique")
		}

		ids[s.ID] = struct{}{}
		if _, err := config.CompilePattern(s.Caller); err != nil {
			return opts, errors.New("invalid common scenario caller pattern")
		}

		if len(s.OptionalSlots) > maxOptionalSlots || len(s.OptionalSlots) > 0 && s.Target == "" {
			return opts, fmt.Errorf("optional slots require a target and at most %d unique indices", maxOptionalSlots)
		}

		seen := map[int]struct{}{}
		for _, slot := range s.OptionalSlots {
			if _, exists := seen[slot]; slot < 0 || slot > maxOptionalSlotIndex || exists {
				return opts, fmt.Errorf("optional slot indices must be unique and range from 0 to %d", maxOptionalSlotIndex)
			}

			seen[slot] = struct{}{}
		}
	}

	return opts, nil
}

func parameterOptions(data jsontext.Value) (forwardingOptions, error) {
	const (
		minIntermediateSlots   = 2
		defaultForwardingDepth = 12
		maxForwardingDepth     = 32
	)

	opts := forwardingOptions{MinIntermediate: minIntermediateSlots, MaxDepth: defaultForwardingDepth}
	if len(data) > 0 {
		if err := config.Decode(data, &opts); err != nil {
			return opts, err
		}
	}

	if opts.MinIntermediate < minIntermediateSlots || opts.MaxDepth < opts.MinIntermediate || opts.MaxDepth > maxForwardingDepth {
		return opts, fmt.Errorf("forwarding depths must satisfy %d <= minIntermediate <= maxDepth <= %d",
			minIntermediateSlots, maxForwardingDepth)
	}

	return opts, nil
}

func validateWorkflowOptions(id string, data jsontext.Value) error {
	if id == rulePassThroughParameter {
		_, err := parameterOptions(data)
		return err
	}

	_, err := workflowOptions(data)

	return err
}

type workflowOccurrence struct {
	owner string
	calls []index.WorkflowCall
}
type workflowGroup struct {
	targets     []string
	occurrences []workflowOccurrence
}

func workflows(ctx context.Context, i *index.Index, opts workflowSettings, setup []setupScenario) (map[string]workflowGroup, error) {
	const maxWorkflowWindows = 250_000

	groups := make(map[string]workflowGroup)
	budgets := map[string]int{}
	total := 0

	for _, block := range i.Blocks {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if len(setup) != 0 && !slices.ContainsFunc(setup, func(sc setupScenario) bool { return sc.matchesCaller(i, block.Owner) }) {
			continue
		}

		owner := callerOwner(i, block.Owner)
		for _, run := range block.Workflows {
			for start := range run {
				for length := opts.MinLength; length <= opts.MaxLength && start+length <= len(run); length++ {
					total++

					budgets[owner]++
					if total > maxWorkflowWindows || budgets[owner] > opts.MaxWindowsPerOwner {
						return nil, errors.New("caller workflow search budget exceeded")
					}

					if total%cancelCheckInterval == 0 && ctx.Err() != nil {
						return nil, ctx.Err()
					}

					window := run[start : start+length]
					id, targets := workflowKey(window)
					group := groups[id]
					group.targets = targets
					group.occurrences = append(group.occurrences, workflowOccurrence{block.Owner, window})
					groups[id] = group
				}
			}
		}
	}

	return groups, nil
}

func workflowKey(window []index.WorkflowCall) (string, []string) {
	targets := make([]string, len(window))
	bindings := make(map[string]int)
	key := make([]string, 0, len(window)*3)
	binding := func(id string) string {
		if id == "" {
			return "-"
		}

		if bindings[id] == 0 {
			bindings[id] = len(bindings) + 1
		}

		return strconv.Itoa(bindings[id])
	}

	for j, c := range window {
		targets[j] = c.Target

		key = append(key, c.Target, binding(c.Receiver))
		for _, slot := range c.Slots[c.SlotOffset:] {
			key = append(key, binding(slot))
		}

		key = append(key, "|")
	}

	return strings.Join(key, "\x00"), targets
}

func workflowRules(ctx context.Context, rule Selection, s Snapshot, cfg config.Config) ([]analysis.Finding, []analysis.Item, bool, error) {
	opts, err := workflowOptions(rule.Options)
	if err != nil {
		return nil, nil, false, err
	}

	var (
		findings    []analysis.Finding
		inventory   []analysis.Item
		optionalErr error
		setup       []setupScenario
	)

	if rule.ID == ruleOverexposure {
		if len(opts.CommonScenarios) == 0 {
			return nil, nil, true, nil
		}

		findings, optionalErr = optionalSlotFindings(ctx, s.Index, opts)

		setup = setupScenarios(opts.CommonScenarios)
		if len(setup) == 0 {
			return findings, nil, false, optionalErr
		}
	}

	var representation map[string]map[string]analysis.Evidence
	if rule.ID == ruleTemporalDecomposition {
		representation = representationByOwner(s.Index)
	}

	var known map[string]map[string]decisionMatch

	if rule.ID == ruleTemporalDecomposition || rule.ID == ruleConjoinedFunctions {
		decisions, err := parseDecisions(cfg.Rules[ruleDecisionLeakage].Options)
		if err != nil {
			return nil, nil, false, err
		}

		if rule.ID == ruleConjoinedFunctions && len(decisions.Decisions) == 0 {
			return nil, nil, true, nil
		}

		observed, err := decisionMatches(ctx, s.Index, decisions)
		if err != nil {
			return nil, nil, false, err
		}

		known = decisionMatchesByOwner(observed)
	}

	groups, err := workflows(ctx, s.Index, opts, setup)
	if err != nil {
		return findings, nil, false, errors.Join(optionalErr, err)
	}

	for _, key := range slices.Sorted(maps.Keys(groups)) {
		group := groups[key]

		if err := ctx.Err(); err != nil {
			return nil, nil, false, err
		}

		owners, evidence := workflowEvidence(s.Index, group.occurrences)
		if len(owners) < opts.MinCallers {
			continue
		}

		id := "workflow:" + analysis.Fingerprint(key)
		if rule.ID == ruleCallerWorkflow {
			inventory = append(inventory, analysis.Item{
				Subject: id, Kind: "workflow", Location: evidence[0].Location,
				Values: map[string]float64{"operations": float64(len(group.targets)), "callers": float64(len(owners))}, Evidence: evidence,
			})

			continue
		}

		matching := map[string][]analysis.Evidence{}

		switch rule.ID {
		case ruleOverexposure:
			findings = appendSetupFindings(findings, s.Index, setup, opts.MinCallers, group, id)
		case ruleTemporalDecomposition, ruleConjoinedFunctions:
			matching = workflowSharedEvidence(group, known, representation)
		}

		for _, key := range slices.Sorted(maps.Keys(matching)) {
			findings = append(findings, workflowFinding(rule.ID, id, key, owners, slices.Concat(evidence, matching[key])))
		}
	}

	return findings, inventory, false, optionalErr
}

func decisionMatchesByOwner(observed map[string][]decisionMatch) map[string]map[string]decisionMatch {
	known := map[string]map[string]decisionMatch{}

	for id, sites := range observed {
		for _, site := range sites {
			if known[site.Owner] == nil {
				known[site.Owner] = map[string]decisionMatch{}
			}

			if _, exists := known[site.Owner][id]; !exists {
				known[site.Owner][id] = site
			}
		}
	}

	return known
}

func appendSetupFindings(findings []analysis.Finding, i *index.Index, setup []setupScenario, minCallers int, group workflowGroup, id string) []analysis.Finding {
	// Setup calls must target the same observed receiver throughout.
	var sameReceiver bool

	for _, o := range group.occurrences {
		first := o.calls[0].Receiver

		sameReceiver = first != "" && !slices.ContainsFunc(o.calls, func(c index.WorkflowCall) bool { return c.Receiver != first })
		if sameReceiver {
			break
		}
	}

	if !sameReceiver {
		return findings
	}

	for _, sc := range setup {
		if sc.target != "" && !slices.Contains(group.targets, sc.target) {
			continue
		}

		eligible := make([]workflowOccurrence, 0, len(group.occurrences))
		for _, occurrence := range group.occurrences {
			if sc.matchesCaller(i, occurrence.owner) {
				eligible = append(eligible, occurrence)
			}
		}

		configured, proof := workflowEvidence(i, eligible)
		if len(configured) >= minCallers {
			findings = append(findings, workflowFinding(ruleOverexposure, id, sc.id, configured, proof))
		}
	}

	return findings
}

func workflowSharedEvidence(group workflowGroup, known map[string]map[string]decisionMatch, representation map[string]map[string]analysis.Evidence) map[string][]analysis.Evidence {
	const maxProofsPerDecision = 8

	matching := map[string][]analysis.Evidence{}
	counts := map[string]int{}
	decisions := map[string][]analysis.Evidence{}

	for _, target := range slices.Compact(slices.Sorted(slices.Values(group.targets))) {
		for did, observation := range known[target] {
			counts[did]++
			if len(decisions[did]) < maxProofsPerDecision {
				decisions[did] = append(decisions[did], decisionEvidence(did, observation))
			}
		}
	}

	for did, count := range counts {
		if count >= 2 {
			matching["decision:"+did] = decisions[did]
		}
	}

	for field, proof := range sharedRepresentation(group.occurrences[0].calls, representation) {
		matching["representation:"+field] = proof
	}

	return matching
}

func callerOwner(i *index.Index, id string) string {
	for symbol := i.Symbols[id]; symbol.Kind == index.SymbolClosure && symbol.Owner != ""; symbol = i.Symbols[id] {
		id = symbol.Owner
	}

	return id
}

func workflowEvidence(i *index.Index, occurrences []workflowOccurrence) (map[string]struct{}, []analysis.Evidence) {
	const maxWorkflowEvidence = 25

	owners := make(map[string]struct{})

	var evidence []analysis.Evidence

	for _, occurrence := range occurrences {
		owner := callerOwner(i, occurrence.owner)
		if _, exists := owners[owner]; exists {
			continue
		}

		owners[owner] = struct{}{}

		if len(evidence)+len(occurrence.calls) > maxWorkflowEvidence {
			continue
		}

		bindings := make(map[string]int)

		for _, call := range occurrence.calls {
			reason := ""

			if call.Receiver != "" {
				if bindings[call.Receiver] == 0 {
					bindings[call.Receiver] = len(bindings) + 1
				}

				role := "Receiver"
				if call.Call.Receiver == "" {
					role = "Result"
				}

				reason = role + " binding " + strconv.Itoa(bindings[call.Receiver]) + " within the sequence"
			}

			evidence = append(evidence, analysis.Evidence{
				Kind: "workflow-call", Subject: occurrence.owner,
				Target: call.Target, Location: &call.Location, Certainty: analysis.Direct, Reason: reason,
			})
		}
	}

	return owners, evidence
}

func workflowFinding(rule, id, identity string, owners map[string]struct{}, proof []analysis.Evidence) analysis.Finding {
	message := "Independent callers repeat the same sequence of resolved operations."
	if rule == ruleConjoinedFunctions {
		message = "Repeated caller workflows contain operations sharing a configured design decision."
	}

	return analysis.Finding{
		Subject: id, Identity: identity, Location: proof[0].Location, Evidence: proof,
		Category: analysis.Candidate, Confidence: analysis.Direct, Message: message,
		Hypothesis: "Review which parts of the sequence belong to the caller contract and which carry shared setup or representation choices.",
		Comparison: &analysis.Comparison{Version: analysis.ComparisonVersion, Complete: true, Keys: slices.Sorted(maps.Keys(owners))},
	}
}

func parameterForwarding(ctx context.Context, i *index.Index, data jsontext.Value) ([]analysis.Item, error) {
	opts, err := parameterOptions(data)
	if err != nil {
		return nil, err
	}

	return parameterChainItems(ctx, i, opts)
}

const (
	itemParameterChain   = "parameter-chain"
	evidenceParameterUse = "parameter-use"
)

func parameterChainItems(ctx context.Context, i *index.Index, opts forwardingOptions) ([]analysis.Item, error) {
	uses, firstUse, err := parameterUses(ctx, i)
	if err != nil {
		return nil, err
	}

	out, err := parameterDestinations(ctx, i)
	if err != nil {
		return nil, err
	}

	incoming := map[string]struct{}{}

	for id, d := range out {
		if d.multiple || d.count != uses[id] {
			delete(out, id)
			continue
		}

		incoming[d.id] = struct{}{}
	}

	ids := slices.Sorted(maps.Keys(out))

	items, err := parameterPaths(ctx, i, opts, out, incoming, firstUse, ids)
	if err != nil {
		return nil, err
	}

	return appendParameterCycles(ctx, i, opts, out, ids, items)
}

type parameterDestination struct {
	id       string
	site     analysis.Location
	count    int
	multiple bool
}

func parameterUses(ctx context.Context, i *index.Index) (map[string]int, map[string]index.Reference, error) {
	parameterIDs := make(map[string]struct{})

	for _, fn := range i.Functions {
		for _, p := range fn.ParameterIDs {
			if p != "" {
				parameterIDs[p] = struct{}{}
			}
		}
	}

	uses := make(map[string]int)
	firstUse := make(map[string]index.Reference)

	for n, r := range i.References {
		if n%cancelCheckInterval == 0 && ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}

		if r.Generated || r.Test {
			continue
		}

		if _, exists := parameterIDs[r.Target]; exists {
			uses[r.Target]++
			if _, seen := firstUse[r.Target]; !seen {
				firstUse[r.Target] = r
			}
		}
	}

	return uses, firstUse, nil
}

func parameterDestinations(ctx context.Context, i *index.Index) (map[string]parameterDestination, error) {
	out := make(map[string]parameterDestination)

	for id, fn := range i.Functions {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		sym := i.Symbols[id]
		if sym.Generated || sym.Test || fn.Body == nil {
			continue
		}

		params := make(map[string]struct{}, len(fn.ParameterIDs))
		for _, p := range fn.ParameterIDs {
			if p != "" {
				params[p] = struct{}{}
			}
		}

		collectParameterDestinations(i, fn, params, out)
	}

	return out, nil
}

func collectParameterDestinations(i *index.Index, fn index.Function, params map[string]struct{}, out map[string]parameterDestination) {
	for _, call := range fn.Calls {
		callee := i.Functions[call.Target]
		if call.Certainty != analysis.Direct || call.Variadic || len(call.Slots)-call.SlotOffset != len(callee.ParameterIDs) {
			continue
		}

		for idx, input := range call.Slots[call.SlotOffset:] {
			next := callee.ParameterIDs[idx]
			if _, exists := params[input]; !exists || next == "" {
				continue
			}

			fromObj, toObj := i.Symbols[input].Object, i.Symbols[next].Object
			if fromObj == nil || toObj == nil || !types.Identical(fromObj.Type(), toObj.Type()) {
				continue
			}

			d := out[input]

			d.multiple = d.multiple || (d.id != "" && d.id != next)
			if d.id == "" {
				d.id, d.site = next, call.Location
			}

			d.count++
			out[input] = d
		}
	}
}

func walkParameterChain(out map[string]parameterDestination, id string, maxDepth int) (string, []analysis.Evidence) {
	at := id

	var evidence []analysis.Evidence

	seen := map[string]struct{}{}
	for len(evidence) < maxDepth {
		if _, exists := seen[at]; exists {
			break
		}

		seen[at] = struct{}{}

		d, ok := out[at]
		if !ok {
			break
		}

		reason := ""
		if d.count > 1 {
			reason = strconv.Itoa(d.count) + " forwarding sites; first site shown"
		}

		evidence = append(evidence, analysis.Evidence{
			Kind: "parameter-forward", Subject: at, Target: d.id,
			Location: &d.site, Certainty: analysis.Direct, Reason: reason,
		})
		at = d.id
	}

	return at, evidence
}

func parameterPaths(ctx context.Context, i *index.Index, opts forwardingOptions, out map[string]parameterDestination, incoming map[string]struct{}, firstUse map[string]index.Reference, ids []string) ([]analysis.Item, error) {
	var items []analysis.Item

	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if _, exists := incoming[id]; exists {
			continue
		}

		at, evidence := walkParameterChain(out, id, opts.MaxDepth)

		steps := len(evidence)
		if steps < opts.MinIntermediate {
			continue
		}

		detail := "No use of the terminal positional parameter was observed."
		if _, ok := out[at]; ok {
			detail = "The witness reached a cycle or the requested bound."
		} else if use, observed := firstUse[at]; observed {
			detail = "The terminal positional parameter has observed uses outside a proven shape-preserving forwarding chain."

			evidence = append(evidence, analysis.Evidence{
				Kind: evidenceParameterUse, Subject: use.Source, Target: at,
				Location: &use.Location, Certainty: analysis.Direct,
				Reason: "Observed use of a positional slot without one proven forwarding continuation.",
			})
		}

		items = append(items, analysis.Item{
			Kind: itemParameterChain, Subject: id, Package: i.Symbols[id].Package, Location: evidence[0].Location,
			Evidence: evidence, Values: map[string]float64{"steps": float64(steps)}, Detail: detail,
		})
	}

	return items, nil
}

func appendParameterCycles(ctx context.Context, i *index.Index, opts forwardingOptions, out map[string]parameterDestination, ids []string, items []analysis.Item) ([]analysis.Item, error) {
	// Each eligible positional slot has one outgoing edge. The repeated
	// suffix of a walk is therefore one strongly connected component.
	visited := make(map[string]struct{})

	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if _, exists := visited[id]; exists {
			continue
		}

		var path []string

		onPath := make(map[string]int)

		at := id
		for at != "" {
			if _, exists := visited[at]; exists {
				break
			}

			if len(path)%cancelCheckInterval == 0 && ctx.Err() != nil {
				return nil, ctx.Err()
			}

			if start, repeated := onPath[at]; repeated {
				component := path[start:]
				if len(component) >= opts.MinIntermediate {
					first := slices.Min(component)
					_, evidence := walkParameterChain(out, first, opts.MaxDepth)
					items = append(items, analysis.Item{
						Kind: "parameter-cycle", Subject: first, Package: i.Symbols[first].Package,
						Location: evidence[0].Location, Evidence: evidence, Values: map[string]float64{"members": float64(len(component))},
						Detail: "A cycle of known forwarding slots has no proven terminal consumer.",
					})
				}

				break
			}

			onPath[at] = len(path)
			path = append(path, at)
			at = out[at].id
		}

		for _, node := range path {
			visited[node] = struct{}{}
		}
	}

	return items, nil
}

func parameterForwardingRule(ctx context.Context, i *index.Index, data jsontext.Value) ([]analysis.Finding, []analysis.Item, error) {
	opts, err := parameterOptions(data)
	if err != nil {
		return nil, nil, err
	}

	items, err := parameterChainItems(ctx, i, opts)
	if err != nil || !opts.Advisory {
		return nil, items, err
	}

	var findings []analysis.Finding

	for _, item := range items {
		if item.Kind != itemParameterChain || item.Evidence[len(item.Evidence)-1].Kind != evidenceParameterUse ||
			protocolParameter(i.Symbols[item.Subject].Object) {
			continue
		}

		findings = append(findings, analysis.Finding{
			Category: analysis.Candidate, Confidence: analysis.Direct,
			Severity: analysis.Info, Subject: item.Subject, Package: item.Package, Location: item.Location,
			Message:    "A parameter crosses several directly observed forwarding slots.",
			Hypothesis: "Review which layer owns the parameter and which layers need it for request, transaction or security semantics.",
			Evidence:   slices.Clone(item.Evidence), Metrics: item.Values,
		})
	}

	return findings, items, nil
}

func protocolParameter(parameter types.Object) bool {
	if parameter == nil {
		return false
	}

	t := types.Unalias(parameter.Type())
	if pointer, ok := t.(*types.Pointer); ok {
		t = types.Unalias(pointer.Elem())
	}

	named, ok := t.(*types.Named)
	if !ok || named.Obj().Pkg() == nil {
		return false
	}

	name := named.Obj().Name()
	switch named.Obj().Pkg().Path() {
	case "context":
		return name == "Context"
	case "database/sql":
		return name == "Tx"
	case "net/http":
		return name == "Request"
	}

	return false
}

func contractFacts(ctx context.Context, i *index.Index) ([]analysis.Item, error) {
	var inventory []analysis.Item

	links := make(map[string][]analysis.Evidence)
	for _, link := range i.DocLinks {
		links[link.Source] = append(links[link.Source], analysis.Evidence{
			Kind: "godoc-local-link", Subject: link.Source, Target: link.Target,
			Location: &link.Location, Certainty: analysis.Direct,
		})
	}

	for _, sym := range i.Symbols {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if sym.External || sym.Test || sym.Generated || !sym.Exported {
			continue
		}

		switch sym.Kind {
		case index.SymbolFunc, index.SymbolMethod, index.SymbolType, index.SymbolVar, index.SymbolConst:
			detail := "No attached GoDoc."
			if sym.Documented {
				detail = "Attached GoDoc observed."
			}

			item := analysis.Item{Kind: "public-contract", Subject: sym.ID, Package: sym.Package, Location: &sym.Location, Detail: detail, Evidence: links[sym.ID]}
			if obj, ok := sym.Object.(*types.Func); ok {
				addCallableContract(&item, sym.ID, obj.Signature(), i.Functions[sym.ID].Calls)
			}

			inventory = append(inventory, item)
		}
	}

	slices.SortFunc(inventory, func(a, b analysis.Item) int { return cmp.Compare(a.Subject, b.Subject) })

	return inventory, nil
}

func addCallableContract(item *analysis.Item, id string, signature *types.Signature, calls []index.Call) {
	const maxGoDocLinkEvidence = 16

	item.Values = map[string]float64{
		"parameterSlots": float64(signature.Params().Len()),
		"resultSlots":    float64(signature.Results().Len()),
	}

	errorType := types.Universe.Lookup("error").Type()
	for v := range signature.Results().Variables() {
		if types.Identical(v.Type(), errorType) {
			item.Values["errorResults"]++
		}
	}

	item.Values["observedCalls"] = float64(len(calls))
	for _, call := range calls {
		if call.Certainty != analysis.Direct || call.Target == "" {
			continue
		}

		item.Values["directCalls"]++
		if len(item.Evidence) < maxGoDocLinkEvidence {
			item.Evidence = append(item.Evidence, analysis.Evidence{
				Kind: "contract-direct-call", Subject: id, Target: call.Target,
				Location: &call.Location, Certainty: analysis.Direct,
			})
		}
	}
}

func optionalSlotFindings(ctx context.Context, i *index.Index, opts workflowSettings) ([]analysis.Finding, error) {
	var findings []analysis.Finding

	work := 0

	for _, scenario := range opts.CommonScenarios {
		if len(scenario.OptionalSlots) == 0 {
			continue
		}

		observed, err := observeOptionalSlots(ctx, i, scenario, &work)
		if err != nil {
			return findings, err
		}

		if finding, ok := optionalSlotFinding(opts.MinCallers, scenario, observed); ok {
			findings = append(findings, finding)
		}
	}

	return findings, nil
}

type slotWitness struct {
	caller string
	call   index.Call
}

func observeOptionalSlots(ctx context.Context, i *index.Index, scenario commonScenario, work *int) (map[string]map[string]slotWitness, error) {
	const maxOptionalSlotMatchAttempts = 2_000_000

	if err := validateOptionalSlotTarget(i.Symbols[scenario.Target], scenario.OptionalSlots); err != nil {
		return nil, err
	}

	p, _ := config.CompilePattern(scenario.Caller)

	observed := map[string]map[string]slotWitness{}

	for _, id := range slices.Sorted(maps.Keys(i.Functions)) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		sym := i.Symbols[id]

		owner := callerOwner(i, id)
		if sym.External || sym.Test || sym.Generated || !p.Match(id) && !p.Match(owner) && !p.Match(sym.Package) {
			continue
		}

		for _, call := range i.Functions[id].Calls {
			*work++
			if *work > maxOptionalSlotMatchAttempts {
				return nil, errors.New("optional argument matching budget exceeded")
			}

			if *work%cancelCheckInterval == 0 && ctx.Err() != nil {
				return nil, ctx.Err()
			}

			if call.Target != scenario.Target || call.Certainty != analysis.Direct || len(call.ArgumentDigests) == 0 {
				continue
			}

			tuple := optionalSlotTuple(scenario, call)
			if tuple == nil {
				continue
			}

			key := analysis.Fingerprint(tuple...)
			if observed[key] == nil {
				observed[key] = map[string]slotWitness{}
			}

			if _, seen := observed[key][owner]; !seen {
				observed[key][owner] = slotWitness{caller: id, call: call}
			}
		}
	}

	return observed, nil
}

func validateOptionalSlotTarget(target index.Symbol, slots []int) error {
	fn, ok := target.Object.(*types.Func)
	if !ok {
		return errors.New("common scenario target with optional slots is unresolved")
	}

	signature := fn.Signature()
	params := signature.Params().Len()

	for _, slot := range slots {
		if slot >= params {
			return errors.New("common scenario optional slot is outside the resolved signature")
		}

		if signature.Variadic() && slot == params-1 {
			return errors.New("common scenario optional slot cannot select a variadic parameter")
		}
	}

	return nil
}

func optionalSlotTuple(scenario commonScenario, call index.Call) []string {
	tuple := make([]string, 0, len(scenario.OptionalSlots))
	for _, slot := range scenario.OptionalSlots {
		actual := slot + call.SlotOffset
		if actual >= len(call.ArgumentDigests) || call.ArgumentDigests[actual] == "" {
			break
		}

		tuple = append(tuple, call.ArgumentDigests[actual])
	}

	if len(tuple) != len(scenario.OptionalSlots) {
		return nil
	}

	return tuple
}

func optionalSlotFinding(minCallers int, scenario commonScenario, observed map[string]map[string]slotWitness) (analysis.Finding, bool) {
	const maxOptionalSlotEvidence = 32

	groups := 0

	var (
		evidence []analysis.Evidence
		reason   string
	)

	ownerAgreements := make(map[string]int)

	for _, key := range slices.Sorted(maps.Keys(observed)) {
		matches := observed[key]
		if len(matches) < minCallers {
			continue
		}

		if groups == 0 {
			reason = optionalSlotReason(scenario.OptionalSlots)
		}

		groups++

		for _, owner := range slices.Sorted(maps.Keys(matches)) {
			ownerAgreements[owner]++
			if len(evidence) < maxOptionalSlotEvidence {
				match := matches[owner]
				evidence = append(evidence, analysis.Evidence{
					Kind: "optional-arguments", Subject: match.caller, Target: match.call.Target,
					Location: &match.call.Location, Certainty: analysis.Direct, Reason: reason,
				})
			}
		}
	}

	if groups == 0 {
		return analysis.Finding{}, false
	}

	return analysis.Finding{
		Subject: scenario.Target, Identity: scenario.ID, Location: evidence[0].Location, Evidence: evidence,
		Category: analysis.Candidate, Confidence: analysis.Direct,
		Message:    "Configured common callers repeat values in optional argument slots.",
		Hypothesis: "Check whether the caller contract can reduce repeated setup while preserving security and error semantics.",
		Metrics:    map[string]float64{"callers": float64(len(ownerAgreements)), "agreementGroups": float64(groups)},
		Comparison: optionalAgreementComparison(ownerAgreements, groups),
	}, true
}

func optionalSlotReason(slots []int) string {
	text := []byte("Configured parameter slots [")

	for i, slot := range slots {
		if i != 0 {
			text = append(text, ' ')
		}

		text = strconv.AppendInt(text, int64(slot), 10)
	}

	return string(append(text, ']'))
}

// Compare the amount and distribution of agreement without retaining digests
// of argument values in the report or baseline.
func optionalAgreementComparison(ownerAgreements map[string]int, groups int) *analysis.Comparison {
	comparison := &analysis.Comparison{Version: analysis.ComparisonVersion, Complete: true}
	for n := 1; n <= groups && comparison.Complete; n++ {
		addComparisonKey(comparison, analysis.Fingerprint("optional-agreement-group", strconv.Itoa(n)))
	}

	for _, owner := range slices.Sorted(maps.Keys(ownerAgreements)) {
		addComparisonKey(comparison, owner)

		for n := 2; n <= ownerAgreements[owner] && comparison.Complete; n++ {
			addComparisonKey(comparison, analysis.Fingerprint("optional-owner-agreement", owner, strconv.Itoa(n)))
		}

		if !comparison.Complete {
			break
		}
	}

	return comparison
}

func representationByOwner(i *index.Index) map[string]map[string]analysis.Evidence {
	result := make(map[string]map[string]analysis.Evidence)

	for _, r := range i.References {
		if r.Test || r.Generated || !r.OwnReceiver || r.Certainty != analysis.Direct || i.Symbols[r.Target].Kind != index.SymbolField {
			continue
		}

		kind := evidenceRepresentationRead
		if r.Shared && writes(r.Kind) {
			kind = evidenceRepresentationWrite
		} else if !reads(r.Kind) {
			continue
		}

		if result[r.Source] == nil {
			result[r.Source] = make(map[string]analysis.Evidence)
		}

		previous := result[r.Source][r.Target]
		if previous.Kind == "" || previous.Kind == evidenceRepresentationRead && kind == evidenceRepresentationWrite {
			result[r.Source][r.Target] = analysis.Evidence{
				Kind: kind, Subject: r.Source, Target: r.Target,
				Location: &r.Location, Certainty: analysis.Direct,
			}
		}
	}

	return result
}

func sharedRepresentation(calls []index.WorkflowCall, representation map[string]map[string]analysis.Evidence) map[string][]analysis.Evidence {
	if len(representation) == 0 {
		return nil
	}

	matched := make(map[string][]analysis.Evidence)

	seenReceivers := make(map[string]struct{})
	for _, first := range calls {
		if _, exists := seenReceivers[first.Receiver]; first.Receiver == "" || exists {
			continue
		}

		seenReceivers[first.Receiver] = struct{}{}
		fields := make(map[string][]analysis.Evidence)
		written := make(map[string]struct{})

		seenTargets := make(map[string]struct{})
		for _, call := range calls {
			if _, exists := seenTargets[call.Target]; call.Receiver != first.Receiver || exists {
				continue
			}

			seenTargets[call.Target] = struct{}{}
			for field, proof := range representation[call.Target] {
				fields[field] = append(fields[field], proof)
				if proof.Kind == evidenceRepresentationWrite {
					written[field] = struct{}{}
				}
			}
		}

		for field, evidence := range fields {
			if _, hasWrite := written[field]; len(evidence) >= 2 && hasWrite && matched[field] == nil {
				matched[field] = evidence
			}
		}
	}

	return matched
}
