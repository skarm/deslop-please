# Architecture review

Start with a specific usage scenario or proposed change. Use scan findings and graphs to locate evidence, then check the source, contracts, and tests. [Agent instructions](examples/AGENTS.md)

## Design principles

- **Change amplification** occurs when one change requires coordinated edits across several places. Trace the shared decision and identify which owners would have to change.
- **Cognitive load** is the knowledge a reader or caller needs to complete a task. Read a typical call site and identify the inputs, ordering, defaults, and error handling it must understand.
- **Unknown unknowns** are obligations or dependencies that a reader has little reason to look for. Trace the path from the caller's contract to the hidden requirement.

A module in this sense can be a Go function, type, package, or group of packages. A deep module provides substantial behavior through a simple contract. The contract includes obligations that the Go signature leaves implicit, such as ownership, concurrency, and error recovery.

## Trace the decision

1. Start at a representative caller. Describe what it is trying to do and what it must know about other packages or operations to do it. Include published API consumers outside the scan scope when they are relevant.
2. Find the owner of the decision or invariant. Trace calls, type references, field access, or agreed call order back to the code that establishes it. For each dependency, distinguish what you observed from what you inferred.
3. Describe a plausible change. Identify the edits it would require and the additional places you would have to inspect for compatibility. If the scan cannot resolve a call or reach a consumer, record the gap.
4. Check whether the dependency serves a real obligation. A representation type can be a public wire contract. A wrapper can enforce authorization or preserve an older API. A sequence of calls can reflect independent lifecycle stages with clear preconditions. Look for setup or defaults that every caller repeats, representation exposed through operations on private state, and use-case policy that general code must understand.

## Compare designs

For a substantial change, compare at least two workable designs. Include the current design if it remains viable. Sketch the usual caller code and the resulting dependencies for each. Identify which component would own the decision, and compare the effect on compatibility, data ownership, cancellation, and error handling.

Read beyond the function signature. Review which values are valid, whether calls may overlap, who closes or mutates resources, and which failures callers must distinguish using `errors.Is` or `errors.As`. Preserve established behavior unless the change explicitly revises the contract. If a design relies on a performance claim, measure the affected path.

For issues that require semantic judgment, run `deslop rules explain` with `review-comments`, `review-naming`, `review-obviousness`, or `review-error-contract` for questions to apply at a specific call site. [Rule reference](rules.md#contracts-documentation-and-naming)

## Record the outcome

Group findings that arise from the same decision. Cite rule IDs and source locations, explain the affected scenario, and give the reason for the disposition.

- **Confirmed.** The evidence shows a specific cost or risk in the scenario.
- **Justified.** The relationship is real and supports an obligation that matters at this boundary.
- **False positive.** The source or policy rules out the specific hypothesis.
- **Unknown.** A consumer, contract, or dependency remains unverified. Identify what would resolve the question.

When a change is made, report the contract it preserves or revises and the tests and follow-up analysis that verified it. [Worked examples](review-examples.md)
