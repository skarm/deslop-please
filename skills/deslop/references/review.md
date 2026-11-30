# Architecture review

Start with the caller, dependency, or proposed change in the request. Reuse a supplied report when its source and scope are adequate. Use the full package scope for boundary reviews and narrow local investigations when outside consumers are accounted for.

```sh
deslop scan --offline --fail-on=none --format=json
```

`--fail-on=none` keeps findings visible while disabling the severity gate. With a configured gate, exit `1` means findings met the threshold. Check `coverage.build`, `coverage.patterns`, and `coverage.packages` against the intended scope and verify that relevant entries in `rules` have status `ran`. A skipped or failed rule leaves a coverage gap.

## Verify findings against the source

1. Use `ruleId`, `subject`, `location`, `related`, and `evidence` to find the declaration and use sites. Resolve paths relative to the analysis root. Verify the observed property of a `fact` and check the policy if it applies. For a `candidate`, use `hypothesis` and the report's `reviewHints` to identify the claim to test. `confidence` describes the static evidence. Use `inventory` to locate supporting code and `deslop rules explain RULE_ID` for the rule's scope.
2. Follow a representative caller or plausible change to the component that owns the decision. Check which details a caller needs and which edits would need coordination. Read the contract and relevant tests for obligations such as call order, compatibility, ownership, or errors. A getter that exposes a documented public identifier can preserve encapsulation even when it simply returns a field.
3. Report a verdict grounded in evidence. **Confirmed** means the scenario shows a concrete cost or risk. **Justified** means the observed relationship serves a contract or invariant. **False positive** means the source or policy disproves the observation or hypothesis. **Unknown** means a caller, contract, or dependency remains unverified. Say what evidence would settle it.

Group findings by cause. Retain the rule IDs, source locations, affected scenario, and reason for each verdict. Prioritize confirmed findings by their effects on callers or plausible future changes. State material limits such as unresolved dispatch or callers outside the analyzed scope.

When recommending a boundary change, compare how the representative caller uses the current and proposed APIs. Name the guarantees the proposed API must preserve.

For naming, documentation, or error contracts, find `review-only` guidance with `deslop rules list --format=json` and use `rules explain` for questions to apply at the call site.

## Verify changes

If the task includes edits, check affected consumers and run the relevant tests. Compare complete before and after scans with the same scope, profile, and settings when available. Match findings by `fingerprint` and inspect their evidence for changes.

When CI has an existing baseline, use its path, build profile, scope, rule selection, and policy. Replace the path in this example with the one from CI.

```sh
deslop baseline check --baseline .deslop-baseline.json --format=json
```

Review `new` and `worsened` first. For `changed`, verify the evidence in source. For `unknown`, report what remains uncertain. Use `baselineEvidence` where available and check `baselineSummary` for resolved findings. Inspect expired suppressions and explain any baseline incompatibility before relying on the comparison. Changes to project baselines, severity thresholds, or suppressions require explicit authorization.
