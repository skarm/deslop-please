# Go architecture review with deslop

Use `deslop` for Go architecture reviews and changes to package boundaries, public contracts, or ownership across components. Use the `deslop` skill for detailed call tracing and review workflows when installed. If the CLI is unavailable, review the source and tests and report the missing analysis.

## Run the relevant checks

- Use the project's `deslop` version and analysis settings from CI when available. Run from the Go module root or pass `--root`. For a `go.work` root, use `--workspace` unless configuration already enables workspace mode. Match the build profile to the question and include packages that could depend on the changed boundary.
- For an exploratory scan with a prepared Go cache, run `deslop scan --offline --fail-on=none --format=json`. Read `findings` even on exit `0`. Check `status`, `coverage`, `rules`, and `issues`. Verify that the relevant packages were covered and the rules ran. On exit `2`, inspect stderr and any report issues. Use `--partial` when the available results would help and document the coverage gaps.
- To find dependents, use `deslop impact --offline --kind=symbols --symbol=ID --format=json` with the quoted full ID from `deslop graph --offline --kind=symbols --format=json`. Inspect the dependency paths in source and account for relevant consumers outside the scan.

## Review findings against the source

- Use the rule ID and reported locations to check the declarations, callers, and tests. Treat a candidate as a design hypothesis. For a policy finding, verify the configured boundary. Use `deslop rules explain RULE_ID` when the rule's scope matters.
- Identify the component that owns the decision and a concrete caller or change scenario. Explain what knowledge the caller needs, which edits must happen together, or which contract justifies the dependency.
- Group findings with a shared cause. Cite source locations and give each group a verdict with its reason. Identify it as confirmed, justified, false positive, or unknown. For unknowns, name the evidence that would resolve them.

## Verify changes

- Run the affected Go tests and repeat the analysis with the same build profile, package scope, and project rules. Use the CI baseline check and its existing baseline when configured. Otherwise, compare complete scans when a pre-change report is available.
- Changes to project baselines, severity thresholds, and suppressions require explicit authorization. Report the checks run and any gaps that affect the conclusion.
