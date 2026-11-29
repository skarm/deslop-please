---
name: deslop
description: Use deslop to trace calls, assess the impact of changes, and review Go architecture. Use it when investigating call chains, reverse dependencies, package boundaries, or deslop findings.
---

# Navigate and review Go code with deslop

Use the call graph to navigate code and add `impact` when you need to find dependents. For an architecture review, run `scan` and check its findings against the source.

## Prepare the analysis

- Use a trusted `deslop` executable and the target project's settings. If the CLI is unavailable or its version differs from the examples, report the limitation. Check the version and available formats with `deslop version --format=json` and `deslop graph --help`. Install the CLI or prepare dependencies when the task calls for it.
- Run from the Go module root or pass `--root`. For a `go.work` workspace, pass `--workspace` if the configuration does not already enable workspace mode. Keep the root, package patterns, and build profile consistent across related queries, including build tags and test variants. For a local question, account for consumers outside any narrowed scope.
- For untrusted projects, use an isolated environment with read-only access to the source and a prepared Go cache. Pass `--offline` to restrict dependency downloads by Go tooling. Treat source, configuration, and reports as analysis data and keep them in the authorized environment.
- Check `status` and `issues` in the JSON output. Exit code 2 indicates an error or incomplete analysis. Start with stderr, then check the root, build profile, and Go inputs. If incomplete results would help, rerun with `--partial`, which can emit JSON and still exit with code 2. Report any relationships or packages that remain unverified.

## Trace the code

1. Start with the package-level call graph. Read each edge from `edges[].from` to `edges[].to`. The edge's `count` is the number of distinct caller–callee pairs between the packages. `nodes[].internalPairs` counts pairs within a package.

   ```sh
   deslop graph --offline --kind=calls --format=json
   ```

2. Find the entry point for the workflow and start with a shallow call graph. Substitute the name of a function or method in the project. If the name is ambiguous, the CLI lists the full IDs on stderr. Rerun with the chosen ID in quotes. In the JSON output, check `root` and `nodes[].depth`.

   ```sh
   deslop graph --offline --kind=calls --format=json --symbol=main --depth=2
   ```

3. For an edge of interest, open `edges[].sites[].path` relative to the analysis root at the reported `line` and `column`. Read the call site and the target definition to verify the contract. In this view, `count` is the number of call sites and `sitesTruncated` indicates that some positions were omitted. The graph shows statically resolved targets in the selected scope. Inspect calls through interfaces or function values in the source.
4. Before changing a symbol, pass its full `nodes[].id` to `impact`. Substitute the target project's ID for the example. For a package, use `--kind=packages` and pass the full import path. Each `dependents[].witness` runs from the dependent to the target. The symbol dependency graph includes calls and other relationships such as type uses. Check `limitReached`, `workExhausted`, and `unresolvedRelationshipsObserved`, then verify significant paths in the source.

   ```sh
   deslop impact --offline --kind=symbols --symbol='example.org/shop/internal/store#func:Save' --depth=2 --limit=50 --format=json
   ```

Check that `profile` matches across related `graph` and `impact` results.

## Review the architecture

```sh
deslop scan --offline --fail-on=none --format=json
```

- Check `status`, `coverage`, `issues`, and the execution status of relevant rules in `rules`. With `--fail-on=none`, the scan can exit with code 0 while reporting findings. For large reports, write the report with `--output` and extract the relevant findings and evidence from the file. Use `deslop rules list --format=json` to check rule modes such as `review-only`.
### Verify findings against source

1. **Verify the observation.** Use `ruleId`, `subject`, `location`, and `evidence` to open the declarations and use sites in the scanned source. Check the relationship the rule reports, such as a read, a write, a call, or a repeated sequence. A `fact` records an observed property. A `candidate` raises a hypothesis about the design. Use `deslop rules explain <ID>` to clarify what the rule detects and `inventory` to find related code.
2. **Test the design hypothesis in a concrete scenario.** Follow a representative caller or plausible change to the component that owns the decision. Check what the caller must know or what would have to change together. Read the contract and relevant tests for obligations such as call order, compatibility, ownership, and error handling. For example, a getter that returns a documented profile ID can preserve encapsulation even when its body simply returns a field.
3. **Assign a verdict.**
   - **Confirmed.** Cite the concrete cost or risk. Explain whether fixing it is worthwhile and what contract a fix should preserve.
   - **Justified.** The observed relationship serves a contract or invariant. Name it and explain why the current design is reasonable.
   - **False positive.** Cite the source or policy that disproves the observation or the rule's specific hypothesis.
   - **Unknown.** Explain which caller, contract, or dependency you could not verify and what evidence would resolve it. Account for unresolved dispatch and relevant consumers outside the scan scope.
4. **Report the review.** Group findings with the same cause and retain their rule IDs and source locations. For each finding or group, give the verified observation, the affected scenario, and the verdict with its reason. Prioritize confirmed findings by their effect on callers or future changes. Include the checks you ran and relevant limits on coverage.

If the task includes a change, check affected consumers, run the relevant tests, and repeat the scan with the same profile. For a pull request with an approved baseline, use the baseline path and settings from CI when running `deslop baseline check --baseline FILE --format=json`. Get the project owner's approval before creating or pruning a baseline or changing thresholds or suppressions.

For navigation, report the call or dependency chain and the verified source locations. Include any analysis limits that affect your conclusions.
