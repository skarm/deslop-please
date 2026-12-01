# CLI and configuration reference

## Build profile and package scope

Use Go 1.27.4 or later. The Go executable must be on an absolute entry in `PATH`, and the installed toolchain must meet the analyzed project's Go version requirements. The loader uses the installed toolchain.

`scan`, `graph`, `impact`, and `baseline` accept a root and package patterns. Use the directory containing `go.mod` as the root, or enable `--workspace` for the directory containing `go.work`. The root defaults to the current directory and the package pattern defaults to `./...`. Put flags before package patterns.

```sh
deslop scan --root /path/to/module ./internal/...
deslop scan --root /path/to/workspace --workspace
```

For independent Go modules without a shared `go.work`, scan each module separately and keep one baseline per module. When comparing reports, identify the root and build profile each one covers.

Each explicit package pattern must select a local package with active sources in the current profile. Import patterns use Go's normalization when matching packages. If only some patterns match, the analysis is partial and lists the unmatched patterns. The default workspace scope can include members with no active packages.

Rule selection and rule worker flags apply to `scan` and each `baseline` subcommand. Set the suppression date and severity threshold on `scan` or `baseline check`. `graph` and `impact` accept scope, build profile, output, and query options.

Each run uses one build profile. Use `--goos` and `--goarch` for the target, `--tags` for build constraints, `--tests` to include test variants, and `--vendor` to load vendored dependencies. Run each target profile separately. Architecture metrics cover production code by default. Generated declarations can help resolve references. Dependencies may supply type and import context outside the diagnostic scope. The loader runs with `CGO_ENABLED=0`.

Scan and baseline check reports list local production packages that the requested patterns select only with cgo enabled. Each entry in `coverage.skippedPackages` contains the package import path and the reason it was skipped. SARIF records the same list in `runs[].properties.coverage`. The scan can be complete for the effective profile when other packages were analyzed. When the scope has no active local packages, use `--partial` to see the omissions and expect exit code 2.

Offline mode uses locally available dependencies by default. Prepare the Go module cache with `go mod download` in a trusted environment, or use `--vendor` for an existing vendor tree. With vendor mode off, `--offline=false` permits dependency requests through the public Go module proxy and checksum database. [Trust model](security.md)

## Project configuration

The CLI reads `.deslop.json` at the project root unless you select a file with `--config`. Explicit flags override file settings. Use one tag per element in `scan.tags`. The `--tags` flag takes a comma-separated list and replaces the configured tags.

Run `deslop config validate` to check configuration structure, known rule options, group references, patterns, and profile settings. A scan resolves groups against the loaded packages and checks whether Go supports the selected target.

```json
{
  "schemaVersion": 1,
  "scan": {"jobs": 4, "timeout": "2m", "failOn": "warning"},
  "groups": [
    {"id": "domain", "packages": ["example.com/app/internal/domain/**"]},
    {"id": "storage", "packages": ["example.com/app/internal/storage/**"]}
  ],
  "boundaries": [{"from": "domain", "deny": ["storage"]}],
  "rules": {
    "tangle": {"options": {"minNodes": 3, "minEdges": 4, "minDensity": 0.35}},
    "long-file": {"options": {"advisory": true}},
    "contract": {"enabled": true}
  }
}
```

Group package patterns and suppression path patterns match the entire path and are case-sensitive. `*` and `?` match within one path segment, and a `**` segment matches zero or more segments. A boundary's `deny` takes precedence over `allow`. An explicit `allow: []` forbids imports into any other matched group. `cross-layer-access` checks direct imports by default. Set `rules.cross-layer-access.options.transitive` to `true` to check bounded transitive paths.

Use `--strict-groups` or set `scan.strictGroups` to `true` to require every group selector to match a package in the current production package graph. Loaded dependency context counts. A selector with no matches makes the analysis incomplete and exits with code 2. Use `--partial` to list the selectors in the report's `issues`. A narrower package selection or a different build profile can put a group outside the graph. Pass `--strict-groups=false` to override the configuration for that run.

`--rules` replaces the usual rule selection with the listed IDs. `--exclude-rules` removes rules after selection. Without those flags, the defaults and `rules.<ID>.enabled` control selection. Use `deslop rules list --format=json` for modes, categories, and required inputs, or `deslop rules explain RULE_ID` for an individual rule. [Rule reference](rules.md)

## Baseline and suppressions

Use the same build profile, modules, package patterns, diagnostic rules, and policy when creating and checking a baseline. The scope fingerprint records those inputs. Inventory-only rules can be added or removed independently. In strict group mode, baseline comparison requires a match for every group selector. If the scope changes, review a complete scan and create a baseline for that scope. [CI workflow](integrations.md#ci)

Recreate baselines for scans that use semantic references after upgrading to the new declaration and external-test IDs and the expanded dependency and shared-storage observations. Scans that use `field-leak`, `api-leak`, `decision-leakage`, `overexposure`, `conjoined-functions`, or `repetition` also need a new baseline when upgrading those rules to version 2. Update any exact suppression fingerprints for findings whose identity changed.

When upgrading `repetition` to version 3, recreate baselines for scans that select this rule and review its exact suppression selectors. Typed literal matching can split or merge existing groups.

Including the optional `near-repetition` or `branch-repetition` rule changes the diagnostic scope. Create a baseline with the rule selection you want to check in CI. The added source ranges for `repetition` are reporting fields and use the same finding and comparison identities.

A finding's fingerprint uses its rule ID and version, subject, and stable cause. Line shifts and severity changes preserve identity. A baseline check gates unsuppressed `new` and `worsened` findings at the configured severity threshold. The same threshold applies to findings whose matching suppressions have all expired, even if their baseline state is `existing`. An active matching suppression continues to cover the finding. Review the `changed` and `unknown` results alongside any comparison evidence. A complete check reports resolved entries in `baselineSummary`. For comparable cycle evidence, a strict reduction can be `changed`, a strict expansion can be `worsened`, and a proven merge of previous cycles can be `new`. When evidence is insufficient, the comparison preserves uncertainty.

`deslop baseline prune --baseline INPUT --output OUTPUT` removes only entries whose resolution is established. Baseline creation and pruning require a complete scan and an explicit output destination. Both write JSON snapshots with a 16 MiB read and write limit. An oversized result leaves any existing output file intact.

Each suppression needs a `rule`, a `reason`, and exactly one selector. Use an exact `fingerprint`, an exact `subject`, or a report-relative `path` pattern. Active matches take precedence in that order, with configuration order breaking ties. Set `expires` to the first UTC date on which the suppression expires. Use `--as-of YYYY-MM-DD` for a reproducible check. The audit keeps up to 64 decisions per finding, including the effective suppression and the first expired match when present. Use reasons suitable for the report's audience.

For example, this `.deslop.json` entry suppresses a finding in a legacy transport until the migration deadline.

```json
{
  "schemaVersion": 1,
  "suppressions": [
    {
      "rule": "cross-layer-access",
      "path": "internal/transport/legacy.go",
      "reason": "The legacy transport must support the same protocol until migration is complete.",
      "expires": "2027-03-01"
    }
  ]
}
```

## Dependency graphs and impact

`deslop graph` exports dependency graphs as JSON or DOT. Set `--kind` to `packages`, `symbols`, `owners`, or `groups`. JSON includes `kind`, `status`, `profile`, `nodes`, and `edges`. Nodes and edges appear in stable order. An edge identifies the relationship, its certainty, its count, and the available source positions.

- **Packages** connect production packages by imports. Depending on the scope, the graph can include local context and external targets.
- **Symbols** connect declarations through calls, reads, writes, address-taking, type uses, and initialization. The graph can retain inferred relationships with their certainty. The call view uses statically resolved targets in the selected scope. Calls through interfaces and unresolved function values can therefore require source review.
- **Owners** group implementation dependencies by the declaration responsible for them. A receiver type owns its concrete methods and fields. This view uses direct references and excludes generated and test references and inferred interface dispatch.
- **Groups** project package imports onto explicitly configured architecture groups. [Group cycles](rules.md#layer-cycle)

Group snapshots report coverage of selected local production packages. In JSON, `coverage.groupedPackages` is the count assigned to a group, and `coverage.ungroupedPackages` lists the remaining import paths. DOT includes the same information in comments. External packages and local packages loaded only as dependency context are excluded from these counts.

Every variable in `var A, B = Pair()` depends on `Pair`. In an initializer list, each variable depends on its corresponding expression. Constants that reuse a preceding specification retain the dependencies of the reused expressions and type. Separate blank method declarations retain separate graph nodes.

Use `deslop impact --symbol ID` to trace confirmed reverse dependencies. Set `--kind` to `symbols`, `packages`, or `owners` and get node IDs from the corresponding graph. A package ID is its full import path. Keep the root, profile, and package patterns consistent across queries. In JSON, each `dependents[].witness` shows a shortest path from the dependent back to the target. Inspect `limitReached`, `workExhausted`, and `unresolvedRelationshipsObserved` when assessing coverage. Treat these paths as places to investigate for a change. [Architecture review](review.md)

### Compare architecture group snapshots

Save a complete group graph from each revision with the same group configuration, package scope, and build profile.

```sh
# Run before the change.
deslop graph --kind=groups --format=json --output=before.json
# Run after the change.
deslop graph --kind=groups --format=json --output=after.json
deslop graph diff --before=before.json --after=after.json
```

The report lists added and removed directed dependencies between groups. Each entry shows the importing and imported packages and the source locations retained by its snapshot. Added dependencies use the later snapshot. Removed dependencies use the earlier one. A dependency present on both sides stays out of the report even if the imports supporting it moved or changed.

The diff also reports group coverage before and after the change. It shows which import paths were added to or removed from the ungrouped list, even when the dependencies between groups stay the same. In JSON, read `coverage.before`, `coverage.after`, and `coverage.ungroupedChanges`. Snapshots created before group coverage was recorded can still be compared for dependencies. The ungrouped list comparison requires coverage in both snapshots.

Use `--format=json` for structured `added` and `removed` lists and `--output=FILE` to save the result. Each edge preserves the snapshot's `count`, `sites`, and `sitesTruncated` fields. The command accepts JSON group snapshots up to 16 MiB each and exits with code 0 after a successful comparison.

The comparison requires complete snapshots and matching build profiles. New snapshots include a `scope` fingerprint of their package patterns and group selectors. The fingerprints must match when present in both snapshots. For an older snapshot without `scope`, verify the package patterns and group selectors using the revision that produced it.

### Impact of a Git patch

Run from the analysis root with the patch's new version present in the working tree. This example includes staged and unstaged changes to tracked files.

```sh
git diff --no-color --src-prefix=a/ --dst-prefix=b/ --relative HEAD -- . |
  deslop impact --offline --diff=- --format=json
```

You can pass a saved patch with `--diff=FILE`. The unified patch must use standard `a/` and `b/` prefixes and paths relative to the analysis root. The command maps changed lines to current function, method, and package-level type declarations in the selected build profile. Each `changes[]` entry includes the symbol, its declaration location, and the same confirmed reverse dependency paths as `impact --symbol`. The `--depth` and `--limit` options apply to each changed symbol.

The `unmapped` list includes Go edit ranges outside the selected declarations and ranges for deleted Go files. A `lineCount` of zero indicates a deletion after `line` in the current file. The report uses the current dependency graph. To trace dependents of a deleted declaration, run `impact --symbol` on the base revision. Git can represent exact renames without changed lines. Use `git diff --no-renames` to include the removed and added sides of a moved file. The command accepts patches up to 16 MiB and reports impact for up to 256 changed symbols per run.

## SVG call graphs

`deslop graph --kind=calls` renders the statically resolved calls within the selected build profile and package scope. Calls through interfaces or function values can remain unresolved.

- Without `--symbol`, each node is a package. An edge counts distinct caller–callee pairs between two packages. Counts within package cards refer to pairs inside that package.
- With `--symbol NAME_OR_ID`, each edge goes from a caller to a callee. It combines the call sites for that pair. The SVG includes available source positions in edge tooltips. `--depth` is the maximum distance from the selected symbol. It defaults to 3 and accepts 1 through 32.
- Names are case-sensitive and must be unique in scope. If a name is ambiguous, the CLI returns code 2 and lists matching IDs on stderr. Use the full ID from that list or from the symbol graph. A closure requires its full ID.

SVG is the default format for call graphs and is rendered locally. Use `--output=FILE` to save it. With `--partial`, an incomplete load can produce a marked SVG and exit with code 2. Inspect the available `issues` in a JSON call graph or symbol graph for details. An SVG can contain up to 200 nodes and 1,000 edges. Reduce the package scope or call depth, or use a machine-readable format for a larger graph.

```sh
deslop graph --kind=calls --output=package-calls.svg
```

### JSON and YAML for agents

```sh
deslop graph --kind=calls --format=json
deslop graph --kind=calls --format=yaml --symbol=main --depth=2 --output=main-calls.yaml
```

Both formats use the same fields. The envelope has `schemaVersion: 1`, `kind: calls`, `status`, `profile`, and `issues`. Edges are directed from `from` to `to` and have `kind: call` and `certainty: direct`. Empty arrays remain arrays.

- With `view: packages`, `nodes[].id` is the import path and `nodes[].internalPairs` counts caller–callee pairs inside that package. `edges[].count` counts the distinct pairs across the two packages.
- With `view: function`, `root` identifies the selected symbol and `depth` gives the requested limit. Nodes include the symbol ID, package, and shortest distance from the root. An edge's `count` is the number of call sites. `sites` contains available project-relative positions, and `sitesTruncated` indicates that some positions were omitted.

Output goes to stdout unless you set `--output`. An available incomplete graph uses `status: partial` with `--partial`, reports the causes in `issues`, and still exits with code 2. The SVG size limit applies only to SVG.

## Scan reports

Text reports show the effective build profile, package patterns, configuration source, and counts for selected rules that ran, were skipped, or failed. The coverage block lists each skipped or failed rule with its reason.

`scan` and `baseline check` support text, JSON, and SARIF. For automated consumers, read `status`, `coverage`, `rules`, and `issues` before using the findings. Rule execution records explain when a rule ran, needed configuration, lacked inputs, or failed. SARIF includes diagnostic results and invocation status. Each SARIF result records the finding subject and its evidence in `properties.subject` and `properties.evidence`. Cycle steps follow traversal order and retain both endpoints and available source locations. Use JSON for inventory and review hints.

JSON keeps `findings`, `inventory`, `reviewHints`, `rules`, and `issues` as arrays even when empty. Optional metrics are omitted when unavailable. Consumers should accept additive fields within a schema version. Reports use stable identifiers and ordering for the same source, toolchain, configuration, and profile. [Symbol IDs and source locations](#symbol-ids-and-source-locations)

### Symbol IDs and source locations

Symbol IDs include the package and declaration kind. For example, `example.com/app/model#type:Holder.State` identifies a field of a named struct, and the same ID convention applies to methods of named interfaces. Embedding through a struct or a defined pointer preserves the field's declaring owner. Instantiated generic declarations resolve to their origins where the available type information permits it. For local defined types and aliases that expose a field, the analyzer uses the declaration containing the original struct literal when available. Nested anonymous fields of those structs use a path rooted at that declaration, including when a different package exposes a derived type. Where the declaration is unavailable, the analyzer uses the Go object path if one is available or a local ordinal for indexed declarations.

Symbols in an external test package include its Go test variant, for example `example.com/app/model_test [example.com/app/model.test]#func:TestModel`. This ID remains distinct from the same import path in a production package. An older ID without the variant can still resolve when the selected scope has no corresponding production symbol.

Locations refer to physical source files regardless of `//line` directives. Report paths are relative to the scan root. Lines and columns start at one, and columns count Unicode code points after any leading UTF-8 byte order mark.

Repetition findings include ranges. The optional JSON and SARIF fields `endLine` and `endColumn` identify the exclusive end. SARIF provides related locations for the other displayed ranges and, for `near-repetition`, the additional call.

### Exit codes

- `0` means a complete analysis with no findings that meet the configured threshold.
- `1` means a complete analysis with findings that meet the configured threshold.
- `2` means an error or incomplete analysis. With `--partial`, an incomplete scan can emit a report and still exit with code 2.
- `130` means the process was interrupted by a supported signal.

Use `--fail-on=none` to disable the finding threshold while keeping findings visible. The default threshold is `warning`.
