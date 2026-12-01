# Rule reference

Run `deslop rules list` to see which rules are enabled by default. Use `deslop rules explain <ID>` for individual rules. In JSON, the catalog includes each rule's `mode`, `categories`, and required capabilities. Configure rules under `rules.<ID>` in `.deslop.json`. Put rule-specific settings under `rules.<ID>.options`.

A diagnostic can report an observed fact or a candidate for source review. Confidence describes the evidence for the static observation. Inventory records measurements and observations outside the diagnostic threshold. Review-only topics provide questions to ask about a design. Most candidates default to `info`. Explicit policy checks such as `cross-layer-access` and configured API boundaries can report `warning`. Check rule status and scan coverage before drawing conclusions. [Review guidance](review.md) · [Configuration and reporting](usage.md)

## Upstream profiles

Set `profile: "upstream"` in a rule's `options` to use its alternative algorithm. The option is available for [module-cycle](#module-cycle), [tangle](#tangle), [field-leak](#field-leak), [shallow-module](#shallow-module), and the [long-file and wide-directory layout rules](#source-layout). The Go tool continues to define the scope, reports, and baselines.

## Package and owner dependencies

### module-cycle

Finds strongly connected components in the observed package import graph. It reports one finding per cycle component, with the participating packages and a cycle path supported by import evidence. Cyclic Go imports are build errors, so a scan with such a cycle is incomplete. For architectural cycles among packages that compile successfully, define groups and use `layer-cycle`.

The upstream profile projects resolved symbol references onto sibling package branches within the same Go module. It can find a cycle between branches even when package imports are acyclic. A transparent alias preserves the referenced declaration's identity. A real forwarding function may contribute a reference of its own.

A narrow scan selects which projected cycles are reported, using surrounding production packages to preserve the wider graph. Its wider graph includes explicitly selected production packages that Go skips during a recursive package search. Only selected production packages can bring a cycle into scope. For a test-only selection, the rule runs over an empty production graph.

### tangle

Finds strongly connected components of local owners such as named types and package-level functions. It uses confirmed semantic relationships such as direct calls, field accesses, type uses, and embedding. The owner graph excludes test and generated sites, along with references that occur only in interface contracts. Methods belong to their receiver type. The evidence identifies participants, edge types, locations, and a cycle.

The Go profile requires at least `minNodes` owners (default 3), `minEdges` distinct directed owner-to-owner edges (default 4), and `minDensity` of 0.35 by default. Density is the distinct directed edge count divided by `N × (N − 1)` for a component of `N` owners. Reciprocity measures the share of directed edges with a reverse edge. With `minNodes: 2` and no explicit `minEdges`, a mutual pair needs both directed edges.

Review what requires the owners to know about each other. Strongly connected components can represent intentional coordination or recursion. Unresolved dispatch and consumers outside the scan can limit the evidence.

The upstream profile checks strongly connected components of at least two owners with confirmed semantic relationships. It reports a component if owners span more than one package or if it contains more than seven owners. The thresholds are fixed. Ordinary Go import restrictions limit which cross-package relationships can form a component. Moving a method between files in its receiver's package preserves its home. Dynamic targets that cannot be confirmed stay outside the component.

### layer-cycle

Projects direct package imports onto explicitly configured `groups`. Imports within one group are omitted. A cycle between groups can exist even when individual package imports are acyclic. A finding contains the participating groups and the package imports that support the cycle. A package can match at most one configured group. Without groups this rule is skipped.

The displayed cycle starts with the group edge supported by the fewest distinct directed package pairs, breaking ties by group IDs. It then follows the shortest return path. Each step identifies a contributing package import and includes its source location when available. The first step's pair count is available as `metrics.witnessAnchorPackagePairs` in JSON. Baseline comparison still uses the entire cyclic component and its observed import relationships. Path suppressions can match either the displayed location or the location selected by the previous witness order.

### cross-layer-access

Checks direct imports against explicit `boundaries` between groups. Denials take precedence. An explicit `allow` list permits only the named destination groups, so `allow: []` disallows all crossings to other matched groups. The `unmatched` setting controls selected packages with no group membership and supports `allow` (the default), `warn`, or `error`.

Set `transitive: true` to check bounded import paths. `maxDepth` defaults to 8 in transitive mode and accepts 2 through 32. The report shows a shortest observed witness path for a violation. The evidence concerns static import dependencies.

### special-general-mixture

An opt-in policy for dependency direction. Configure disjoint `genericGroups` and `specializedGroups` from the declared groups. The rule checks direct imports, resolved calls, and type references from generic to specialized groups. Type references through aliases can expose a dependency even without a direct import of the declaring package. The source must be in the selected scope. Targets can come from loaded dependency context.

Use `exemptions` with `from`, `to`, and `reason` for intentional boundaries. The finding identifies the violating relationship and its location.

## Encapsulation and API

### field-leak

Records observed reads, writes, address-taking, and initialization across the configured boundary. Accesses to promoted fields are attributed to the declaring field. The Go profile reports an advisory candidate when an external owner writes to the shared storage of a representation field, or when enough external owners read it. The default `boundary: "package"` treats other packages as external. Use `boundary: "owner"` to inspect access outside the declaring type's methods, including access within the package. `minReadOwners` defaults to 3.

Use `representationFields` to identify fields explicitly by symbol ID, such as `example.org/queue#type:Queue.Items`. Otherwise the rule needs evidence from a receiver method, such as a write to that field's shared storage or a direct comparison with another private receiver field. A transparent setter alone provides insufficient evidence.

Evidence includes field IDs, receiver methods, and access sites. The rule recognizes direct mutation through selectors, pointers, slices, and maps, including resolved built-ins `copy`, `clear`, and `delete`. It follows simple accessor chains through up to 64 direct calls and can track an individual result slot to a write within the same straight-line block. Branches, rebinding, opaque calls, or possible replacement of the original storage can end that proof. Initialization, writes to value copies, and accesses through unproven aliases remain inventory. An intentionally open data-transfer or wire type may justify external access.

An indexed write to a field declared with a type parameter counts as a shared storage write when every type allowed by the constraint shares the indexed storage. A direct accessor also preserves shared storage when the field's constraint admits only maps, slices, or pointers. If the constraint permits an array value, a write to a copied receiver remains inventory. Version 2 records confirmed shared storage operations separately in the baseline. A write that starts affecting shared storage adds evidence even if its site is unchanged. Create a new baseline when upgrading from version 1.

The upstream profile uses an owner boundary. A type qualifies when a working method accesses the receiver's own field and at least one field with meaningful storage has no observed external access. Transparent accessors and forwarders alone do not qualify a type. Owners within the same confirmed strongly connected component are treated as internal.

An observed external write to shared storage or explicit address-taking can then produce a candidate. This profile uses fixed guard settings and does not apply the Go profile's external-reader threshold. Go evidence can trace a direct accessor chain to the observed write when the target storage is known.

Findings summarize other production fields attributed to the same declaring type. The summary uses the selected profile and boundary. A read can put a field in the external-access list even when the read does not qualify as a finding. The other list records fields with no external access observed in the selected scope. JSON and SARIF expose this as `fieldNeighbors`, with up to eight fields per list and counts of any omitted fields. The baseline continues to compare the finding's own observations.

### api-leak

Checks an exported API for types from `forbiddenPackages` or `forbiddenGroups`. It follows public type paths through signatures, generic constraints, aliases, embedded interfaces, and reachable exported fields. It handles promoted exported selectors through unexported embedded fields according to Go selector resolution. A policy finding shows the exposed type, the shortest path to it, and the matching policy. Reachable external types are recorded as `api-shape` inventory even without a policy.

Traversal budgets per API symbol are 4,096 type nodes and 4,096 field checks for promoted selectors. Evidence retains up to 64 path steps. Exceeding the search budget leaves the configured check incomplete. Use `accessorCandidates: true` to add advisory findings for exported methods that directly return a mutable receiver field or its address. This pattern check covers direct exposure of map, slice, and pointer storage, including type parameters whose constraints admit only those shapes.

Version 2 follows promoted methods on anonymous structs in the API, including concrete generic arguments. An exported accessor declared on an unexported receiver is eligible when the API exposes that method through a selector or a type alias. Its evidence identifies a public API entry point.

### shallow-module

The Go profile records `package-depth`, `type-depth`, and `callable-surface`. It reports exported surface, fields and promoted methods, executable statements, and direct delegation as separate measures. `pass-through` handles findings for direct delegation.

Use `accessorCandidates: true` to inspect trivial getter or setter candidates with both a proven access to the receiver's own field and an observed direct caller. Review how much of the implementation the interface hides and what a typical caller needs to know.

The upstream profile counts working functions and methods at each package boundary. It excludes transparent wrappers and declarations without bodies. Functions observed from outside the boundary are *shown*. The other working functions are *hidden*. Evidence for an observation through a wrapper identifies the original call site, its first target, and the working operation it reaches.

A candidate requires more than seven shown functions, at most as many hidden as shown, and a list with more than seven entries. The rule checks both an entity list and per-entity function lists. Methods belong to their owning type. A free function can contribute to several lists when its resolved type uses link it to multiple local types. Unseen consumers and unresolved targets limit the evidence. [Example configuration](examples/shallow-module/upstream.json)

### pass-through

Finds functions with a resolved direct delegation and an observed caller. The wrapper body must be a single call or return of a call. It forwards parameters in their original order with identical argument and result types. It can call through its own receiver, a directly selected receiver field, or the first forwarded parameter. Method expressions have an explicit first argument. A variadic call can forward the variadic argument with `...`.

Conversions, new behavior, named results, and unresolved targets fall outside the pattern. Cyclic forwarding chains remain recorded as facts. Evidence shows the target and observed callers. `minDelegates` (default 3) and `minFraction` (default 0.6) control aggregation by package or owning type. A small delegate can also be a candidate on its own. A stable facade or compatibility boundary can justify forwarding.

### interface-bloat

Compares distinct methods selected by observed consumer packages on a statically named interface. The method set accounts for embedded methods and aliases. Method calls and method values can contribute evidence. Generic constraints without an ordinary interface method set fall outside the check.

By default, the interface must have at least `minMethods` methods (6) and `minConsumers` consumer packages (2). Every observed package must use at most `maxUsedFraction` of the method set (0.5), and at least two observed sets must differ. External callers and dynamic implementations can be outside the selected scope. Review the contracts those callers rely on before changing the interface.

## Decisions and caller workflows

### decision-leakage

Opt-in. A configured decision has an `id`, one `owner` selector, `anchors`, and optional `allowedConsumers` at the decision or anchor level. The owner can resolve to a single package or architectural owner. A type covers its methods, and a function covers its closures.

Each anchor has an exact symbol `target` and one of these `kind` values:

- `reference` matches references to the target.
- `predicate` matches a typed field comparison. An optional `slot` selects the comparison operator.
- `literal-slot` matches a literal in a parameter slot of a resolved call. Set `slot` to the zero-based index as a decimal string. Each variadic argument belongs to the last parameter slot.
- `tag` matches a struct tag on a field. Set `slot` to the tag key.

An optional `value` narrows predicates and argument literals to a string or number, or tags to a string. Overlapping anchors count the same position once. Conflicting permissions for the same position make the configuration ambiguous. An anchor that cannot resolve leaves the check incomplete. Reports use the decision ID, owner, observed locations, and match kind. Literal contents stay internal. Choose decision IDs suitable for inclusion in reports.

Version 2 compares a configured number in the resolved type of the field or parameter, including rounding to `float32` or `float64` and the instantiated signature of a generic call. For an interface parameter or field, it uses the default type of the configured number. A literal whose value depends on an unresolved type parameter remains outside exact value matching.

A candidate requires observations from at least two distinct owners, with at least one outside the configured owner and permitted consumers. With no configured anchors, repeated typed predicates are inventory for review. Examine whether the sites duplicate knowledge or use an intentional shared contract.

### pass-through-parameter

Opt-in inventory. Traces parameters that only move unchanged to a single directly resolved argument slot with the same type. It follows positional non-variadic slots and records a known terminal use or reports an unresolved end. Cycles are recorded separately. Generic dispatch, dynamic calls, tuple expansion, and ambiguous uses can interrupt the chain.

`minIntermediate` defaults to 2. `maxDepth` defaults to 12 and accepts values up to 32, at least as large as `minIntermediate`. Set `advisory: true` to produce candidates where the terminal use is observed. Chains of `context.Context`, `net/http.Request`, and `database/sql.Tx` remain inventory.

### caller-workflow

Opt-in inventory. Looks for the same sequence of directly resolved calls in straight-line blocks across independent caller owners. It tracks receiver and argument bindings and simple assignments to a local, so the evidence can show that successive operations use the same value. Branches, loops, deferred calls, goroutines, and unresolved dispatch can interrupt a sequence. Closures of one caller count as one independent owner. Repetition shows observed ordering in source. Review the contract to establish whether that order is required.

Workflow rules share `minLength` and `maxLength` (defaults 2 and 5), `minCallers` (default 2), and `maxWindowsPerOwner` (default 256).

### overexposure

Opt-in. Configure `commonScenarios` to identify callers whose setup you want to examine. A scenario has an `id` and a `caller` selector. It can also name an exact `target` and zero-based integer `optionalSlots`. The rule reports repeated setup on the same receiver or repeatedly supplied matching values in those configured slots. Reports cite sites and slot indices while keeping literal values internal. Source frequency is only one input to deciding what a typical caller needs.

Version 2 compares optional argument values in their contextual Go types, including the concrete type passed to an interface parameter. A scenario with optional slots uses resolved calls and can run independently of the workflow window search for setup scenarios. In variadic functions, optional slots can select fixed parameters before the variadic parameter. Setup windows come from callers matched by at least one configured setup scenario. The optional-argument baseline tracks the number of agreement groups and how many involve each caller.

### temporal-decomposition

Opt-in. Reports a repeated caller workflow when the participating operations also share a configured decision or directly access the same representation on the same receiver binding, with at least one proven write. The report includes the observed call sequence and decision or field evidence. Use the evidence to examine whether knowledge is split across stages that callers must coordinate.

### conjoined-functions

Opt-in. A direct call can support a candidate when the caller and callee access at least two shared representation fields and the evidence includes a read/write pair. For methods, the check follows calls on the same receiver binding, including method expressions. Receiver aliases and captured state can require evidence beyond what the rule can resolve.

Version 2 records fields with an observed read/write pair separately in the baseline. An additional pair can worsen the finding even if the set of shared fields stays the same.

The rule can also report repeated workflows with a shared configured decision. Review the state invariant and the lifecycle at the caller. Closely related helpers or intentional stages can share state for a valid reason.

### repetition

Opt-in. Compares typed statement windows within blocks. Matching windows preserve resolved symbol and type identity, operators, and literal equality while allowing corresponding local variables to have different names. Local bindings are matched by declaration and scope. The rule verifies structural equality and reports grouped occurrences across owners. Common standalone error checks and empty statements are insufficient evidence by themselves.

Version 2 includes the resolved value of a local constant in each window that uses it, including when the declaration is outside that window.

Version 3 compares literal expressions using their resolved Go types and constant values. A decimal and hexadecimal integer literal of the same type and value can match. The same spelling used with different resolved types belongs to different groups.

`minStatements` and `maxStatements` default to 5 and 20. The rule also bounds the search with `maxWindowsPerOwner` (default 2,048), `maxOccurrencesPerGroup` (default 16), and `maxComparisons` (default 250,000). A single canonical window is limited to 32 KiB. Exceeding that budget marks the rule incomplete. Check whether similar code serves the same decision before extracting a shared abstraction.

For each displayed occurrence, the report includes its source range. SARIF puts the other displayed occurrences in related locations.

### near-repetition

Opt-in. Finds 5 to 20 matching typed statements in independent functions when one fragment has an additional standalone, directly resolved call to a named function or method between matched statements. It uses the same typed comparison as `repetition`. Each reported pair has a unique position for the extra call, including when an edge call could account for the difference. Nested matches with the same alignment and call are represented by their largest matching ranges. Closures of one function count as the same owner.

The report groups pairs by the common typed statements and their short and long owners. Evidence with the same number identifies the short range, the long range, and the extra call. The main location is in the long fragment. The report shows up to 16 pairs per finding, and the metrics count all confirmed pairs. Baseline comparison tracks the number of pairs for each added call target. Review the extra call's effect on the contract before sharing code.

`maxVariants` defaults to 100,000 attempted interior omissions. `maxPairs` defaults to 250,000 candidate pairs across independent functions. Both accept 1 through 500,000. The rule also limits the total windows visited, canonical form size, and memory reserved for the index. Exceeding a search budget makes the analysis incomplete. Use `--partial` to see the reason in the report.

### branch-repetition

Opt-in. Finds exact typed repetitions in two or more alternatives of the same `if` chain, `switch`, or type switch. A `case` or `default` body is one alternative. Matching and statement options follow `repetition`. Here `maxComparisons` limits candidate occurrences considered across branches.

Each group contains nonoverlapping occurrences. The rule considers longer ranges first and retains a shorter group when it adds an occurrence beyond any single longer group. Each finding groups a typed sequence within its function. The evidence number identifies the sibling alternatives that belong to one conditional. Metrics give both the total occurrences and the number of conditionals involved. A displayed group includes at least two alternatives.

## Inventory and review topics

### Source layout

These rules produce inventory. Set `advisory: true` to annotate measurements above a threshold. Navigation annotations stay outside `--fail-on`.

- `wide-directory` counts immediate compiled Go files and records source subdirectories separately. `maxFiles` defaults to 20. Filesystem counts, when available, are separate measurements.
- `long-file` counts physical source lines and executable statements. `maxLines` defaults to 800 and `maxStatements` to 400. Evidence can identify large declarations.
- `deep-nesting` counts path segments below a Go module's root. `maxDepth` defaults to 5.

The Go layout profile excludes generated and test files and paths under `vendor`, `.git`, and `testdata`. Measurements reflect the selected build profile. With `profile: "upstream"`, `long-file` marks files above 2,000 physical lines and `wide-directory` marks directories above 15 immediate source members. Generated files are excluded and test files are eligible when selected by the profile.

Upstream `wide-directory` reports directories containing at least one selected source, directly or through a descendant. Each reported count includes all eligible Go files directly in the directory and each immediate child directory with eligible sources, using the full profile across admitted modules. The rule examines file metadata and source headers for the wider scope. It reports a missing input if the full layout cannot be determined, including when Go cannot read a build constraint outside the selected packages.

### Structure and coverage

- `package-inventory` records selected packages and their compiled source counts. Consult coverage and issues for incomplete loads.
- `low-cohesion` records components of related owners within a package based on observed semantic relationships.
- `god-package` records surface area, statements, fan-out, and component counts.
- `god-type` records method and field counts and observed shared field use.
- `dependency-hub` records distinct incoming and outgoing package dependencies, separates internal and external counts, and reports instability when its denominator is nonzero.
- `fragmented-package` records small package surfaces and delegation.
- `over-abstraction` measures observed direct delegation paths. Unknown dynamic targets can limit the evidence.

These measurements help locate code to review. They do not determine how responsibilities should be organized.

### Contracts, documentation, and naming

The opt-in `contract` inventory records attached GoDoc, resolved links to private declarations, signature facts, and observed calls. Assess written obligations, names, and error semantics in a concrete usage scenario. The review-only topics are `review-comments`, `review-naming`, `review-obviousness`, and `review-error-contract`. See the [review guide](review.md) and [agent template](examples/AGENTS.md#review-findings-against-the-source).
