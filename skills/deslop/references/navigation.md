# Navigation and impact

Query a known entry point directly. Use the package call view for orientation, or `graph --kind=packages` for imports. Replace `Preview` and the symbol ID below with names from the analyzed project.

```sh
deslop graph --offline --kind=calls --format=json
deslop graph --offline --kind=calls --format=json --symbol=Preview --depth=2
```

If the function or method name is ambiguous, select the full ID listed on stderr and quote it. Use `deslop graph --offline --kind=symbols --format=json` to find IDs for other declarations or closures.

- Edges run from caller to callee. The package view counts distinct caller–callee pairs between packages. `nodes[].internalPairs` counts pairs inside a package.
- In the function view, check `root` and each node's `depth`. Edges count call sites. Open `edges[].sites[]` using the reported path relative to the analysis root, line, and column. `sitesTruncated` means some positions were omitted. Read the call site and target declaration. Check interface and function-value calls in source where static resolution is incomplete.

## Find dependents

Pass a quoted full `nodes[].id` for a symbol. For a package, use `--kind=packages` and its full import path.

```sh
deslop impact --offline --kind=symbols --symbol='example.com/shop/pricing#method:Cart.Quote' --depth=2 --limit=50 --format=json
```

Each `dependents[].witness` runs from the dependent to the target. These paths can contain non-call relationships such as type uses. Inspect the intervening declarations and references before calling a dependent a caller.

Check `limitReached` for omitted results, `workExhausted` for an exhausted traversal budget, and `unresolvedRelationshipsObserved` for possible relationships outside the confirmed paths. Interpret an empty `dependents` list within the requested depth, profile, and package scope. Check relevant test variants and downstream consumers separately when reviewing a public API.

Report the verified chain with source locations and any scope or dispatch limits that affect the answer.
