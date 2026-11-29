# deslop

`deslop` is a deterministic static architecture analyzer for Go. It traces dependencies between packages, symbols, and their owners so you can review cycles and representation leaks, enforce dependency policies, and track findings against a baseline. [Original Rust analyzer](https://github.com/deterministic-machines/deslop-please) · [Upstream rule profiles](docs/rules.md#upstream-profiles)

The checks draw on the second edition of John Ousterhout's *A Philosophy of Software Design*. [Design principles in Go](docs/review.md#design-principles)

## Quick start

From the repository root, build the CLI with Go 1.27.4 or later and run a first scan.

```sh
go build -o ./bin/deslop ./cmd/deslop
./bin/deslop scan --fail-on=none
```

To install the CLI from the checkout, run `go install ./cmd/deslop`.

## Using deslop with coding agents

Use `deslop` to map the code a refactor could affect and check the finished patch against the project's architecture rules. The agent can cite symbol IDs, dependency paths, and source locations in its review.

- **Trace a workflow.** `graph --kind=calls --symbol NAME` follows calls from an entry point and points to their source locations. Agents can read the call graph with `--format=json` or `--format=yaml`. [Call graph formats](docs/usage.md#json-and-yaml-for-agents)
- **Scope a refactor.** `impact` follows dependencies back from a function, type, or package. The paths help the agent find indirect consumers and choose which code and tests to check.
- **Review a patch.** `scan` points to the imports and references behind findings such as layer cycles, forbidden dependencies, or writes to another type's internal state. `baseline check` lets CI gate new or worsened findings against a saved baseline.

**Example from this repository.** In a review of a proposal to make `project.File.Path` absolute, the agent without `deslop` missed a check between the two loads used by upstream `module-cycle`. `impact` led the other agent to `sameSelectedProduction`, which compares file paths and content digests. Making paths absolute in just one load made the check report changed packages even though the file contents matched. [Production context check](internal/project/production_context.go#L96)

Add the workflow to your project's instructions or give the agent the `deslop` skill. [AGENTS.md template](docs/examples/AGENTS.md) · [deslop skill](skills/deslop/SKILL.md)

## Documentation

- [CLI and configuration](docs/usage.md) · [Baseline and suppressions](docs/usage.md#baseline-and-suppressions)
- [Rule reference](docs/rules.md) · [Worked examples](docs/review-examples.md)
- [Dependency graphs and impact](docs/usage.md#dependency-graphs-and-impact) · [Call graphs](docs/usage.md#svg-call-graphs)
- [CI and coding agents](docs/integrations.md) · [AGENTS.md template](docs/examples/AGENTS.md) · [deslop agent skill](skills/deslop/SKILL.md)
- [Architecture review](docs/review.md) · [Trust model](docs/security.md)

## License

[MIT](LICENSE).
