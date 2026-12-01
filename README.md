# deslop

`deslop` is a deterministic static architecture analyzer for Go. It traces dependencies between packages, symbols, and their owners so you can review cycles and representation leaks, enforce dependency policies, and track findings against a baseline. [Original Rust analyzer](https://github.com/deterministic-machines/deslop-please) · [Upstream rule profiles](docs/rules.md#upstream-profiles)

The checks draw on the second edition of John Ousterhout's *A Philosophy of Software Design*. [Design principles in Go](docs/review.md#design-principles)

## Quick start

Use Go 1.27.4 or later. Download the `v0.1.0` archive for your platform, verify it against `SHA256SUMS`, and put the extracted binary on your `PATH`. [Release archives and checksums](https://github.com/skarm/deslop-please/releases/tag/v0.1.0)

You can also install the latest available version with Go when the module and its checksums are available through the public Go services.

```sh
go install github.com/skarm/deslop-please/cmd/deslop@latest
```

Go uses `GOBIN` when set and otherwise installs into `bin` under the first `GOPATH` entry. Add that directory to your `PATH`. If Go reports a module lookup or checksum database error, use the release archive. For agent use, check that the agent's environment can run `deslop version --format=json`.

From the directory containing your project's `go.mod`, prepare its dependencies and run a first scan.

```sh
go mod download
deslop scan --offline --fail-on=none
```

The scan shows findings and reserves nonzero exit codes for errors, incomplete analysis, and interruption. [Build profiles and package scope](docs/usage.md#build-profile-and-package-scope) · [Exit codes](docs/usage.md#exit-codes)

To install a development revision, run `go install ./cmd/deslop` from a checkout.

## Using deslop with coding agents

Use `deslop` to map the code a refactor could affect and check the finished patch against the project's architecture rules. The agent can cite symbol IDs, dependency paths, and source locations in its review.

- **Trace a workflow.** `graph --kind=calls --symbol NAME` follows calls from an entry point and points to their source locations. Agents can read the call graph with `--format=json` or `--format=yaml`. [Call graph formats](docs/usage.md#json-and-yaml-for-agents)
- **Scope a refactor.** `impact` follows dependencies back from a function, type, or package. Pass a Git patch to `impact --diff=-` on stdin to find changed declarations and their dependents in one run. [Impact of a Git patch](docs/usage.md#impact-of-a-git-patch)
- **Review a patch.** `scan` points to the imports and references behind findings such as layer cycles, forbidden dependencies, or writes to another type's internal state. `baseline check` lets CI gate new or worsened findings against a saved baseline.
- **Find repeated code.** `scan --rules=repetition,near-repetition,branch-repetition` reports repeated typed statements, copies with one extra call, and duplicates in branches of the same conditional. [Repetition rules](docs/rules.md#repetition)

**Example from this repository.** In a review of a proposal to make `project.File.Path` absolute, the agent without `deslop` missed a check between the two loads used by upstream `module-cycle`. `impact` led the other agent to `sameSelectedProduction`, which compares file paths and content digests. Making paths absolute in just one load made the check report changed packages even though the file contents matched. [Production context check](internal/project/production_context.go#L96)

### Install and invoke the skill

From the root of your Go project, set `deslop_repo` to the path of this checkout and run the commands for your agent. The copy includes the skill's reference files. [Skill instructions](skills/deslop/SKILL.md)

```sh
deslop_repo=/path/to/deslop-please

# Codex
mkdir -p .agents/skills
cp -R "$deslop_repo/skills/deslop" .agents/skills/

# Claude Code
mkdir -p .claude/skills
cp -R "$deslop_repo/skills/deslop" .claude/skills/
```

Open your Go project in the agent and try a prompt.

- In Codex, type `$` to select `deslop`. In this repository, try `$deslop Trace callers of project.Load and cite the call sites.` [Codex skills](https://learn.chatgpt.com/docs/build-skills#how-chatgpt-and-codex-use-skills)
- In Claude Code, try `/deslop Review this patch for package boundary violations and verify the findings against the source.` [Claude Code skills](https://code.claude.com/docs/en/skills#pass-arguments-to-skills)

### Add project instructions

If your Go project already has `AGENTS.md`, merge the template into it. Otherwise, from the project root run `cp "$deslop_repo/docs/examples/AGENTS.md" AGENTS.md`. [AGENTS.md template](docs/examples/AGENTS.md)

For Claude Code setups that use `CLAUDE.md` for project instructions, add `@AGENTS.md` on its own line in the `CLAUDE.md` next to it. [Claude Code project instructions](https://code.claude.com/docs/en/memory#share-one-file-with-other-coding-tools)

In a new session, ask the agent to apply the project workflow. For example, “Use deslop to check whether this refactor introduces a dependency forbidden by our package rules. Cite the imports behind any findings.” The template also works on its own with the CLI installed.

## Documentation

- [CLI and configuration](docs/usage.md) · [Baseline and suppressions](docs/usage.md#baseline-and-suppressions)
- [Rule reference](docs/rules.md) · [Worked examples](docs/review-examples.md)
- [Dependency graphs and impact](docs/usage.md#dependency-graphs-and-impact) · [Call graphs](docs/usage.md#svg-call-graphs)
- [CI and coding agents](docs/integrations.md) · [AGENTS.md template](docs/examples/AGENTS.md) · [deslop agent skill](skills/deslop/SKILL.md)
- [Architecture review](docs/review.md) · [Trust model](docs/security.md)

## License

[MIT](LICENSE).
