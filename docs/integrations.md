# Integrations

## CI

Run `deslop` as a separate step alongside tools such as `golangci-lint`. Prepare project dependencies before the offline check. [Go toolchain and build profile requirements](usage.md#build-profile-and-package-scope)

Set `DESLOP_VERSION` to a published module version in the GitHub repository variables or GitLab CI/CD variables. To use an unpublished revision, replace the installation step with a build from a trusted checkout. The GitHub Actions example keeps a SARIF artifact, and the GitLab example keeps a JSON artifact. [GitHub Actions example](examples/github-actions.yml) · [GitLab CI example](examples/gitlab-ci.yml)

Review the first scan with the maintainers and agree which rules should gate CI. Run these commands with the profile and scope you plan to use in CI.

```sh
deslop scan --fail-on=none
deslop baseline create --output .deslop-baseline.json
deslop baseline check --baseline .deslop-baseline.json --format=sarif --output=deslop.sarif
```

Use exit code 1 to gate changes. Investigate the setup or scan when the command returns code 2. [Baseline behavior](usage.md#baseline-and-suppressions) · [Exit codes](usage.md#exit-codes) · [Trust model](security.md)

Add `--strict-groups` to the CI check when each configured selector should match a package in that build profile and scope. A finding with only expired matching suppressions can fail the baseline check at the configured severity threshold. [Group configuration](usage.md#project-configuration)

## Coding agents

Copy the template to the Go project root, or merge its workflow into the project's existing instructions. Give the agent access to the local `deslop` CLI and the source. [AGENTS.md template](examples/AGENTS.md)

Codex loads project guidance from `AGENTS.md`. If Claude Code is configured to use `CLAUDE.md` or your version needs it, put `@AGENTS.md` in the adjacent `CLAUDE.md` to share the same instructions. [Codex project instructions](https://learn.chatgpt.com/docs/agent-configuration/agents-md) · [Claude Code project memory](https://code.claude.com/docs/en/memory#share-one-file-with-other-coding-tools)

For a one-off review, share the template with the agent and fill in the scope below.

> Follow the architecture review workflow in `AGENTS.md`. Review `[change or group of findings]`, focusing on `[caller scenario]`. Check who owns the data affected by the change.

Use the structured call graph when an agent needs caller and callee IDs or source positions. [Call graph JSON and YAML](usage.md#json-and-yaml-for-agents)

### deslop skill

The `deslop` skill gives coding agents a workflow for tracing calls, finding dependents, and reviewing Go architecture. Copy this repository's `skills/deslop` directory, including `references/`, into your project's `.agents/skills/` for Codex or `.claude/skills/` for Claude Code. Make the `deslop` CLI available on the agent's `PATH`. [Skill instructions](../skills/deslop/SKILL.md) · [Codex skills](https://learn.chatgpt.com/docs/build-skills#where-codex-loads-local-skills) · [Claude Code skills](https://code.claude.com/docs/en/skills#choose-where-skills-load)

### Tracing a loader change

Before changing `project.Load`, trace the commands and tools that use it. A text search for `Load(` in non-test Go files returned 14 lines in this repository. Three were calls to `project.Load` across the two build profiles. Classifying the matches involves checking which `Load` each file uses and whether its build constraints apply.

```sh
rg -n -g '*.go' -g '!**/*_test.go' '\bLoad\(' cmd internal scripts
```

With `deslop`, query the exact symbol in both build profiles. Run from the repository root with a built CLI on your `PATH` and a prepared Go cache.

```sh
loader='github.com/skarm/deslop-please/internal/project#func:Load'
deslop impact --offline --kind=symbols --symbol="$loader" --depth=5 --limit=40 --format=json
deslop impact --offline --kind=symbols --symbol="$loader" --depth=5 --limit=40 --format=json --tags=performanceprobe
```

At depth five the default profile returned 11 dependents, including two direct callers. The tagged profile returned 12, including the performance probe as a third direct caller. Each `witness` shows a shortest path from the dependent back to `project.Load`. For example, the report traced `baselineCommand` through `scope.analyze` and `scope.load`. It also showed a path through `loadUpstreamModules` and `LoadProductionContext`. Reading the source confirms that this second load can run when an upstream compatibility rule needs module context for a narrowed selection with production targets. [Analysis entry point](../internal/cli/scan.go) · [Production context loader](../internal/project/production_context.go) · [Performance probe](../scripts/performance/main.go)

Both queries returned `status: complete` and `unresolvedRelationshipsObserved: true`. Use the paths to choose where to read the source, including other routes to the loader and calls that static analysis could not resolve.
