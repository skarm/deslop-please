# Trust model

Treat the analyzed source, its configuration, and its reports as untrusted data. For untrusted projects, run `deslop` in a container or virtual machine without credentials. Mount the source read-only, isolate networking, use a trusted Go toolchain, and keep writable caches and the temporary directory outside the source tree. Limit CPU, memory, and running time. Prepare dependencies in a trusted environment before running the analysis.

## Toolchain and file access

`deslop` invokes the installed Go toolchain through `go/packages` to load metadata and type information. It does not run project programs, test binaries, `go generate`, or commands from the project configuration. It disables cgo for compilation and type loading, and disables automatic toolchain switching, external `GOPACKAGESDRIVER`, environment-supplied `GOFLAGS`, VCS downloads, and Go authentication through `GOAUTH`. A separate metadata-only `go list -find` query enables cgo for file selection and invokes no compiler. Offline mode also disables the Go module proxy and checksum database. These settings govern the Go subprocess. Use OS isolation to enforce filesystem and network boundaries.

The project configuration can set `scan.offline` to `false`. Pass `--offline` explicitly to keep module downloads disabled regardless of the project configuration.

The loader checks that workspace members and local project inputs stay within the project root, including through source and directory symlinks. A workspace member can use an absolute symlink whose destination remains inside the root. Offline mode also rejects local module replacements outside the root. The installed toolchain, dependency caches, and workspace scratch files live outside the analyzed tree. Concurrent changes to source files or caches can weaken path checks.

The default `.deslop.json` must be a regular file in the project root. Explicit `--config` and `--baseline` paths can point to files outside the project or through symlinks. Choose them from trusted instructions. The analyzer verifies the identity and type of the opened file against the selected path. Platform behavior can differ if files are replaced concurrently.

## Resource limits and reports

The loader limits package count, file size, and aggregate compiler inputs, including assembly and `//go:embed` files. Graphs, evidence collection, and searches have separate budgets. Read the report status for incomplete analysis and the truncation fields for omitted display evidence.

Reports can include package names, symbol names, relative paths, and configured suppression reasons. The analyzer excludes source string literals from reports and uses safe summaries for load, parse, and type errors. Keep output within the same trust boundary as the input. Call graph SVGs are rendered locally using vector shapes and escaped text.

Reports go to stdout unless you select an output file. File output replaces the destination only after successful rendering. If cancellation is observed before replacement, the previous destination survives. The CLI rejects destinations that identify Go metadata, source or other recognized compilation inputs, or the input configuration. This includes files reached through symbolic links in the input inventory. Vendor mode also protects the active `vendor/modules.txt` manifest. A report cannot overwrite the baseline it reads. If Go reports unresolved embed inputs in production code or active internal or external tests, write the partial report to stdout or a new file. The same restriction applies if a `module-cycle` scan in the `upstream` profile cannot enumerate all inputs, including when the selected packages are already incomplete.
