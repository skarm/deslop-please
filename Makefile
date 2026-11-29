GOLANGCI_LINT ?= golangci-lint

lint_default_targets := lint-linux lint-darwin lint-windows
lint_probe_targets := $(addsuffix -performanceprobe,$(lint_default_targets))
lint_targets := $(lint_default_targets) $(lint_probe_targets)

.PHONY: lint $(lint_targets)

lint:
	@$(MAKE) --no-print-directory --keep-going $(lint_targets)

lint-linux lint-linux-performanceprobe: export GOOS := linux
lint-darwin lint-darwin-performanceprobe: export GOOS := darwin
lint-windows lint-windows-performanceprobe: export GOOS := windows

$(lint_targets): export GOARCH := amd64
$(lint_targets): export CGO_ENABLED := 0
# Clear inherited build tags before selecting the lint configuration.
$(lint_targets): export GOFLAGS := $(GOFLAGS) -tags=
$(lint_probe_targets): lint_build_flags := --build-tags performanceprobe
$(lint_targets):
	@echo Linting $(GOOS)/$(GOARCH) $(if $(lint_build_flags),with performanceprobe,without build tags)
	"$(GOLANGCI_LINT)" run -v --allow-serial-runners $(lint_build_flags) ./...
