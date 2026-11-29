GOLANGCI_LINT ?= golangci-lint

.PHONY: lint lint-linux lint-darwin lint-windows

lint:
	@$(MAKE) --no-print-directory --keep-going lint-linux lint-darwin lint-windows

# Cover both platform implementations and include the tagged performance probe.
lint-linux: export GOOS := linux
lint-darwin: export GOOS := darwin
lint-windows: export GOOS := windows

lint-linux lint-darwin lint-windows: export GOARCH := amd64
lint-linux lint-darwin lint-windows: export CGO_ENABLED := 0
lint-linux lint-darwin lint-windows:
	@echo Linting $(GOOS)/$(GOARCH)
	"$(GOLANGCI_LINT)" run -v --allow-serial-runners --build-tags performanceprobe ./...
