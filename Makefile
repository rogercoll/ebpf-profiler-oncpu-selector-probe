.PHONY: fmt lint vulncheck generate check-generate otelcol-oncpu-selector-probe clean test

# Tools have their own module so importers of the probe don't inherit their requirements.
TOOL := go tool -modfile=internal/tools/go.mod

# Pinned nixpkgs (clang 21.1.8), so the committed eBPF objects are reproducible.
NIXPKGS ?= github:NixOS/nixpkgs/e158d9ed9b51c98974c5e66e1ba1c9e0255fecaa

fmt:
	$(TOOL) gofumpt -w .

lint:
	$(TOOL) staticcheck -checks=all -show-ignored -tests ./...

vulncheck:
	$(TOOL) govulncheck ./...

generate:
	nix shell $(NIXPKGS)#clang $(NIXPKGS)#llvm --command go generate ./...

# Fails if the committed eBPF objects don't match the C source.
check-generate: generate
	git diff --exit-code -- '*_bpfel.go' '*_bpfel.o'

otelcol-oncpu-selector-probe:
	$(TOOL) builder --config ./manifest.yaml

clean:
	rm -rf dist

test:
	go clean -testcache
	go test ./...
