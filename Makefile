.PHONY: fmt lint vulncheck generate otelcol-oncpu-selector-probe clean test

fmt:
	go tool gofumpt -w .

lint:
	go tool staticcheck -checks=all -show-ignored -tests ./...

vulncheck:
	go tool govulncheck ./...

generate:
	go generate ./...

otelcol-oncpu-selector-probe: generate
	go tool builder --config ./manifest.yaml

clean:
	rm -rf dist

test:
	go clean -testcache
	go test ./...