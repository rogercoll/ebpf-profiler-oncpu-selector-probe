package oncpuselector

// The generated loaders and eBPF objects are committed, as importers do not
// run go generate. Regenerate with make generate to use the pinned clang.
//go:generate go tool -modfile=internal/tools/go.mod bpf2go -target amd64,arm64 oncpuSelector bpf/oncpu_selector.ebpf.c -- -Ibpf/headers
