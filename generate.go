package oncpuselector

//go:generate go tool bpf2go -target amd64,arm64 oncpuSelector bpf/oncpu_selector.ebpf.c -- -Ibpf/headers
