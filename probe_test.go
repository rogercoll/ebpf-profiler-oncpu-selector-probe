//go:build linux && (amd64 || arm64)

package oncpuselector

import (
	"errors"
	"os"
	"testing"

	cebpf "github.com/cilium/ebpf"
)

// The eBPF object must match what Load and containers use.
func TestSpec(t *testing.T) {
	spec, err := loadOncpuSelector()
	if err != nil {
		t.Fatal(err)
	}
	m := spec.Maps[oncpuSelectorMapOncpuSelectorContainers]
	if m.Type != cebpf.Hash || m.KeySize != containerIDLen || m.ValueSize != 1 {
		t.Errorf("unexpected container map: type %v key %d value %d", m.Type, m.KeySize, m.ValueSize)
	}
	if prog := spec.Programs[oncpuSelectorProgOncpuSelectorPerfEvent]; prog == nil || prog.Type != cebpf.PerfEvent {
		t.Error("want a perf_event program")
	}
}

// The program must pass the verifier and its CO-RE relocations must resolve
// against the running kernel. Run with sudo go test.
func TestLoad(t *testing.T) {
	spec, err := loadOncpuSelector()
	if err != nil {
		t.Fatal(err)
	}
	coll, err := cebpf.NewCollection(spec)
	if errors.Is(err, os.ErrPermission) {
		t.Skip("needs CAP_BPF and CAP_PERFMON")
	}
	if err != nil {
		t.Fatalf("%+v", err)
	}
	coll.Close()
}
