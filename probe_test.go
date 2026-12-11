//go:build linux && (amd64 || arm64)

package oncpuselector

import (
	"testing"

	cebpf "github.com/cilium/ebpf"
)

// The eBPF object must match what Load and the selector use.
func TestSpec(t *testing.T) {
	spec, err := loadOncpuSelector()
	if err != nil {
		t.Fatal(err)
	}
	pids := spec.Maps[oncpuSelectorMapOncpuSelectorPids]
	if pids.Type != cebpf.LRUHash || pids.KeySize != 4 || pids.ValueSize != 1 {
		t.Errorf("unexpected PID map: type %v key %d value %d", pids.Type, pids.KeySize, pids.ValueSize)
	}
	if typ := spec.Maps[oncpuSelectorMapOncpuSelectorNewPids].Type; typ != cebpf.RingBuf {
		t.Errorf("new PIDs map: got %v, want ring buffer", typ)
	}
	for _, name := range []string{oncpuSelectorProgOncpuSelectorProcessFree, oncpuSelectorProgOncpuSelectorProcessFreePre616} {
		if prog := spec.Programs[name]; prog == nil || prog.Type != cebpf.TracePoint {
			t.Errorf("program %s: want a tracepoint", name)
		}
	}
}
