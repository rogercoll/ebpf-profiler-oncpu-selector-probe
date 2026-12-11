//go:build linux && (amd64 || arm64)

package oncpuselector

import (
	"testing"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/process"
)

// containerPolicy selects the processes of one container, like Alloy's
// discovery based policy does with its targets.
type containerPolicy struct{ container string }

func (p containerPolicy) ProfilingEnabled(_ process.Process, containerID string) bool {
	return containerID == p.container
}

func TestSelectorDecide(t *testing.T) {
	containers := map[libpf.PID]string{1: "a", 2: "b"}
	sel := newSelector(containerPolicy{container: "a"})
	sel.containerID = func(pr process.Process) string { return containers[pr.PID()] }

	if got := sel.decide(1); got != pidSelected {
		t.Errorf("PID 1 in container a: got %d, want selected", got)
	}
	if got := sel.decide(2); got != pidSkipped {
		t.Errorf("PID 2 in container b: got %d, want skipped", got)
	}
}

func TestPIDsPolicy(t *testing.T) {
	p := newPIDsPolicy([]uint32{42})
	if !p.ProfilingEnabled(process.New(42, 42), "") || p.ProfilingEnabled(process.New(43, 43), "") {
		t.Fatal("pids policy must select exactly the configured PIDs")
	}
}
