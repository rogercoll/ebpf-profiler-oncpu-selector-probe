//go:build linux && (amd64 || arm64)

package oncpuselector

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/process"
)

// Values of the PID map, mirrored from bpf/oncpu_selector.ebpf.c.
const (
	pidSelected uint8 = 1
	pidSkipped  uint8 = 2
)

// Policy decides which processes are sampled. It has the same method set as
// dynamicprofiling.Policy in the Grafana fork of the profiler, so existing
// implementations, such as Alloy's ServiceDiscoveryTargetsOnlyPolicy, work
// unchanged.
type Policy interface {
	ProfilingEnabled(process process.Process, containerID string) bool
}

// pidsPolicy selects the PIDs of the pids config option.
type pidsPolicy map[libpf.PID]struct{}

func newPIDsPolicy(pids []uint32) pidsPolicy {
	p := make(pidsPolicy, len(pids))
	for _, pid := range pids {
		p[libpf.PID(pid)] = struct{}{}
	}
	return p
}

func (p pidsPolicy) ProfilingEnabled(pr process.Process, _ string) bool {
	_, ok := p[pr.PID()]
	return ok
}

// selector answers the PIDs eBPF reports on their first sample.
type selector struct {
	policy      Policy
	containerID func(process.Process) string
}

func newSelector(policy Policy) *selector {
	return &selector{
		policy: policy,
		containerID: func(pr process.Process) string {
			return pr.GetProcessMeta(nil).ContainerID.String()
		},
	}
}

// decide asks the policy about pid. Like in the fork, a selected process stays
// selected until it exits, while a skipped one is asked again after the retry
// interval (see retrySkipped).
func (s *selector) decide(pid libpf.PID) uint8 {
	pr := process.New(pid, pid)
	if s.policy.ProfilingEnabled(pr, s.containerID(pr)) {
		return pidSelected
	}
	return pidSkipped
}

// serve answers the PIDs read from rd until rd is closed.
func (s *selector) serve(rd *ringbuf.Reader, pids *cebpf.Map) {
	for {
		rec, err := rd.Read()
		if errors.Is(err, ringbuf.ErrClosed) {
			return
		}
		if err != nil {
			slog.Warn("oncpu_selector: failed to read new PID", "error", err)
			continue
		}
		pid := binary.NativeEndian.Uint32(rec.RawSample)
		if err := setDecision(pids, pid, s.decide(libpf.PID(pid))); err != nil {
			slog.Warn("oncpu_selector: failed to store selection", "pid", pid, "error", err)
		}
	}
}

// retrySkipped removes the skipped entries of pids every interval until ctx is
// done, so the next sample of those processes asks the policy again. Its answer
// may have changed, e.g. once discovery delivers a process as a target.
func retrySkipped(ctx context.Context, pids *cebpf.Map, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		var (
			pid     uint32
			state   uint8
			skipped []uint32
		)
		it := pids.Iterate()
		for it.Next(&pid, &state) {
			if state == pidSkipped {
				skipped = append(skipped, pid)
			}
		}
		if err := it.Err(); err != nil {
			// The kernel may change the map while iterating; retry next round.
			slog.Debug("oncpu_selector: failed to list skipped PIDs", "error", err)
		}
		for _, pid := range skipped {
			if err := pids.Delete(pid); err != nil && !errors.Is(err, cebpf.ErrKeyNotExist) {
				slog.Warn("oncpu_selector: failed to retry skipped PID", "pid", pid, "error", err)
			}
		}
	}
}

// setDecision replaces the pending entry of pid. A process that exited in the
// meantime has no entry anymore and gets none, so a reused PID is asked again.
func setDecision(pids *cebpf.Map, pid uint32, decision uint8) error {
	err := pids.Update(pid, decision, cebpf.UpdateExist)
	if err != nil && !errors.Is(err, cebpf.ErrKeyNotExist) {
		return fmt.Errorf("store selection: %w", err)
	}
	return nil
}
