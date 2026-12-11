//go:build linux && (amd64 || arm64)

// Package oncpuselector provides an OTel eBPF profiler extension probe that
// samples CPU stacks like the profiler's own sampling. It is meant to run with
// the profiler's samples_per_second disabled, so the probe owns sampling.
package oncpuselector

import (
	"context"
	"errors"
	"fmt"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/elastic/go-perf"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/collector/component"

	"go.opentelemetry.io/ebpf-profiler/collector"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/tracer"
)

// Compile time check to make sure implementations satisfy the interfaces.
var (
	_ collector.ProbeExtension = (*oncpuSelectorProbe)(nil)
	_ tracer.Probe             = (*oncpuSelectorProbe)(nil)
)

type oncpuSelectorProbe struct {
	cfg    *Config
	policy Policy
	coll   *cebpf.Collection
	ref    *tracer.CollectTrampolineRef
	events []*perf.Event
	// exit removes exited processes from the PID map.
	exit link.Link
	// newPIDs is read by the selector until it is closed; served is closed
	// once the selector returned.
	newPIDs *ringbuf.Reader
	served  chan struct{}
	// stopRetry stops retrySkipped and waits for it to return.
	stopRetry func()
}

// NewProbe returns the probe for embedding the profiler as a library, e.g. in
// Alloy, to be enabled with tracer.Enable. Only processes selected by policy
// are sampled; a nil policy selects the pids of cfg.
func NewProbe(cfg *Config, policy Policy) tracer.Probe {
	if policy == nil {
		policy = newPIDsPolicy(cfg.PIDs)
	}
	return &oncpuSelectorProbe{cfg: cfg, policy: policy}
}

func (sp *oncpuSelectorProbe) Probe() tracer.Probe {
	return NewProbe(sp.cfg, nil)
}

func (sp *oncpuSelectorProbe) Start(_ context.Context, _ component.Host) error {
	return nil
}

func (sp *oncpuSelectorProbe) Shutdown(_ context.Context) error {
	return nil
}

func (sp *oncpuSelectorProbe) Load(_ context.Context, _ tracer.ProbeRegistrar, probeCtx *tracer.ProbeContext) (retErr error) {
	// The profiler does not call Unload if Load fails, so release everything
	// that was acquired up to the point of failure.
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, sp.Unload())
		}
	}()

	cpus, err := getOnlineCPUIDs()
	if err != nil {
		return err
	}

	// Same sample type and period as the profiler's own CPU sampling.
	ref, err := probeCtx.RegisterCollectTrampoline(&samples.TypeMetadata{
		SampleTypes: []samples.SampleType{{
			Type: "samples",
			Unit: "count",
			Period: &samples.Period{
				Type:  "cpu",
				Unit:  "nanoseconds",
				Value: 1e9 / int64(sp.cfg.SamplesPerSecond),
			},
		}},
		AppendValues: samples.AppendFirstContextValue,
	}, tracer.ProbePerfEvent)
	if err != nil {
		return err
	}
	sp.ref = ref

	spec, err := loadOncpuSelector()
	if err != nil {
		return err
	}

	tailCallMap, err := cebpf.NewMap(spec.Maps[oncpuSelectorMapOncpuSelectorTrampoline])
	if err != nil {
		return err
	}
	// The collection works on its own clone of the map.
	defer tailCallMap.Close()

	if err := ref.InsertInto(tailCallMap, 0); err != nil {
		return err
	}

	coll, err := cebpf.NewCollectionWithOptions(spec, cebpf.CollectionOptions{
		MapReplacements: map[string]*cebpf.Map{
			oncpuSelectorMapOncpuSelectorTrampoline: tailCallMap,
		},
	})
	if err != nil {
		return err
	}
	sp.coll = coll

	freeProg, err := processFreeProgram(coll)
	if err != nil {
		return err
	}
	if sp.exit, err = link.Tracepoint("sched", "sched_process_free", freeProg, nil); err != nil {
		return fmt.Errorf("failed to attach to sched_process_free: %w", err)
	}

	if sp.newPIDs, err = ringbuf.NewReader(coll.Maps[oncpuSelectorMapOncpuSelectorNewPids]); err != nil {
		return err
	}
	sp.served = make(chan struct{})
	go func() {
		defer close(sp.served)
		newSelector(sp.policy).serve(sp.newPIDs, coll.Maps[oncpuSelectorMapOncpuSelectorPids])
	}()

	retryCtx, cancelRetry := context.WithCancel(context.Background())
	retried := make(chan struct{})
	go func() {
		defer close(retried)
		retrySkipped(retryCtx, coll.Maps[oncpuSelectorMapOncpuSelectorPids], sp.cfg.retryInterval())
	}()
	sp.stopRetry = func() {
		cancelRetry()
		<-retried
	}

	// Same perf event as the profiler's own sampling (tracer.attachToPerfEvents).
	attr := new(perf.Attr)
	attr.Options.Disabled = true
	attr.SetSampleFreq(uint64(sp.cfg.SamplesPerSecond))
	if err := perf.CPUClock.Configure(attr); err != nil {
		return fmt.Errorf("failed to configure software perf event: %w", err)
	}

	progFD := uint32(coll.Programs[oncpuSelectorProgOncpuSelectorPerfEvent].FD())
	for _, cpu := range cpus {
		perfEvent, err := perf.Open(attr, perf.AllThreads, cpu, nil)
		if err != nil {
			return fmt.Errorf("failed to open perf event on CPU %d: %w", cpu, err)
		}
		// Track the event right away so Unload releases it on any later failure.
		sp.events = append(sp.events, perfEvent)

		if err := perfEvent.SetBPF(progFD); err != nil {
			return fmt.Errorf("failed to attach eBPF program to perf event: %w", err)
		}
		if err := perfEvent.Enable(); err != nil {
			return fmt.Errorf("failed to enable perf event on CPU %d: %w", cpu, err)
		}
	}

	return nil
}

// processFreeProgram returns the sched_process_free program matching the
// tracepoint layout of the running kernel, which changed with Linux 6.16.
func processFreeProgram(coll *cebpf.Collection) (*cebpf.Program, error) {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return nil, err
	}
	var major, minor int
	if _, err := fmt.Sscanf(unix.ByteSliceToString(uts.Release[:]), "%d.%d", &major, &minor); err != nil {
		return nil, fmt.Errorf("failed to parse kernel version: %w", err)
	}
	if major > 6 || (major == 6 && minor >= 16) {
		return coll.Programs[oncpuSelectorProgOncpuSelectorProcessFree], nil
	}
	return coll.Programs[oncpuSelectorProgOncpuSelectorProcessFreePre616], nil
}

func (sp *oncpuSelectorProbe) Unload() error {
	for _, ev := range sp.events {
		ev.Disable()
		ev.Close()
	}
	sp.events = nil

	if sp.stopRetry != nil {
		sp.stopRetry()
		sp.stopRetry = nil
	}
	if sp.newPIDs != nil {
		// Closing the reader makes the selector return.
		sp.newPIDs.Close()
		<-sp.served
		sp.newPIDs = nil
	}
	if sp.exit != nil {
		sp.exit.Close()
		sp.exit = nil
	}
	if sp.coll != nil {
		sp.coll.Close()
		sp.coll = nil
	}
	if sp.ref != nil {
		err := sp.ref.Close()
		sp.ref = nil
		return err
	}
	return nil
}
