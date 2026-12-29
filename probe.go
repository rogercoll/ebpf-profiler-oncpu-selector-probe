//go:build linux && (amd64 || arm64)

// Package oncpuselector provides an OTel eBPF profiler extension probe that
// samples CPU stacks like the profiler's own sampling, limited to the
// containers reported by observer extensions. It is meant to run with the
// profiler's samples_per_second disabled, so the probe owns sampling.
package oncpuselector

import (
	"context"
	"errors"
	"fmt"

	cebpf "github.com/cilium/ebpf"
	"github.com/elastic/go-perf"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/extension/extensioncapabilities"

	"github.com/open-telemetry/opentelemetry-collector-contrib/extension/observer"

	"go.opentelemetry.io/ebpf-profiler/collector"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/tracer"
)

// Compile time check to make sure implementations satisfy the interfaces.
var (
	_ collector.ProbeExtension        = (*oncpuSelectorProbe)(nil)
	_ tracer.Probe                    = (*oncpuSelectorProbe)(nil)
	_ extensioncapabilities.Dependent = (*oncpuSelectorProbe)(nil)
)

type oncpuSelectorProbe struct {
	cfg *Config
	// containerMap is created by Start and shared with the probe; containers
	// fills it from the observers.
	containerMap *cebpf.Map
	containers   *containers
	observables  []observer.Observable
	coll         *cebpf.Collection
	ref          *tracer.CollectTrampolineRef
	events       []*perf.Event
}

func (sp *oncpuSelectorProbe) Probe() tracer.Probe {
	return &oncpuSelectorProbe{cfg: sp.cfg, containerMap: sp.containerMap}
}

// Dependencies makes the collector start the observers first, as ListAndWatch
// lists their endpoints right away.
func (sp *oncpuSelectorProbe) Dependencies() []component.ID {
	return sp.cfg.Observers
}

func (sp *oncpuSelectorProbe) Start(_ context.Context, host component.Host) error {
	spec, err := loadOncpuSelector()
	if err != nil {
		return err
	}
	if sp.containerMap, err = cebpf.NewMap(spec.Maps[oncpuSelectorMapOncpuSelectorContainers]); err != nil {
		return fmt.Errorf("oncpu_selector: failed to create container map: %w", err)
	}
	sp.containers.m = sp.containerMap

	exts := host.GetExtensions()
	for _, id := range sp.cfg.Observers {
		obs, ok := exts[id].(observer.Observable)
		if !ok {
			return fmt.Errorf("oncpu_selector: %s is not an observer extension", id)
		}
		obs.ListAndWatch(sp.containers)
		sp.observables = append(sp.observables, obs)
	}
	return nil
}

func (sp *oncpuSelectorProbe) Shutdown(_ context.Context) error {
	for _, obs := range sp.observables {
		obs.Unsubscribe(sp.containers)
	}
	sp.observables = nil
	if sp.containerMap != nil {
		err := sp.containerMap.Close()
		sp.containerMap = nil
		return err
	}
	return nil
}

func (sp *oncpuSelectorProbe) Load(_ context.Context, _ tracer.ProbeRegistrar, probeCtx *tracer.ProbeContext) (retErr error) {
	if sp.containerMap == nil {
		return errors.New("oncpu_selector: extension not started")
	}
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
			oncpuSelectorMapOncpuSelectorContainers: sp.containerMap,
		},
	})
	if err != nil {
		return err
	}
	sp.coll = coll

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

func (sp *oncpuSelectorProbe) Unload() error {
	for _, ev := range sp.events {
		ev.Disable()
		ev.Close()
	}
	sp.events = nil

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
