# oncpu_selector probe

Experimental [OTel eBPF profiler](https://github.com/open-telemetry/opentelemetry-ebpf-profiler)
probe extension that samples CPU stacks the same way as the profiler's own
sampling: a `cpu-clock` perf event on every online CPU, at
`samples_per_second`, handing over to the profiler's unwinders through
`ProbeContext.RegisterCollectTrampoline`.

The goal is to run the profiler with its own sampling disabled
(`samples_per_second: 0`) and let this probe decide which processes are
sampled. The eBPF program checks a PID map before handing over to the
profiler, so unselected processes are neither unwound nor synchronized by the
profiler.

The first sample of an unknown process reports its PID to user space through a
ring buffer; the probe asks a `Policy` and stores the decision in the PID map.
A `sched_process_free` tracepoint removes the PID when the process exits, so a
reused PID is asked again.

## Process selection

`Policy` has the same method set as `dynamicprofiling.Policy` in the
[Grafana fork](https://github.com/grafana/opentelemetry-ebpf-profiler), so
existing implementations such as Alloy's `ServiceDiscoveryTargetsOnlyPolicy`
work unchanged:

```go
type Policy interface {
	ProfilingEnabled(process process.Process, containerID string) bool
}

probe := oncpuselector.NewProbe(cfg, policy)
err := trc.Enable(ctx, probe)
```

Like in the fork, a selected process stays selected until it exits, while a
skipped one is asked again every `retry_interval`: the policy may select it
later, e.g. once discovery finds it as a target. The first sample of a process
is used to discover it and is not reported. In the collector, without a `Policy`, the `pids` option
selects fixed host PIDs.

Reported sample type: `samples`/`count`, period `cpu`/`nanoseconds`
(`1e9 / samples_per_second`), same as the profiler's CPU sampling.

## Configuration

```yaml
extensions:
  oncpu_selector:
    samples_per_second: 20
    pids: [1234]          # host PIDs, used when no Policy is passed to NewProbe
    retry_interval: 10s   # how often skipped processes are asked about again
```

## Build and run

```sh
make generate                # needs clang
make otelcol-oncpu-selector-probe
sudo ./dist/otelcol-oncpu-selector-probe --config=config/config.yaml --feature-gates=+service.profilesSupport
```
