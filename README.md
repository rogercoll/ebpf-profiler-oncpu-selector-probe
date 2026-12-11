# oncpu_selector probe

Experimental [OTel eBPF profiler](https://github.com/open-telemetry/opentelemetry-ebpf-profiler)
probe extension that samples CPU stacks the same way as the profiler's own
sampling: a `cpu-clock` perf event on every online CPU, at
`samples_per_second`, handing over to the profiler's unwinders through
`ProbeContext.RegisterCollectTrampoline`.

The goal is to run the profiler with its own sampling disabled
(`samples_per_second: 0`) and let this probe decide which processes are
sampled. Process selection is not implemented yet.

Reported sample type: `samples`/`count`, period `cpu`/`nanoseconds`
(`1e9 / samples_per_second`), same as the profiler's CPU sampling.

## Configuration

```yaml
extensions:
  oncpu_selector:
    samples_per_second: 20
```

## Build and run

```sh
make generate                # needs clang
make otelcol-oncpu-selector-probe
sudo ./dist/otelcol-oncpu-selector-probe --config=config/config.yaml --feature-gates=+service.profilesSupport
```
