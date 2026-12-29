# oncpu_selector probe

Experimental [OTel eBPF profiler](https://github.com/open-telemetry/opentelemetry-ebpf-profiler)
probe extension that samples CPU stacks the same way as the profiler's own
sampling: a `cpu-clock` perf event on every online CPU, at
`samples_per_second`, handing over to the profiler's unwinders through
`ProbeContext.RegisterCollectTrampoline`.

The goal is to run the profiler with its own sampling disabled
(`samples_per_second: 0`) and let this probe decide which processes are
sampled. The eBPF program checks the container of the sampled task before
handing over to the profiler, so unselected processes are neither unwound nor
synchronized by the profiler.

## Process selection

Processes are selected by container, using the collector's
[observer extensions](https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/extension/observer):
the probe subscribes to the `observers` listed in its config and writes the
container IDs of the reported `Container`, `PodContainer` and `Port` endpoints,
e.g. from `docker_observer` or `k8s_observer`, into an eBPF hash map.

On every sample, eBPF reads the name of the task's cgroup v2 directory
(`task->cgroups->dfl_cgrp->kn->name`, relocated with CO-RE) and samples the
task if the name ends with a selected container ID, optionally followed by
`.scope`: `cri-containerd-<id>.scope`, `docker-<id>.scope`, `crio-<id>.scope`
or `<id>`. There is no per-process state and no round trip to user space, so a
container is sampled as soon as an observer reports it.

Limitations: cgroup v2 only, 64-character container IDs only, and processes in
cgroups nested below the container's own cgroup are not selected.

Reported sample type: `samples`/`count`, period `cpu`/`nanoseconds`
(`1e9 / samples_per_second`), same as the profiler's CPU sampling.

## Configuration

```yaml
extensions:
  oncpu_selector:
    samples_per_second: 20
    observers: [docker_observer]  # observer extensions reporting the containers to sample
```

## Build and run

```sh
make generate                # needs clang
make otelcol-oncpu-selector-probe
sudo go test ./...           # TestLoad checks the verifier and CO-RE on this kernel
sudo ./dist/otelcol-oncpu-selector-probe --config=config/config.yaml --feature-gates=+service.profilesSupport
```
