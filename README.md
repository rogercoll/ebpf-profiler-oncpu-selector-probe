# Oncpu eBPF Profiler Selector

This probe example shows how process filtering can be done without modifying
the upstream profiler. The profiler only provides the extension probe API; the
probe owns CPU sampling and drops unselected processes in eBPF before they reach
the profiler, and the selection itself comes from a collector observer
extension. Filtering logic, its configuration and where targets come from all
stay outside the profiler.

Experimental [OTel eBPF profiler](https://github.com/open-telemetry/opentelemetry-ebpf-profiler)
probe extension that samples CPU stacks the same way as the profiler's own
sampling: a `cpu-clock` perf event on every online CPU, at
`samples_per_second`, handing over to the profiler's unwinders through
`ProbeContext.RegisterCollectTrampoline`.

The goal is to run the profiler with its own sampling disabled
(`samples_per_second: 0`) and let this probe decide which processes are
sampled. The eBPF program checks the cgroup of the sampled task before handing
over to the profiler, so unselected processes are neither unwound nor
synchronized by the profiler.

## Process selection

Processes are selected by cgroup v2, using the collector's
[observer](https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/extension/observer)
interface:

- `cgroup_observer` (in `cgroupobserver/`) walks `/sys/fs/cgroup` every
  `refresh_interval` and reports each cgroup as an endpoint with its path, e.g.
  `/system.slice/otelcol.service`, and its ID, the inode of the directory.
- `oncpu_selector` subscribes to the `observers` listed in its config and writes
  the IDs of the cgroups whose path matches `include` into an eBPF hash map.
- On every sample, eBPF looks up `bpf_get_current_cgroup_id()` in that map.

systemd units, Docker containers (`docker-<id>.scope`) and Kubernetes pods all
run in their own cgroup. A pattern also matches the cgroups nested below a
matching one, as their path contains it. A restarted unit gets a new cgroup,
which is selected on the next walk.

Limitations: cgroup v2 only, and at most 4096 selected cgroups.

Reported sample type: `samples`/`count`, period `cpu`/`nanoseconds`
(`1e9 / samples_per_second`), same as the profiler's CPU sampling.

## Configuration

```yaml
extensions:
  cgroup_observer:
    refresh_interval: 5s
  oncpu_selector:
    samples_per_second: 20
    observers: [cgroup_observer]
    include:              # strmatch.Config: strict or regexp, matched against the cgroup path
      - regexp: otel
      - strict: /system.slice/sshd.service

receivers:
  profiling:
    samples_per_second: 0     # the probe samples instead of the profiler
    probes: [oncpu_selector]

service:
  extensions: [cgroup_observer, oncpu_selector]
  pipelines:
    profiles:
      receivers: [profiling]
      exporters: [otlp_grpc]  # see config/config.yaml
```

## Build and run

```sh
make generate                # needs clang
make otelcol-oncpu-selector-probe
sudo go test ./...           # TestLoad checks the program passes the verifier
sudo ./dist/otelcol-oncpu-selector-probe --config=config/config.yaml --feature-gates=+service.profilesSupport
```
