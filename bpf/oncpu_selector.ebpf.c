// SPDX-License-Identifier: GPL-2.0

#include "common.h"

// Single-entry prog array populated at load time with the profiler's collect
// trampoline (CollectTrampolineRef.InsertInto).
struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} oncpu_selector_trampoline SEC(".maps");

// IDs of the selected cgroups v2, written by user space.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, __u8);
} oncpu_selector_cgroups SEC(".maps");

// Same entry point as the profiler's own CPU sampling: a cpu-clock perf event
// on every CPU hands over to the profiler's unwinders. Skipping before the tail
// call also keeps the profiler from ever synchronizing unselected processes.
SEC("perf_event")
int oncpu_selector_perf_event(void *ctx) {
    __u64 cgroup = bpf_get_current_cgroup_id();
    if (!bpf_map_lookup_elem(&oncpu_selector_cgroups, &cgroup)) {
        return 0;
    }
    bpf_tail_call(ctx, &oncpu_selector_trampoline, 0);
    return 0;
}

char _license[] SEC("license") = "GPL";
