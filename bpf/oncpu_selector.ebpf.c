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

// Same entry point as the profiler's own CPU sampling: a cpu-clock perf event
// on every CPU hands over to the profiler's unwinders.
SEC("perf_event")
int oncpu_selector_perf_event(void *ctx) {
    bpf_tail_call(ctx, &oncpu_selector_trampoline, 0);
    return 0;
}

char _license[] SEC("license") = "GPL";
