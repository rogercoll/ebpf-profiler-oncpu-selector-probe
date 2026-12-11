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

// Values of oncpu_selector_pids, mirrored in selector.go.
#define PID_SELECTED 1
#define PID_SKIPPED 2
#define PID_PENDING 3

// Selection state per process, keyed by host TGID. A missing PID is unknown:
// its first sample marks it pending and reports it to user space, which asks
// the Policy and writes the decision.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);
    __type(value, __u8);
} oncpu_selector_pids SEC(".maps");

// PIDs of unknown processes, read by user space.
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 16);
} oncpu_selector_new_pids SEC(".maps");

// Same entry point as the profiler's own CPU sampling: a cpu-clock perf event
// on every CPU hands over to the profiler's unwinders.
SEC("perf_event")
int oncpu_selector_perf_event(void *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (pid == 0) {
        return 0;
    }

    __u8 *state = bpf_map_lookup_elem(&oncpu_selector_pids, &pid);
    if (!state) {
        __u8 pending = PID_PENDING;
        // Only the first sample of a process reports it.
        if (bpf_map_update_elem(&oncpu_selector_pids, &pid, &pending, BPF_NOEXIST) == 0 &&
            bpf_ringbuf_output(&oncpu_selector_new_pids, &pid, sizeof(pid), 0) < 0) {
            // Retry on a later sample instead of staying pending forever.
            bpf_map_delete_elem(&oncpu_selector_pids, &pid);
        }
        return 0;
    }

    // Skipping before the tail call also keeps the profiler from ever
    // synchronizing unselected processes, so they cost no unwinding at all.
    if (*state != PID_SELECTED) {
        return 0;
    }
    bpf_tail_call(ctx, &oncpu_selector_trampoline, 0);
    return 0;
}

// sched_process_free fires per task once it is released. The thread group
// leader, whose PID is the map key, is released after the whole process
// exited; other tasks are not in the map and their delete is a miss.
// See /sys/kernel/tracing/events/sched/sched_process_free/format, the layout
// changed with Linux 6.16 (commit 155fd6c3e2f0).
struct sched_process_free_ctx {
    unsigned char skip[12];
    __u32 pid;
};

struct sched_process_free_ctx_pre616 {
    unsigned char skip[24];
    __u32 pid;
};

SEC("tracepoint/sched/sched_process_free")
int oncpu_selector_process_free(struct sched_process_free_ctx *ctx) {
    __u32 pid = ctx->pid;
    bpf_map_delete_elem(&oncpu_selector_pids, &pid);
    return 0;
}

SEC("tracepoint/sched/sched_process_free")
int oncpu_selector_process_free_pre616(struct sched_process_free_ctx_pre616 *ctx) {
    __u32 pid = ctx->pid;
    bpf_map_delete_elem(&oncpu_selector_pids, &pid);
    return 0;
}

char _license[] SEC("license") = "GPL";
