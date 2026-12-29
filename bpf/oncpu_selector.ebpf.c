// SPDX-License-Identifier: GPL-2.0

#include "common.h"

#define CONTAINER_ID_LEN 64
// ".scope" as a little-endian u64.
#define SCOPE_SUFFIX 0x65706f63732eULL

// Single-entry prog array populated at load time with the profiler's collect
// trampoline (CollectTrampolineRef.InsertInto).
struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} oncpu_selector_trampoline SEC(".maps");

// IDs of the selected containers, written by user space from the observers.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u8[CONTAINER_ID_LEN]);
    __type(value, __u8);
} oncpu_selector_containers SEC(".maps");

// Fields of task->cgroups->dfl_cgrp->kn->name, relocated against the kernel
// BTF at load time (CO-RE).
struct kernfs_node {
    const char *name;
} __attribute__((preserve_access_index));

struct cgroup {
    struct kernfs_node *kn;
} __attribute__((preserve_access_index));

struct css_set {
    struct cgroup *dfl_cgrp;
} __attribute__((preserve_access_index));

struct task_struct {
    struct css_set *cgroups;
} __attribute__((preserve_access_index));

#define READ_PTR(dst, src) (bpf_probe_read_kernel(&(dst), sizeof(dst), &(src)) == 0 && (dst))

// container_selected returns true if the name of the current task's cgroup v2
// directory ends with a selected container ID, optionally followed by
// ".scope": cri-containerd-<id>.scope, docker-<id>.scope, crio-<id>.scope or <id>.
static __always_inline int container_selected(void) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct css_set *cgroups;
    struct cgroup *cgrp;
    struct kernfs_node *kn;
    const char *name;
    if (!READ_PTR(cgroups, task->cgroups) || !READ_PTR(cgrp, cgroups->dfl_cgrp) ||
        !READ_PTR(kn, cgrp->kn) || !READ_PTR(name, kn->name)) {
        return 0;
    }

    char buf[128];
    long ret = bpf_probe_read_kernel_str(buf, sizeof(buf), name);
    // Too short, or truncated.
    if (ret <= CONTAINER_ID_LEN || ret >= (long)sizeof(buf)) {
        return 0;
    }
    __u64 len = (__u64)ret - 1;

    // The suffix and the ID are read again from the kernel: older verifiers
    // reject variable offsets into the stack.
    __u64 suffix = 0;
    if (len >= CONTAINER_ID_LEN + 6 && bpf_probe_read_kernel(&suffix, 6, name + len - 6) == 0 &&
        suffix == SCOPE_SUFFIX) {
        len -= 6;
    }
    if (bpf_probe_read_kernel(buf, CONTAINER_ID_LEN, name + len - CONTAINER_ID_LEN)) {
        return 0;
    }
    return bpf_map_lookup_elem(&oncpu_selector_containers, buf) != 0;
}

// Same entry point as the profiler's own CPU sampling: a cpu-clock perf event
// on every CPU hands over to the profiler's unwinders. Skipping before the tail
// call also keeps the profiler from ever synchronizing unselected processes.
SEC("perf_event")
int oncpu_selector_perf_event(void *ctx) {
    // Idle belongs to no container.
    if ((bpf_get_current_pid_tgid() >> 32) == 0 || !container_selected()) {
        return 0;
    }
    bpf_tail_call(ctx, &oncpu_selector_trampoline, 0);
    return 0;
}

char _license[] SEC("license") = "GPL";
