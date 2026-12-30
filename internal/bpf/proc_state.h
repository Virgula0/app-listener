// proc_state.h: what the guard objects know of a running process (its last exec, its code-suspect
// mark), and how a child gets it. Shared by guard.bpf.c, guard_trust.bpf.c and networkguard.bpf.c.
//
// Fork. The rows key on the child's tgid and start time, which exist only at sched_process_fork, and
// the kernel skips a tracepoint program still running on that CPU (overlapping forks; preemptible
// since 7.0). So task_alloc, an LSM hook the kernel never skips, first snapshots the parent's state
// under the child's task pointer (*_pending); the tracepoint only turns that into rows. Until it has,
// readers answer from the snapshot. task_free drops it, so a reused task address starts clean.
#ifndef PROC_STATE_H
#define PROC_STATE_H

#define PF_KTHREAD 0x00200000
#ifndef CLONE_THREAD
#define CLONE_THREAD 0x00010000
#endif

// A process: a reused tgid never matches its previous owner's row, and an exec by a non-leader
// thread keeps the key (de_thread copies start_time).
struct proc_key {
	__u64 start; // the thread-group leader's start_time
	__u32 tgid;
	__u32 pad;
};

static __always_inline struct task_struct *task_leader(struct task_struct *task)
{
	struct task_struct *leader = NULL;
	if (task)
		bpf_probe_read_kernel(&leader, sizeof(leader), &task->group_leader);
	return leader;
}

static __always_inline __u64 leader_start(struct task_struct *task)
{
	struct task_struct *leader = task_leader(task);
	__u64 start = 0;
	if (leader)
		bpf_probe_read_kernel(&start, sizeof(start), &leader->start_time);
	return start;
}

static __always_inline int proc_key_of(struct task_struct *task, struct proc_key *k)
{
	struct task_struct *leader = task_leader(task);
	k->start = 0;
	k->tgid = 0;
	k->pad = 0;
	if (!leader)
		return 0;
	bpf_probe_read_kernel(&k->start, sizeof(k->start), &leader->start_time);
	bpf_probe_read_kernel(&k->tgid, sizeof(k->tgid), &leader->tgid);
	return 0;
}

static __always_inline void current_key(struct proc_key *k)
{
	proc_key_of((struct task_struct *)bpf_get_current_task(), k);
}

// leads: task is its group's leader. Not `pid == tgid`: a child whose fork fails after task_alloc is
// freed still carrying its parent's pid, tgid and leader, and would drop the parent's rows.
static __always_inline int leads(struct task_struct *task)
{
	return (__u64)task_leader(task) == (__u64)task;
}

static __always_inline int is_kthread(struct task_struct *task)
{
	__u32 flags = 0;
	bpf_probe_read_kernel(&flags, sizeof(flags), &task->flags);
	return (flags & PF_KTHREAD) != 0;
}

// exe_stamps: exe_seq at the process's last exec. A process with no row and no snapshot exec'd before
// the guard attached. tag: the applet attested at that exec, MC_TAG_NONE until then.
struct exec_stamp {
	__u64 seq;
	__u32 tag;
	__u32 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct proc_key);
	__type(value, struct exec_stamp);
} exe_stamps SEC(".maps");

// Written by the guard and the network guard. taint: guard_tainted_pids' value + 1, 0 none (guard).
struct stamp_pend {
	__u64 child; // the row's own key: an outside reader's row may be reused under it
	struct proc_key parent;
	__u64 seq;
	__u32 tag;
	__u32 stamped; // the parent had a stamp
	__u64 taint;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64); // the child's task_struct
	__type(value, struct stamp_pend);
} stamp_pending SEC(".maps");

// stamp_of: task's exec stamp, 0 when it has none.
static __noinline __attribute__((unused)) int stamp_of(struct task_struct *task, struct exec_stamp *out)
{
	__u64 ptr = (__u64)task_leader(task);
	struct stamp_pend *p = bpf_map_lookup_elem(&stamp_pending, &ptr);
	out->pad = 0;
	if (p) {
		__u32 stamped = p->stamped;
		out->seq = p->seq;
		out->tag = p->tag;
		barrier();
		if (p->child == ptr)
			return stamped != 0;
	} // else settled meanwhile: its rows are written
	struct proc_key k;
	proc_key_of(task, &k);
	struct exec_stamp *st = bpf_map_lookup_elem(&exe_stamps, &k);
	if (!st)
		return 0;
	out->seq = st->seq;
	out->tag = st->tag;
	return 1;
}

static __always_inline void stamp_snapshot(struct task_struct *parent, __u64 child, struct stamp_pend *p)
{
	struct exec_stamp st = {};
	p->child = child;
	proc_key_of(parent, &p->parent);
	p->stamped = stamp_of(parent, &st);
	p->seq = st.seq;
	p->tag = st.tag;
}

// stamp_settle_row writes a snapshot's stamp. Nonzero: not recorded, the snapshot must stay.
static __always_inline int stamp_settle_row(struct stamp_pend *p, struct proc_key *k)
{
	if (!p->stamped)
		return 0;
	struct exec_stamp st = {.seq = p->seq, .tag = p->tag};
	return bpf_map_update_elem(&exe_stamps, k, &st, BPF_NOEXIST) && !bpf_map_lookup_elem(&exe_stamps, k);
}

// trust_code_suspect: processes running code their exe's identity doesn't vouch for. SUSPECT_PRELOAD:
// exec-mapped code trust_mmap would refuse a whitelisted binary while the exe was not TRUSTED_BINARY
// (trust_mmap judges only new mappings, so a reload whitelisting the exe would not catch it).
// SUSPECT_LAUNCH: a runtime started with env/argv that run its caller's code (trust_exec_launch).
// SUSPECT_ARGV: a whitelisted binary started with argv/env one of its rules names (trust_argv), or
// where its caller decides what root's paths hold (foreign_mounts, foreign_root, forged_syscalls).
// SUSPECT_PROFILE: a browser that locked or opened a profile outside every secret root
// (trust_profile_anchor). Kept across exec: the profile, not the image, is the caller's.
// SUSPECT_UNJUDGED: exec'd, its launch not judged clean yet (trust_bprm_committed).
// Either is refused every regular file below a secret root, any change below a code tree, its exe's
// writer and updater rights (trust_suspect), guard_ptrace_access_check's inspector grant and, by the
// guard's whitelist decisions, any access below a secret (stat, readdir, xattrs) or to a protected
// process's memory.
// Inherited across fork, cleared on exec (bar SUSPECT_PROFILE) and dropped with the leader, all by the
// trust object. A mark that can't be recorded refuses the mapping / kills the launch.
// networkguard.bpf.c keeps its own instance with the same values and lifecycle: a marked process
// loses its exe's network whitelist. Written only through suspect_set, bar the exec.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct proc_key);
	__type(value, __u64); // SUSPECT_*, 0 none. 64 bits: -mcpu=v1 has no narrower compare-and-swap
} trust_code_suspect SEC(".maps");

// trust_code_suspect values; also guard_event.reason bits 8-15 (guard.bpf.c).
#define SUSPECT_PRELOAD 1
#define SUSPECT_LAUNCH 2
#define SUSPECT_ARGV 3
#define SUSPECT_BUNFIG 4 // a TRUSTED_BUNFIG image: from exec, before ./bunfig.toml's preload runs
#define SUSPECT_PROFILE 5
#define SUSPECT_UNJUDGED 6

struct suspect_pend {
	__u64 child; // as stamp_pend's
	struct proc_key parent;
	__u64 seq; // the parent's stamp, if stamped: another one now is another image's
	__u32 why;
	__u16 stamped;
	__u16 dial; // the parent has a trust_env_dials row
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64); // the child's task_struct
	__type(value, struct suspect_pend);
} suspect_pending SEC(".maps");

// pend_why: the mark a snapshot gives. Another thread may have marked the parent between the snapshot
// and the copy of its memory, so its row counts too, while it still runs the same image.
static __noinline __attribute__((unused)) __u32 pend_why(struct suspect_pend *p)
{
	if (!p)
		return 0;
	if (p->why)
		return p->why;
	struct proc_key pk = p->parent;
#ifdef ENV_DIAL_H
	if (p->dial && !bpf_map_lookup_elem(&trust_env_dials, &pk))
		return SUSPECT_ARGV; // what it named can't be told any more
#endif
	struct exec_stamp *st = bpf_map_lookup_elem(&exe_stamps, &pk);
	if (p->stamped ? (!st || st->seq != p->seq) : st != NULL)
		return 0;
	__u64 *cur = bpf_map_lookup_elem(&trust_code_suspect, &pk);
	return cur && *cur != SUSPECT_UNJUDGED ? *cur : 0;
}

// suspect_of: task's mark, 0 for none.
static __noinline __attribute__((unused)) __u32 suspect_of(struct task_struct *task)
{
	__u64 ptr = (__u64)task_leader(task);
	struct suspect_pend *p = bpf_map_lookup_elem(&suspect_pending, &ptr);
	__u32 why = pend_why(p);
	barrier();
	if (why && p && p->child == ptr)
		return why;
	struct proc_key k;
	proc_key_of(task, &k);
	__u64 *cur = bpf_map_lookup_elem(&trust_code_suspect, &k);
	return cur ? *cur : 0;
}

// code_suspect: the current process's mark, 0 for none. SUSPECT_UNJUDGED counts once the exec is
// over: until then only the kernel's loader acts, mapping the image and its interpreter.
static __always_inline __u32 code_suspect(void)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u32 why = suspect_of(task);
	if (why != SUSPECT_UNJUDGED)
		return why;
	return BPF_CORE_READ_BITFIELD_PROBED(task, in_execve) ? 0 : why;
}

static __always_inline __u32 suspect_rank(__u32 why)
{
	return !why ? 0 : why == SUSPECT_UNJUDGED ? 1 : why == SUSPECT_PRELOAD ? 2 : why == SUSPECT_PROFILE ? 4 : 3;
}

// suspect_set marks k, unless a mark of the same or a higher rank stands: threads mark at once, and a
// mark an exec clears must not replace SUSPECT_PROFILE. Nonzero: not marked.
static __noinline __attribute__((unused)) int suspect_set(struct proc_key *k, __u64 why)
{
	if (!bpf_map_update_elem(&trust_code_suspect, k, &why, BPF_NOEXIST))
		return 0;
	__u64 *cur = bpf_map_lookup_elem(&trust_code_suspect, k);
	if (!cur)
		return -1;
	for (int i = 0; i < 6; i++) { // each lost swap raised the rank
		__u64 old = *cur;
		if (suspect_rank(old) >= suspect_rank(why))
			return 0;
		if (__sync_val_compare_and_swap(cur, old, why) == old)
			return 0;
	}
	return -1;
}

// suspect_request: a mark set by userspace, through suspect_set so it replaces none that outranks it.
struct suspect_req {
	struct proc_key proc;
	__u64 why;
};

static __always_inline int suspect_request(struct suspect_req *arg)
{
	struct proc_key k = arg->proc;
	return suspect_set(&k, arg->why) ? 1 : 0;
}

// suspect_judged ends SUSPECT_UNJUDGED, and no mark made while the image loaded.
static __always_inline void suspect_judged(struct proc_key *k)
{
	__u64 *cur = bpf_map_lookup_elem(&trust_code_suspect, k);
	if (cur)
		__sync_val_compare_and_swap(cur, SUSPECT_UNJUDGED, 0);
}

// suspect_settle turns task's snapshot, if any, into rows. Nonzero: not recorded, the snapshot stays.
static __noinline __attribute__((unused)) int suspect_settle(struct task_struct *task)
{
	__u64 ptr = (__u64)task_leader(task);
	struct suspect_pend *p = bpf_map_lookup_elem(&suspect_pending, &ptr);
	if (!p)
		return 0;
	struct proc_key k;
	proc_key_of(task, &k);
	__u64 why = pend_why(p);
#ifdef ENV_DIAL_H
	if (p->dial) {
		struct proc_key pk = p->parent;
		struct agent_path *dial = bpf_map_lookup_elem(&trust_env_dials, &pk);
		if (!why && (!dial || bpf_map_update_elem(&trust_env_dials, &k, dial, BPF_ANY)))
			why = SUSPECT_ARGV;
	}
#endif
	// NOEXIST: a late settle must not bring back what the child's own exec cleared.
	if (why && bpf_map_update_elem(&trust_code_suspect, &k, &why, BPF_NOEXIST) &&
	    !bpf_map_lookup_elem(&trust_code_suspect, &k))
		return -1;
	bpf_map_delete_elem(&suspect_pending, &ptr);
	return 0;
}

static __always_inline int suspect_snapshot(struct task_struct *parent, __u64 child)
{
	struct suspect_pend p = {.child = child};
	struct exec_stamp st = {};
	proc_key_of(parent, &p.parent);
	p.stamped = stamp_of(parent, &st);
	p.seq = st.seq;
	p.why = suspect_of(parent);
#ifdef ENV_DIAL_H
	struct proc_key pk = p.parent;
	p.dial = bpf_map_lookup_elem(&trust_env_dials, &pk) != NULL;
#endif
	return bpf_map_update_elem(&suspect_pending, &child, &p, BPF_ANY);
}

// suspect_task_alloc: the task_alloc half of a fork. A process settles before its first thread, so an
// exec by another thread than the leader finds its rows. Refuses a fork it can't snapshot.
static __always_inline int suspect_task_alloc(struct task_struct *child, __u64 flags)
{
	struct task_struct *cur = (struct task_struct *)bpf_get_current_task();
	__u64 ptr = (__u64)child;
	if (is_kthread(cur)) {
		bpf_map_delete_elem(&suspect_pending, &ptr);
		return 0;
	}
	int unsettled = suspect_settle(cur);
	if (flags & CLONE_THREAD)
		return unsettled ? -EAGAIN : 0;
	return suspect_snapshot(cur, ptr) ? -EAGAIN : 0;
}

// suspect_fork: the sched_process_fork half. No snapshot: forked while task_alloc wasn't attached.
static __always_inline int suspect_fork(struct task_struct *parent, struct task_struct *child)
{
	__u64 ptr = (__u64)child;
	if (!leads(child))
		return 0;
	if (!bpf_map_lookup_elem(&suspect_pending, &ptr) && suspect_snapshot(parent, ptr))
		return -1;
	return suspect_settle(child);
}

static __always_inline void suspect_free(struct task_struct *task)
{
	__u64 ptr = (__u64)task;
	bpf_map_delete_elem(&suspect_pending, &ptr);
	if (!leads(task))
		return;
	struct proc_key k;
	proc_key_of(task, &k);
	bpf_map_delete_elem(&trust_code_suspect, &k);
#ifdef ENV_DIAL_H
	bpf_map_delete_elem(&trust_env_dials, &k);
#endif
}

#endif
