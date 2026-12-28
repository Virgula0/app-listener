// procs_iter.h: /proc names a process by its pid in the reader's pid namespace, while proc_key
// (proc_state.h) has the kernel's tgid and start time, which userspace can't see. procs_iter reports
// both for every thread group the reader's namespace sees (guard.VisibleProcs).
#ifndef PROCS_ITER_H
#define PROCS_ITER_H

struct proc_rec {
	__u32 nspid;
	__u32 tgid;
	__u64 start; // leader start_time: tells a reused tgid from the process a pass already judged
};

// numbers[] is a flexible array: index it by hand.
static __always_inline struct upid upid_at(struct pid *p, __u32 level)
{
	struct upid up = {};
	bpf_probe_read_kernel(&up, sizeof(up), (void *)&p->numbers[0] + (__u64)level * sizeof(up));
	return up;
}

static __always_inline int procs_iter(struct bpf_iter__task *ctx)
{
	struct task_struct *task = ctx->task;
	if (!task)
		return 0;
	struct proc_rec r = {};
	__u32 tid = 0;
	bpf_probe_read_kernel(&tid, sizeof(tid), &task->pid);
	bpf_probe_read_kernel(&r.tgid, sizeof(r.tgid), &task->tgid);
	if (tid != r.tgid)
		return 0;
	// The reader's namespace is the one its own pid was allocated in: numbers[level].
	struct task_struct *me = (struct task_struct *)bpf_get_current_task();
	struct pid *mine = NULL, *theirs = NULL;
	bpf_probe_read_kernel(&mine, sizeof(mine), &me->thread_pid);
	bpf_probe_read_kernel(&theirs, sizeof(theirs), &task->thread_pid);
	if (!mine || !theirs)
		return 0;
	unsigned int lvl = 0, tlvl = 0;
	bpf_probe_read_kernel(&lvl, sizeof(lvl), &mine->level);
	bpf_probe_read_kernel(&tlvl, sizeof(tlvl), &theirs->level);
	if (lvl > 32 || tlvl < lvl) // MAX_PID_NS_LEVEL; a shallower process is outside the namespace
		return 0;
	struct upid ns = upid_at(mine, lvl), up = upid_at(theirs, lvl);
	if (!ns.ns || up.ns != ns.ns)
		return 0;
	r.nspid = up.nr;
	bpf_probe_read_kernel(&r.start, sizeof(r.start), &task->start_time);
	bpf_seq_write(ctx->meta->seq, &r, sizeof(r));
	return 0;
}

#endif
