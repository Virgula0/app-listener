// exe_supersede.h: a whitelisted binary's identity over time, shared by guard.bpf.c,
// guard_trust.bpf.c and networkguard.bpf.c. Userspace hands the guard and trust objects the same
// maps; the network guard's are its own.
//
// An exe key is (dev, ino), and both outlive the file. Once the last link goes, a process can still
// exec the image through a held fd or /proc/<pid>/exe; once the inode is freed, the filesystem hands
// its number to the next file created, by any user. A key that lost its last link is superseded: it
// keeps admitting processes that exec'd it before, and refuses every later exec, the reused number's
// included. One counter (exe_seq) orders execs against supersedes.
//
// Includer defines struct inode_key and includes inode_dev.h first.
#ifndef EXE_SUPERSEDE_H
#define EXE_SUPERSEDE_H

struct exe_supersede {
	__u64 seq;   // exe_seq when the last link went
	__u64 freed; // the inode is gone: userspace may drop the key's rows
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct inode_key);
	__type(value, struct exe_supersede);
} exe_superseded SEC(".maps");

// A multicall exe's key carries its applet in dev bits 32-47 (dev_t is 32 bits, so a tagged key
// never names a real file): one inode, one identity per applet (guard.bpf.c, guard_exec_applet).
// MC_TAG_NONE: an exec whose applet was not attested, which no whitelist row names.
#define MC_TAG_SHIFT 32
#define MC_TAG_MASK (0xffffULL << MC_TAG_SHIFT)
#define MC_TAG_NONE 0xffff

// start is the thread-group leader's start_time: a pid can be reused before task_free runs for its
// previous owner, whose row must not pass for the new process's. tag: the applet attested at the
// last exec, MC_TAG_NONE until then.
struct exec_stamp {
	__u64 seq;
	__u64 start;
	__u32 tag;
	__u32 pad;
};

// exe_stamps: tgid -> exe_seq at its last exec. Inherited on fork, rewritten on exec, cleared on
// leader exit. A tgid with no row exec'd before the guard attached.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, struct exec_stamp);
} exe_stamps SEC(".maps");

#define EXE_SEQ_NOW 0
#define EXE_SEQ_LOST 1 // stamps that could not be recorded: a missing row proves nothing any more

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u64);
} exe_seq SEC(".maps");

// trust_code_suspect: tgids running code their exe's identity doesn't vouch for. SUSPECT_PRELOAD:
// exec-mapped code trust_mmap would refuse a whitelisted binary while the exe was not TRUSTED_BINARY
// (trust_mmap judges only new mappings, so a reload whitelisting the exe would not catch it).
// SUSPECT_LAUNCH: a runtime started with env/argv that run its caller's code (trust_exec_launch).
// SUSPECT_ARGV: a whitelisted binary started with argv/env one of its rules names (trust_argv), or
// where its caller decides what root's paths hold (foreign_mounts, foreign_root).
// SUSPECT_PROFILE: a browser that locked or opened a profile outside every secret root
// (trust_profile_anchor). Kept across exec: the profile, not the image, is the caller's.
// SUSPECT_UNJUDGED: exec'd, its launch not judged clean yet (trust_bprm_committed).
// Either is refused every regular file below a secret root, any change below a code tree, its exe's
// writer and updater rights (trust_suspect), guard_ptrace_access_check's inspector grant and, by the
// guard's whitelist decision, any access below a secret (stat, readdir, xattrs).
// Inherited across fork, cleared on exec (bar SUSPECT_PROFILE) and on leader exit (guard_tainted_pids' lifecycle), all by
// the trust object. A mark that can't be recorded refuses the mapping / kills the launch.
// networkguard.bpf.c keeps its own instance with the same values and lifecycle: a marked process
// loses its exe's network whitelist.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, __u8);
} trust_code_suspect SEC(".maps");

// trust_code_suspect values; also guard_event.reason bits 8-15 (guard.bpf.c).
#define SUSPECT_PRELOAD 1
#define SUSPECT_LAUNCH 2
#define SUSPECT_ARGV 3
#define SUSPECT_BUNFIG 4 // a TRUSTED_BUNFIG image: from exec, before ./bunfig.toml's preload runs
#define SUSPECT_PROFILE 5
#define SUSPECT_UNJUDGED 6

// code_suspect: the current process's mark, NULL for none. SUSPECT_UNJUDGED counts once the exec is
// over: until then only the kernel's loader acts, mapping the image and its interpreter.
static __always_inline __u8 *code_suspect(void)
{
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	__u8 *why = bpf_map_lookup_elem(&trust_code_suspect, &tgid);
	if (!why || *why != SUSPECT_UNJUDGED)
		return why;
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	return BPF_CORE_READ_BITFIELD_PROBED(task, in_execve) ? NULL : why;
}

static __always_inline __u64 leader_start(struct task_struct *task)
{
	struct task_struct *leader = NULL;
	__u64 start = 0;
	bpf_probe_read_kernel(&leader, sizeof(leader), &task->group_leader);
	if (leader)
		bpf_probe_read_kernel(&start, sizeof(start), &leader->start_time);
	return start;
}

// exe_refused: exe is superseded and task's image was exec'd after that, or its stamp can't be
// trusted. Callers fold the result into a lookup key instead of branching on it. A supersede records
// exe_seq without incrementing, so an equal stamp is the last exec before it (bprm_committed_creds
// runs after the image's open): `>`, or a binary that deletes its own last link loses its rows.
static __noinline int exe_refused(struct task_struct *task, struct inode_key *exe)
{
	struct inode_key real = *exe;
	real.dev &= ~MC_TAG_MASK; // an applet key follows its file's supersede
	struct exe_supersede *s = bpf_map_lookup_elem(&exe_superseded, &real);
	if (!s)
		return 0;
	if (!task)
		return 1;
	__u32 tgid = 0;
	bpf_probe_read_kernel(&tgid, sizeof(tgid), &task->tgid);
	struct exec_stamp *st = bpf_map_lookup_elem(&exe_stamps, &tgid);
	if (st)
		return st->start != leader_start(task) || st->seq > s->seq;
	__u32 k = EXE_SEQ_LOST;
	__u64 *lost = bpf_map_lookup_elem(&exe_seq, &k);
	return !lost || *lost != 0;
}

static __noinline int exe_is_superseded(struct inode_key *exe)
{
	struct inode_key real = *exe;
	real.dev &= ~MC_TAG_MASK;
	return bpf_map_lookup_elem(&exe_superseded, &real) != NULL;
}

static __always_inline void exe_stamp_lost(__u32 tgid)
{
	bpf_map_delete_elem(&exe_stamps, &tgid);
	__u32 k = EXE_SEQ_LOST;
	__u64 *lost = bpf_map_lookup_elem(&exe_seq, &k);
	if (lost)
		__sync_fetch_and_add(lost, 1);
}

// exe_stamp_exec records the current task's exec. The increment comes first, so an exec after a
// supersede always stamps later than it; a racing increment only makes the stamp later (stricter).
static __always_inline void exe_stamp_exec(void)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	__u32 k = EXE_SEQ_NOW;
	__u64 *seq = bpf_map_lookup_elem(&exe_seq, &k);
	if (seq && task) {
		__sync_fetch_and_add(seq, 1);
		struct exec_stamp st = {};
		st.seq = *seq;
		st.start = leader_start(task);
		st.tag = MC_TAG_NONE;
		if (!bpf_map_update_elem(&exe_stamps, &tgid, &st, BPF_ANY))
			return;
	}
	exe_stamp_lost(tgid);
}

// exe_stamp_fork gives a new process its parent's stamp: it runs the same image. A parent row left
// by another task stamps the child as late as possible.
static __always_inline void exe_stamp_fork(struct task_struct *parent, struct task_struct *child)
{
	__u32 ptgid = 0, ctgid = 0;
	bpf_probe_read_kernel(&ptgid, sizeof(ptgid), &parent->tgid);
	bpf_probe_read_kernel(&ctgid, sizeof(ctgid), &child->tgid);
	if (ptgid == ctgid)
		return; // a thread shares its group's row
	struct exec_stamp *pst = bpf_map_lookup_elem(&exe_stamps, &ptgid);
	if (!pst) {
		bpf_map_delete_elem(&exe_stamps, &ctgid); // a reused pid's leftover
		return;
	}
	struct exec_stamp st = {};
	int same = pst->start == leader_start(parent);
	st.seq = same ? pst->seq : ~0ULL;
	st.tag = same ? pst->tag : MC_TAG_NONE;
	st.start = leader_start(child);
	if (bpf_map_update_elem(&exe_stamps, &ctgid, &st, BPF_ANY))
		exe_stamp_lost(ctgid);
}

// exe_stamp_free drops a leader's row, unless a new process already reuses its pid.
static __always_inline void exe_stamp_free(struct task_struct *task, __u32 tgid)
{
	struct exec_stamp *st = bpf_map_lookup_elem(&exe_stamps, &tgid);
	if (st && st->start == leader_start(task))
		bpf_map_delete_elem(&exe_stamps, &tgid);
}

static __always_inline __u64 exe_seq_now(void)
{
	__u32 k = EXE_SEQ_NOW;
	__u64 *seq = bpf_map_lookup_elem(&exe_seq, &k);
	return seq ? *seq : 0;
}

// exe_note_supersede marks k superseded. An existing row keeps its seq: a reused number stays
// refused from the first supersede on. Nonzero when it could not be recorded.
static __always_inline int exe_note_supersede(struct inode_key *k, __u64 freed)
{
	struct exe_supersede *cur = bpf_map_lookup_elem(&exe_superseded, k);
	if (cur) {
		cur->freed = freed;
		return 0;
	}
	struct exe_supersede v = {};
	v.seq = exe_seq_now();
	v.freed = freed;
	long err = bpf_map_update_elem(&exe_superseded, k, &v, BPF_NOEXIST);
	return err && err != -EEXIST;
}

// exe_last_link_key fills the key of a regular file about to lose its last link. Called from
// inode_unlink/inode_rename, which run after the VFS permission checks: a caller that may not
// delete the file never gets here. i_nlink is the count before the drop.
static __always_inline int exe_last_link_key(struct inode *inode, struct inode_key *k)
{
	if (!inode)
		return 0;
	umode_t mode = 0;
	unsigned int nlink = 0;
	bpf_probe_read_kernel(&mode, sizeof(mode), &inode->i_mode);
	bpf_probe_read_kernel(&nlink, sizeof(nlink), &inode->i_nlink);
	if ((mode & 00170000) != 0100000 || nlink != 1)
		return 0;
	bpf_probe_read_kernel(&k->ino, sizeof(k->ino), &inode->i_ino);
	k->dev = inode_dev((__u64)inode);
	return 1;
}

// exe_note_freed marks k's inode gone (inode_free_security, i_nlink 0). A member key that lost its
// last link unseen (a path no inode hook covers) is superseded here, before its number is reused.
static __always_inline void exe_note_freed(struct inode_key *k, int member)
{
	struct exe_supersede *cur = bpf_map_lookup_elem(&exe_superseded, k);
	if (cur) {
		cur->freed = 1;
		return;
	}
	if (member)
		exe_note_supersede(k, 1);
}

#endif
