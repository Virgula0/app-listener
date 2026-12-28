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
	__u64 freed; // EXE_FREED*, 0 while the inode exists
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct inode_key);
	__type(value, struct exe_supersede);
} exe_superseded SEC(".maps");

#define EXE_FREED 1    // the inode is gone: userspace may drop the key's rows
#define EXE_FREED_SB 2 // its filesystem is unmounted: it may come back, on this device or another

// A multicall exe's key carries its applet in dev bits 32-47 (dev_t is 32 bits, so a tagged key
// never names a real file): one inode, one identity per applet (guard.bpf.c, guard_exec_applet).
// MC_TAG_NONE: an exec whose applet was not attested, which no whitelist row names.
#define MC_TAG_SHIFT 32
#define MC_TAG_MASK (0xffffULL << MC_TAG_SHIFT)
#define MC_TAG_NONE 0xffff

#include "proc_state.h"

#define EXE_SEQ_NOW 0
#define EXE_SEQ_LOST 1 // stamps that could not be recorded: a missing row proves nothing any more

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u64);
} exe_seq SEC(".maps");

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
	__u64 seq = s->seq;
	struct exec_stamp st = {};
	if (stamp_of(task, &st))
		return st.seq > seq;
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

static __always_inline void exe_stamp_lost(struct proc_key *k)
{
	bpf_map_delete_elem(&exe_stamps, k);
	__u32 lk = EXE_SEQ_LOST;
	__u64 *lost = bpf_map_lookup_elem(&exe_seq, &lk);
	if (lost)
		__sync_fetch_and_add(lost, 1);
}

// exe_stamp_exec records the current task's exec, over whatever it inherited. The increment comes
// first, so an exec after a supersede always stamps later than it; a racing increment only makes the
// stamp later (stricter). The caller has settled or dropped the process's stamp_pending row.
static __always_inline void exe_stamp_exec(void)
{
	struct proc_key pk;
	current_key(&pk);
	__u32 k = EXE_SEQ_NOW;
	__u64 *seq = bpf_map_lookup_elem(&exe_seq, &k);
	if (seq) {
		__sync_fetch_and_add(seq, 1);
		struct exec_stamp st = {};
		st.seq = *seq;
		st.tag = MC_TAG_NONE;
		if (!bpf_map_update_elem(&exe_stamps, &pk, &st, BPF_ANY))
			return;
	}
	exe_stamp_lost(&pk);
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
		cur->freed = EXE_FREED;
		return;
	}
	if (member)
		exe_note_supersede(k, EXE_FREED);
}

#define TMPFS_MAGIC 0x01021994UL
#define RAMFS_MAGIC 0x858458f6UL

// inode_gone: inode, leaving memory (inode_free_security), is no more: deleted, or on a filesystem
// that is memory only. Any other one is just leaving the cache.
static __always_inline int inode_gone(struct inode *inode)
{
	unsigned int nlink = 1;
	unsigned long magic = 0;
	struct super_block *sb = NULL;
	bpf_probe_read_kernel(&nlink, sizeof(nlink), &inode->i_nlink);
	if (nlink == 0)
		return 1;
	bpf_probe_read_kernel(&sb, sizeof(sb), &inode->i_sb);
	if (sb)
		bpf_probe_read_kernel(&magic, sizeof(magic), &sb->s_magic);
	return magic == TMPFS_MAGIC || magic == RAMFS_MAGIC;
}

// Unmount. A device number is reused by the next filesystem, whose maker may choose its inode
// numbers, and an uncached inode leaves no other trace: sb_delete, which runs before the device is
// released, supersedes every member on it.
//
// exe_subvols: a btrfs subvolume's device, which its files' keys carry -> its superblock's, the one
// sb_delete knows. Written by userspace before the rows (guard.NoteSubvolume). A stale row only
// supersedes too much, which the next re-sync undoes.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__type(value, __u64);
} exe_subvols SEC(".maps");

static __always_inline int key_on_sb(struct inode_key *k, __u64 sbdev)
{
	__u64 dev = k->dev & ~MC_TAG_MASK;
	if (dev == sbdev)
		return 1;
	__u64 *sb = bpf_map_lookup_elem(&exe_subvols, &dev);
	return sb && *sb == sbdev;
}

static __always_inline void exe_note_sb_gone(struct inode_key *member, __u64 sbdev)
{
	if (!key_on_sb(member, sbdev))
		return;
	struct inode_key k = {.dev = member->dev & ~MC_TAG_MASK, .ino = member->ino};
	struct exe_supersede *cur = bpf_map_lookup_elem(&exe_superseded, &k);
	if (!cur)
		exe_note_supersede(&k, EXE_FREED_SB);
	else if (!cur->freed)
		cur->freed = EXE_FREED; // it had no name left to come back under
}

static __always_inline __u64 super_dev(struct super_block *sb)
{
	dev_t d = 0;
	bpf_probe_read_kernel(&d, sizeof(d), &sb->s_dev);
	return d;
}

#endif
