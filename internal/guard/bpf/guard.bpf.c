#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <errno.h>
#include "inode_dev.h"
#include "verdict.h"

#define MAX_PATH 256
// VFS access-mask bits for bpf_lsm_file_permission. This kernel (7.0-hardened)
// differs from mainline: MAY_OPEN is 0x20 (not 0x40), MAY_ACCESS 0x10. Keep in sync with the target
// kernel's include/linux/fs.h.
#define MAY_EXEC   0x00000001
#define MAY_WRITE  0x00000002
#define MAY_READ   0x00000004
#define MAY_APPEND 0x00000008
#define MAY_ACCESS 0x00000010
#define MAY_OPEN   0x00000020
#define MAY_CHDIR  0x00000040
#define ATTR_MODE  0x00000001
#define ATTR_CTIME 0x00000040
#define ATTR_SIZE 0x00000008
#define ATTR_FILE 0x00002000
#define GUARD_BLOCK 1
#define GUARD_ALLOW 2
// Root-gated allow: honored only for uid 0. For the owner's own binary (the daemon), so it isn't a
// universal key any local user could execute.
#define GUARD_ALLOW_ROOT 3
#define __FMODE_EXEC 0x20 // set in file->f_flags by kernel exec opens (do_open_execat)
#define FMODE_WRITE 0x2   // file->f_mode: file is open for write (stable across kernels)
#define PROT_WRITE 0x2    // mmap prot
#define MAP_SHARED 0x1    // mmap flags
#define AF_UNIX 1
#define AF_INET 2
#define AF_INET6 10
#define AF_SMC 43
#define IPPROTO_SMC 256
#define SOL_SOCKET 1

#include "prctl_gate.h"

// guard_config[0] modes: 0/1 = blacklist/whitelist. GUARD_MODE_READONLY (2): every process may
// READ, only whitelisted binaries may modify (write, truncate, rename, unlink, chmod, mkdir, mknod,
// xattr, writable mmap). A mount over one passes (see judge_mount). For /etc/app-listener
// (world-readable daemon.conf) and lib_dirs.
#define GUARD_MODE_BLACKLIST 0
#define GUARD_MODE_WHITELIST 1
#define GUARD_MODE_READONLY 2

// guard_event.reason: GUARD_REASON_NONE = ordinary path-keyed decision. GUARD_REASON_RAW_DEVICE =
// raw block-device gate denial (is_guarded_block_device): the target is the backing device, not a
// watched path; userspace must NOT attribute it to a resource.
#define GUARD_REASON_NONE 0
#define GUARD_REASON_RAW_DEVICE 1
// Process-gate denials: no file. `path` = the OTHER task's comm, `fd` = its tgid (tainted ptrace
// target, or unwhitelisted exec tracer).
#define GUARD_REASON_PTRACE 2
#define GUARD_REASON_TRACED_EXEC 3
#define GUARD_REASON_PROC_MEM 4
// btrfs ioctl gate denial (btrfs_copy_gate): filesystem-granular like RAW_DEVICE.
#define GUARD_REASON_BTRFS_IOCTL 5
// A [port] section's port listened on at a non-loopback address: refused to its MKNOD binaries too.
#define GUARD_REASON_PORT_ADDR 6
// An SMC socket bound to a [port] section's port: refused to everyone (see guard_socket_bind).
#define GUARD_REASON_PORT_SMC 7
// A UNIX_CONFINED exe's unix connect to a socket bound outside every guarded tree, or its datagram.
#define GUARD_REASON_CONFINED 8
// A non-UNIX_AGENT exe's use of the server end of a UNIX_CONFINED exe's connection.
#define GUARD_REASON_AGENT_ONLY 9
// A core dump of a whitelisted or tainted process (guard_cred_prepare). `path`/`fd` = the task itself.
#define GUARD_REASON_COREDUMP 10
// A HELPER_CONFINED exe's connect (any family), addressed send, or send on a non-AF_UNIX socket.
#define GUARD_REASON_OFFLINE 11
// A perf event reaching a protected process's stack or registers (guard_perf_event_alloc), or the exec of
// a whitelisted image in a process one watches. `path`/`fd` = the process; none for a CPU-wide event.
#define GUARD_REASON_PERF 12
// Bits 8-15: the trust_code_suspect mark (SUSPECT_*) behind a whitelist denial, logged as PRELOADED /
// LAUNCH: an LSM chain stops at the first denial, so when the guard runs first the trust object's
// report never does. Its own byte keeps a gate's label (RAW_DEVICE, BTRFS_IOCTL) in bits 0-7.
#define GUARD_REASON_SUSPECT_SHIFT 8
#define GUARD_REASON_GATE_MASK 0xff

enum event_type {
	EVENT_OPEN,
	EVENT_READ,
	EVENT_WRITE,
	EVENT_DELETE,
	EVENT_RENAME,
	EVENT_SYMLINK,
	EVENT_HARDLINK,
	EVENT_MKDIR,
	EVENT_MMAP,
	EVENT_ATTR,
	EVENT_STAT,
	EVENT_MKNOD,
	EVENT_CONNECT,
};

struct guard_event {
	__u32 pid;
	__u32 uid;
	__u32 gid;
	__u32 type;
	__u32 fd;
	__u32 blocked;
	__u32 reason;  // GUARD_REASON_* — how userspace should attribute the event
	__u32 res_id;  // owning resource; userspace routes the event to that resource's reader
	// The acting exe's key as the decision saw it (0: no identity): /proc/<pid>/exe is gone once a
	// short-lived process exits, before userspace reads the event.
	__u64 exe_dev;
	__u64 exe_ino;
	char comm[16];
	char path[MAX_PATH];
	char dest[MAX_PATH];
	__u64 ktime;  // CLOCK_BOOTTIME, the monitor and lineage probes' clock; never a decision input
};

struct inode_key {
	__u64 dev;
	__u64 ino;
};

#include "env_dial.h" // before proc_state.h, which carries its rows across fork
#include "exe_supersede.h"

// One attached program set serves every guarded resource: each resource owns a slot in
// guard_res_config and is identified by its res_id, resolved from the accessed inode. Attaching
// per resource instead would cost one trampoline link per resource on each of the 26 attach
// points, and the kernel caps those at BPF_MAX_TRAMP_LINKS (38).
#define GUARD_MAX_RES 512

// Ancestor-walk bound: the walk only bridges the hops between a file and the nearest mapped
// ancestor; deeper coverage comes from lazy discovery at open/mkdir.
#define ANCESTOR_WALK 16

// GUARD_RES_NONE marks "no resource resolved". Decisions never run with it: helpers return 0
// (not guarded) instead, and check_and_emit_ex denies if it ever reaches them.
#define GUARD_RES_NONE 0xffffffffU

// GUARD_RES_GLOBAL is a reserved slot for the gates that are not attributable to one resource: the
// raw block-device gate (the device backs every resource on that filesystem) and a process tainted
// by resources no taint set covers. Userspace fills its whitelist with the INTERSECTION of every
// resource's, so a decision taken here is never weaker than the per-resource guards it stands in
// for: when N separate guards were attached, each vetoed independently and any veto denied.
//
// A taint set (res_config.taint_set) is a slot userspace allocates for one set of resources that
// whitelist a common binary (Steam's client: config + registry.vdf). Its whitelist is the
// intersection of only those resources', which is exactly the per-guard model: every guard whose
// content the process holds vetoes, no other. GLOBAL would also make ~/.ssh veto Steam's own
// processes inspecting each other.
#define GUARD_RES_GLOBAL 0

struct res_config {
	__u64 active;  // 0 = unused slot; an inode resolving here is stale, so deny
	__u64 mode;
	__u64 recursive;
	__u64 depth;
	__u64 root_dev;
	__u64 root_ino;
	__u64 taint_set; // nonzero: a taint-set slot (no tree; only judges tainted processes)
	__u64 chmod_drop_write; // lib_dir only: see chmod_only_drops_write
	__u64 root_sbdev;       // the watch root's superblock (sb_dev): root_in_chain's same-fs test
	__u64 move_peer;        // lib_dir only: nonzero class shared by lib_dirs with identical writers
	__u64 nested;           // a [narrow] root: inside another resource's tree
	__u64 agent_sockets;    // a UNIX_AGENT_CLIENT's connections here are served by agents only
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, GUARD_MAX_RES);
	__type(key, __u32);  // res_id
	__type(value, struct res_config);
} guard_res_config SEC(".maps");

// guard_quiet_allow: nonzero = nobody reads this resource's allowed events, so they are not
// emitted (denials always are). Its own map, not a res_config field: userspace rewrites res_config
// read-modify-write from several paths, and a racing flag write could lose a root re-anchor.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, GUARD_MAX_RES);
	__type(key, __u32);  // res_id
	__type(value, __u8);
} guard_quiet_allow SEC(".maps");

// guard_root_moved records a watch root an allowed operation released: renamed aside or replaced
// by its whitelisted app, or deleted. Userspace may then re-anchor although the old root inode may
// still exist; a root that moved only because an unguarded ancestor was swapped is never recorded
// here, so the sweep keeps refusing that. Written by path_rename/path_unlink/path_rmdir on allow,
// read by userspace only.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, GUARD_MAX_RES);
	__type(key, __u32);  // res_id
	__type(value, struct inode_key);
} guard_root_moved SEC(".maps");

// guard_root_next: the file an allowed rename put in a single-file root's place (an atomic save), the
// root too until userspace re-anchors on it. If the rename then fails both stay guarded. Not a
// res_config field, for guard_quiet_allow's reason.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, GUARD_MAX_RES);
	__type(key, __u32);  // res_id
	__type(value, struct inode_key);
} guard_root_next SEC(".maps");

// Per-resource maps are keyed by (res_id, inode): a binary whitelisted for one resource must not
// inherit that allow on another.
struct res_inode_key {
	__u32 res_id;
	__u32 _pad;
	struct inode_key ino;
};

// guard_inodes maps an in-tree inode to the resource that owns it. The value is kept to a bare
// u32: the ancestor walk copies it at every step, and a wider value multiplies the verifier state
// the two-walk hooks (path_rename, path_link) explore, which blows the 1M-insn budget.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1 << 18);
	__type(key, struct inode_key);
	__type(value, __u32);  // res_id
} guard_inodes SEC(".maps");

// guard_left_behind: files a guarded tree gave up a name of (deleted, replaced) while they had others,
// and the resource it was. What is left may be a name outside, which neither the link count nor a
// guard_inodes row (ReconcileInodes) tells any more. A single-file root always: its row goes to its
// successor, and a descriptor on the old file leaves no trace here. Written before the name goes; dropped with the inode.
// restored: put back by userspace from an earlier run, during which the number may have been reused: it
// holds only for the generation recorded. One of this run needs no such check, and not every filesystem
// keeps i_generation.
struct left_mark {
	__u32 res_id;
	__u32 gen;
	__u32 restored;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct inode_key);
	__type(value, struct left_mark);
} guard_left_behind SEC(".maps");

// guard_left_seq: counts the kernel's changes to guard_left_behind, so userspace saves it only then.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} guard_left_seq SEC(".maps");

static __noinline int left_changed(void)
{
	__u32 zero = 0;
	__u64 *seq = bpf_map_lookup_elem(&guard_left_seq, &zero);
	if (seq)
		__sync_fetch_and_add(seq, 1);
	return 0;
}

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct res_inode_key);
	__type(value, __u8);
} guard_exe_actions SEC(".maps");

// Per-binary allowed-event bitmask (bit i = enum event_type i). Whitelist mode only; a missing
// entry = all events allowed (plain guard mode never populates this map).
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct res_inode_key);
	__type(value, __u32);
} guard_exe_events SEC(".maps");

// Watch-root path -> owning res_id, for path_symlink's target check. Keyed by the path so one
// lookup per '/'-boundary of the target covers every resource; comparing the target against each
// resource's path in turn would not fit the verifier budget. Userspace stores paths without a
// trailing slash, zero-padded to MAX_PATH.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, GUARD_MAX_RES);
	__type(key, char[MAX_PATH]);
	__type(value, __u32);
} guard_path SEC(".maps");

// guard_taint_members: (taint set, member) rows, the member a resource or a smaller taint set.
// Lets mark_tainted keep a set when a process gains content the set already covers.
struct taint_member_key {
	__u32 set;
	__u32 member;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct taint_member_key);
	__type(value, __u8);
} guard_taint_members SEC(".maps");

// guard_taint_successor: old slot -> the reload replacement guarding the same path (0 = none),
// set while both slots live. Same resource, so taint_merge must not widen the pair to GLOBAL.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, GUARD_MAX_RES);
	__type(key, __u32);
	__type(value, __u32);
} guard_taint_successor SEC(".maps");

// Union of every resource's whitelist: which resource allows this binary at all, or
// GUARD_RES_GLOBAL when several do. bprm_committed_creds needs "whitelisted anywhere" to taint an
// exec'd image, and scanning all resources per exec is not affordable in-kernel. Shared with
// guard_trust.bpf.c: a trusted binary with no row isn't admitted yet (unadmitted_image).
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct inode_key);
	__type(value, __u32);  // res_id, or GUARD_RES_GLOBAL
} guard_exe_union SEC(".maps");

// guard_inspectors: exe inodes of the root-placed system binaries in [inspectors]
// (xdg-desktop-portal opens /proc/<pid>/root of every ScreenCast caller). They may inspect any
// tainted process's PTRACE_MODE_READ view (root, exe, environ, fd, maps; also its unguarded fds'
// contents via /proc/<pid>/fd and perf user-stack samples), never an ATTACH (ptrace, vm_readv, mem).
// Attaching to an inspector, or tracing its exec, needs a GLOBAL-whitelisted caller.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, struct inode_key);
	__type(value, __u8);
} guard_inspectors SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	// Shared by every resource and never pruned; a guard whose device doesn't fit fails to build.
	__uint(max_entries, 256);
	__type(key, __u64);  // filesystem device (sb->s_dev) of the guarded path
	__type(value, __u8);
} guard_fs_sbdevs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, __u8);
} guard_fs_devices SEC(".maps"); // block devices hosting guarded filesystems

// Degradation counters: observability only, never consulted by a decision.
//   [0] guard_inodes full: runtime discovery dropped an add (falls back to the ancestor walk)
//   [1] guard_tainted_pids full: a taint stamp was lost (from then on every process of a whitelisted exe is judged as tainted)
//   [2] guard_left_behind full: a delete or replacement of a file with other names was refused
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 3);
	__type(key, __u32);
	__type(value, __u64);
} guard_degrade SEC(".maps");

static __always_inline void count_degrade(__u32 slot)
{
	__u64 one = 1;
	__u64 zero = 0;
	__u64 *cell = bpf_map_lookup_elem(&guard_degrade, &slot);
	if (!cell) {
		bpf_map_update_elem(&guard_degrade, &slot, &zero, BPF_NOEXIST);
		return;
	}
	__sync_fetch_and_add(cell, one);
}

// Processes holding guarded file content in memory. Once tainted, process_vm_readv, ptrace and
// /proc/<pid>/mem against them are blocked unless the caller is whitelisted.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct proc_key);
	__type(value, __u64);  // res_id (or taint set) whose content it holds: the ptrace check
	                       // applies that slot's whitelist, as the per-resource guards did
} guard_tainted_pids SEC(".maps");

#define NAME_CHUNK 64 // a longer name is cut in a logged path
struct path_scratch {
	__u32 pos;
	char buf[MAX_PATH + NAME_CHUNK]; // room for a name read at the last masked offset
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct path_scratch);
} tmp_buf SEC(".maps"); // fill_path: a preempting event can garble a logged path, no decision

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	// 2 MiB (~3.5k events). Enforcement is synchronous, so overflow drops only telemetry, never a
	// decision. Per guard, so size matters with dozens of guards.
	__uint(max_entries, 1 << 21);
} rb SEC(".maps");

char LICENSE[] SEC("license") = "GPL";

// Multicall exes whose applets are told apart (uutils; exe_supersede.h MC_TAG_*): presence only.
// Userspace writes an inode's names before this row, and drops none of either while running.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, struct inode_key);
	__type(value, __u32);
} guard_multicall SEC(".maps");

#define MC_NAME 16 // applet name, NUL-padded; MulticallNameMax in userspace

struct mc_name_key {
	struct inode_key exe; // the multicall's real key
	char name[MC_NAME];
};

// guard_multicall_names: that build's applets, by the basename that runs each, to their tag.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 2048);
	__type(key, struct mc_name_key);
	__type(value, __u32);
} guard_multicall_names SEC(".maps");

struct mc_scratch {
	char path[MAX_PATH];
	struct mc_name_key argv0;
	struct mc_name_key execfn;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct mc_scratch);
} mc_scratch SEC(".maps");

// exe_tag_bits: what a multicall exe's key ORs into dev: the applet its process's exec attested
// (guard_exec_applet), MC_TAG_NONE if none was. 0 for every other exe, whose key stays its inode.
static __noinline __u64 exe_tag_bits(struct task_struct *task, struct inode_key *exe)
{
	if (!bpf_map_lookup_elem(&guard_multicall, exe))
		return 0;
	__u64 tag = MC_TAG_NONE;
	struct exec_stamp st = {};
	if (task && stamp_of(task, &st) && st.tag)
		tag = st.tag;
	return tag << MC_TAG_SHIFT;
}

// Read the exe file inode of the current process for anti-spoof verification.
static __always_inline int get_current_exe_inode(struct inode_key *ik)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	if (!task)
		return 0;

	struct mm_struct *mm;
	bpf_probe_read_kernel(&mm, sizeof(mm), &task->mm);
	if (!mm)
		return 0;

	struct file *exe_file;
	bpf_probe_read_kernel(&exe_file, sizeof(exe_file), &mm->exe_file);
	if (!exe_file)
		return 0;
	struct inode *exe_inode;
	bpf_probe_read_kernel(&exe_inode, sizeof(exe_inode), &exe_file->f_inode);
	if (!exe_inode)
		return 0;

	bpf_probe_read_kernel(&ik->ino, sizeof(ik->ino), &exe_inode->i_ino);
	ik->dev = inode_dev((__u64)exe_inode);
	ik->dev |= exe_tag_bits(task, ik);
	return 1;
}

// get_task_exe_inode resolves the exe identity of an ARBITRARY task (protects whitelisted victims
// in ptrace_access_check). 0 for kernel threads (no mm, no exe identity).
static __always_inline int get_task_exe_inode(struct task_struct *task, struct inode_key *ik)
{
	if (!task)
		return 0;

	struct mm_struct *mm;
	bpf_probe_read_kernel(&mm, sizeof(mm), &task->mm);
	if (!mm)
		return 0;

	struct file *exe_file;
	bpf_probe_read_kernel(&exe_file, sizeof(exe_file), &mm->exe_file);
	if (!exe_file)
		return 0;

	struct inode *exe_inode;
	bpf_probe_read_kernel(&exe_inode, sizeof(exe_inode), &exe_file->f_inode);
	if (!exe_inode)
		return 0;

	bpf_probe_read_kernel(&ik->ino, sizeof(ik->ino), &exe_inode->i_ino);
	ik->dev = inode_dev((__u64)exe_inode);
	ik->dev |= exe_tag_bits(task, ik);
	return 1;
}

// res_cfg returns the resource's config, or NULL for an unknown/retired slot (caller denies or
// treats the access as unguarded, per its own fail-closed rule).
static __always_inline struct res_config *res_cfg(__u32 res_id)
{
	// No explicit bound test: an ARRAY lookup already returns NULL past max_entries, and the extra
	// branch is paid at every inlined call site.
	struct res_config *cfg = bpf_map_lookup_elem(&guard_res_config, &res_id);
	if (!cfg || !cfg->active)
		return NULL;
	return cfg;
}

// guard_rows_left: per resource, how often an allowed operation took something out of the tree and may have
// left rows behind (rows_left). SweepInodes then runs ReconcileInodes: a row denies wherever its file is.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, GUARD_MAX_RES);
	__type(key, __u32);
	__type(value, __u64);
} guard_rows_left SEC(".maps");

// inode_key_of fills the (dev, ino) identity of an inode.
static __always_inline int inode_key_of(struct inode *inode, struct inode_key *ikey)
{
	if (!inode)
		return 0;

	bpf_probe_read_kernel(&ikey->ino, sizeof(ikey->ino), &inode->i_ino);
	ikey->dev = inode_dev((__u64)inode);
	return 1;
}

// read_inode_guard reports whether the inode is registered, filling *out_res with its owner.
static __always_inline int read_inode_guard(struct inode *inode, __u32 *out_res)
{
	struct inode_key ikey = {};
	if (!inode_key_of(inode, &ikey))
		return 0;

	__u32 *found = bpf_map_lookup_elem(&guard_inodes, &ikey);
	if (!found)
		return 0;
	*out_res = *found;
	return 1;
}

static __always_inline struct inode *dentry_inode(struct dentry *d)
{
	struct inode *i = NULL;
	if (d)
		bpf_probe_read_kernel(&i, sizeof(i), &d->d_inode);
	return i;
}

static __always_inline struct dentry *dentry_dir(struct dentry *d)
{
	struct dentry *parent = NULL;
	if (d)
		bpf_probe_read_kernel(&parent, sizeof(parent), &d->d_parent);
	return parent;
}

static __always_inline struct inode *get_inode_from_path(void *ctx_path)
{
	struct path *p = (struct path *)ctx_path;
	if (!p) return NULL;
	struct dentry *d;
	bpf_probe_read_kernel(&d, sizeof(d), &p->dentry);
	if (!d) return NULL;
	struct inode *i;
	bpf_probe_read_kernel(&i, sizeof(i), &d->d_inode);
	return i;
}

static __always_inline struct dentry *get_dentry_from_path(void *ctx_path)
{
	struct path *p = (struct path *)ctx_path;
	if (!p)
		return NULL;
	struct dentry *d;
	bpf_probe_read_kernel(&d, sizeof(d), &p->dentry);
	return d;
}

// Auto-add a newly created directory to guard_inodes per the guard's recursive setting.
static __always_inline int should_add_new_dir(__u32 res_id)
{
	struct res_config *cfg = res_cfg(res_id);
	return cfg != NULL && cfg->recursive != 0;
}

// is_readonly_mode: callers skip taint-tracking on allowed reads in GUARD_MODE_READONLY
// (world-readable content, not secrets; tainting readers would bloat guard_tainted_pids and
// over-restrict ptrace).
static __always_inline int is_readonly_mode(__u32 res_id)
{
	struct res_config *cfg = res_cfg(res_id);
	return cfg != NULL && cfg->mode == GUARD_MODE_READONLY;
}

// event_is_read_class: in GUARD_MODE_READONLY, events that leak no modification are allowed for
// everyone. OPEN and MMAP count only without write intent (FMODE_WRITE / MAP_SHARED|PROT_WRITE,
// passed as write_intent to check_and_emit_ex).
static __always_inline int event_is_read_class(__u32 type, bool write_intent)
{
	switch (type) {
	case EVENT_READ:
	case EVENT_STAT:
		return 1;
	case EVENT_OPEN:
	case EVENT_MMAP:
		return !write_intent;
	default:
		return 0;
	}
}

// Walk up from `parent` and report whether its subtree lies in the guarded region: rooted at the
// farthest inode present in guard_inodes, bounded by the depth limit (a parent exactly at the limit
// is NOT guarded, mirroring the eager scan and discover_guarded_parent). The owner is the NEAREST
// guarded ancestor's: a [narrow] subtree (a narrower whitelist inside its parent's tree) must
// judge its own unmapped files, never its parent. Protects the whole subtree
// at any depth: covers the window between hook attach and the eager scan, deep files, and a full
// inode map.
//
// Each step (advance to parent, test guard membership and watch-root reachability) is written
// inline in the loop, not as a helper: a ref-parameter helper plus per-iteration early exits kept
// the loop head from converging and blew the 1M-insn verifier budget even at 16 steps.
//
// below: parent is really the file, one step below where depth counts from.
static __always_inline int guarded_ancestor_from(struct dentry *parent, int below, __u32 *out_res, int bound)
{
	if (!parent)
		return 0;

	struct inode *parent_inode;
	bpf_probe_read_kernel(&parent_inode, sizeof(parent_inode), &parent->d_inode);
	if (!parent_inode)
		return 0;

	// Perf gate: only files on a filesystem hosting a guarded root can have a guarded ancestor.
	// guard_fs_sbdevs (superblock devices, populated unconditionally by Go, incl. anon
	// tmpfs/overlayfs/btrfs ones) lets other filesystems skip the walk with one lookup.
	struct super_block *sb;
	bpf_probe_read_kernel(&sb, sizeof(sb), &parent_inode->i_sb);
	if (sb) {
		__u64 dev = 0;
		bpf_probe_read_kernel(&dev, sizeof(dev_t), &sb->s_dev);
		if (!bpf_map_lookup_elem(&guard_fs_sbdevs, &dev))
			return 0;
	}

	// Walk up to 16 levels: the largest bound the verifier accepts for this loop body (20+ steps
	// exceed the 1M-insn budget). Deeper coverage comes from lazy discovery at mkdir/open
	// (discover_guarded_parent maps every runtime-created chain a level at a time), so this loop
	// only bridges the last hops. With a depth limit: a guarded ancestor at/beyond the limit means
	// NOT guarded (a farther one is only more distant); finding none decides the same.
	//
	// Root confinement rides along in the same pass: each guard_inodes entry carries its
	// resource's watch-root inode, and the root is itself registered, so reaching it sets `rooted`.
	// An inode number reused outside the tree has no root in its chain. A second walk to resolve
	// the resource first would exceed the verifier budget.
	struct dentry *ancestor = parent;
	__u64 farthest_steps = 0;
	__u64 farthest_ino = 0;
	__u32 found_res = GUARD_RES_NONE;
	__u32 near_res = GUARD_RES_NONE;
	__u64 near_ino = 0;
	bool found_guarded = false;

	for (int i = 0; i < bound; i++) {
		struct dentry *next;
		bpf_probe_read_kernel(&next, sizeof(next), &ancestor->d_parent);
		if (!next || next == ancestor)
			break;
		ancestor = next;

		struct inode *anc_inode;
		bpf_probe_read_kernel(&anc_inode, sizeof(anc_inode), &ancestor->d_inode);
		if (!anc_inode)
			break;
		if (anc_inode == parent_inode)
			break;

		__u32 anc_res = GUARD_RES_NONE;
		if (read_inode_guard(anc_inode, &anc_res)) {
			if (!found_guarded)
				near_res = anc_res;
			farthest_steps = i + 1 - below;
			found_guarded = true;
			found_res = anc_res;
			bpf_probe_read_kernel(&farthest_ino, sizeof(farthest_ino), &anc_inode->i_ino);
			if (anc_res == near_res)
				near_ino = farthest_ino;
		}
	}

	if (!found_guarded)
		return 0;

	// Non-recursive guards map only the root and its direct children; deeper levels are
	// deliberately unguarded. Applied after the walk: the resource isn't known before it.
	struct res_config *cfg = res_cfg(found_res);
	if (!cfg || !cfg->recursive)
		return 0;
	if (cfg->depth > 0 && farthest_steps >= cfg->depth)
		return 0;

	// Root confinement, decided once instead of per step: only the tree itself is registered, so
	// the FARTHEST guarded ancestor in a chain is necessarily the watch root. If it is not, the
	// chain is outside the tree (an inode number reused elsewhere) or the walk ran out of steps
	// before reaching the root — both fail closed to "not guarded", as tracking the root inode
	// through every iteration used to, at a fraction of the verifier state.
	if (farthest_ino != cfg->root_ino)
		return 0;

	// The nearest owner is confined the same way: its run of rows must end at its own root, or a
	// row recycled from another resource would judge this tree by that one's whitelist.
	if (near_res != found_res) {
		struct res_config *ncfg = res_cfg(near_res);
		if (!ncfg || near_ino != ncfg->root_ino)
			near_res = found_res;
	}

	if (out_res)
		*out_res = near_res;
	return 1;
}

static __always_inline int guarded_ancestor_within_limit(struct dentry *parent, __u32 *out_res, int bound)
{
	return guarded_ancestor_from(parent, 0, out_res, bound);
}

// Checks the file's own inode and its parent directory's.
#define S_IFMT  00170000
#define S_IFBLK 0060000
#define S_IFDIR 0040000
#define S_IFREG 0100000
#define S_IALLUGO 07777
#define S_IWUGO 00222

// Is the inode a block device whose dev_t matches a guarded filesystem (debugfs/dd raw reads bypass
// VFS)?
static __always_inline int is_guarded_block_device(struct inode *inode)
{
	if (!inode)
		return 0;

	umode_t mode;
	bpf_probe_read_kernel(&mode, sizeof(mode), &inode->i_mode);

	// Check if this is a block device (S_ISBLK)
	if ((mode & S_IFMT) != S_IFBLK)
		return 0;

	__u32 rdev;
	bpf_probe_read_kernel(&rdev, sizeof(rdev), &inode->i_rdev);

	__u8 *val = bpf_map_lookup_elem(&guard_fs_devices, &rdev);
	return val != NULL;
}

static __noinline int is_root_next(__u32 res, struct inode_key *k)
{
	struct inode_key *next = bpf_map_lookup_elem(&guard_root_next, &res);
	return k && next && next->ino && next->ino == k->ino && next->dev == k->dev;
}

// inode_is_watch_root: is this inode the watch root of the resource that owns it? Every root is
// registered in guard_inodes carrying its own inode number as root_ino, so the map hit decides it
// without a dentry walk (the same equality root_in_chain treats as decisive). Used by path_rename
// to deny clobbering the watch root, which the destination-parent check can't see for a
// single-file watch (its parent isn't in guard_inodes). Out of line: its key would take
// path_rename's frame past the 512-byte stack.
static __noinline int inode_is_watch_root(struct inode *inode, __u32 *out_res)
{
	if (!out_res)
		return 0;
	struct inode_key ikey = {};
	if (!inode_key_of(inode, &ikey))
		return 0;

	__u32 *val = bpf_map_lookup_elem(&guard_inodes, &ikey);
	if (!val)
		return 0;

	__u32 res = *val;
	struct res_config *cfg = res_cfg(res);
	if (!cfg)
		return 0;
	if ((cfg->root_dev != ikey.dev || cfg->root_ino != ikey.ino) && !is_root_next(res, &ikey))
		return 0;

	*out_res = res;
	return 1;
}

// taint_merge: the slot judging a process that held cur's content and gains res's. A tracer had to
// satisfy every guard whose content it holds, so the result must cover both: the covering set if
// one of them is, else GLOBAL. Out of line: only the mismatch path pays for it.
static __noinline __u32 taint_merge(__u32 cur, __u32 res)
{
	// A reload twin resolves to the OLD slot: carryTaintAcrossReload moves it on commit, and a
	// refused reload keeps it live. The replacement's slot may be retired and later reused.
	__u32 slot = cur;
	__u32 *succ = bpf_map_lookup_elem(&guard_taint_successor, &slot);
	if (succ && *succ && *succ == res)
		return cur;
	slot = res;
	succ = bpf_map_lookup_elem(&guard_taint_successor, &slot);
	if (succ && *succ && *succ == cur)
		return res;

	struct taint_member_key k = {};
	k.set = cur;
	k.member = res;
	if (bpf_map_lookup_elem(&guard_taint_members, &k))
		return cur;
	k.set = res;
	k.member = cur;
	if (bpf_map_lookup_elem(&guard_taint_members, &k))
		return res;
	return GUARD_RES_GLOBAL;
}

struct mm_struct___owner {
	struct task_struct *owner; // CONFIG_MEMCG
} __attribute__((preserve_access_index));

// mm_owner: the process task's memory belongs to: for a CLONE_VM child, the one it shares it with.
static __always_inline struct task_struct *mm_owner(struct task_struct *task)
{
	struct mm_struct___owner *mm = (void *)BPF_CORE_READ(task, mm);
	if (!mm || !bpf_core_field_exists(mm->owner))
		return NULL;
	return BPF_CORE_READ(mm, owner);
}

// taint_add merges res into k's taint. Threads and CLONE_VM children taint at once: each swap applies
// to the value it was computed from. Nonzero: not recorded.
static __noinline int taint_add(struct proc_key *k, __u32 res)
{
	__u64 first = res;
	if (!bpf_map_update_elem(&guard_tainted_pids, k, &first, BPF_NOEXIST))
		return 0;
	__u64 *cur = bpf_map_lookup_elem(&guard_tainted_pids, k);
	if (!cur) {
		count_degrade(1);
		return -1;
	}
	for (int i = 0; i < 3; i++) {
		__u32 c = *cur;
		__u32 v = c == res ? c : taint_merge(c, res);
		if (v == c || __sync_val_compare_and_swap(cur, c, v) == c)
			return 0;
	}
	*cur = GUARD_RES_GLOBAL; // covers whatever the others wrote
	return 0;
}

// pend_taint: the taint a fork snapshot gives. Another thread may have read a secret between the
// snapshot and the copy of the memory, so the parent's row counts too; a parent gone, or running
// another image, can't tell any more: GLOBAL.
static __noinline __u32 pend_taint(struct stamp_pend *p)
{
	__u32 res = p->taint ? p->taint - 1 : GUARD_RES_NONE;
	struct proc_key pk = p->parent;
	__u64 *cur = bpf_map_lookup_elem(&guard_tainted_pids, &pk);
	if (cur) {
		__u32 c = *cur;
		return res == GUARD_RES_NONE || res == c ? c : taint_merge(res, c);
	}
	if (res != GUARD_RES_NONE || !p->stamped)
		return res;
	struct exec_stamp *st = bpf_map_lookup_elem(&exe_stamps, &pk);
	return st && st->seq == p->seq ? GUARD_RES_NONE : GUARD_RES_GLOBAL;
}

static __noinline __u32 group_taint(struct task_struct *task)
{
	__u64 ptr = (__u64)task_leader(task);
	struct stamp_pend *p = bpf_map_lookup_elem(&stamp_pending, &ptr);
	if (p) {
		__u32 res = pend_taint(p);
		barrier();
		if (res != GUARD_RES_NONE && p->child == ptr)
			return res;
	}
	struct proc_key k;
	proc_key_of(task, &k);
	__u64 *val = bpf_map_lookup_elem(&guard_tainted_pids, &k);
	return val ? *val : GUARD_RES_NONE;
}

// taint_of: the slot judging access to task's memory, GUARD_RES_NONE when it holds nothing guarded.
// What a CLONE_VM child or its creator reads lies in both's memory.
static __noinline __u32 taint_of(struct task_struct *task)
{
	__u32 res = group_taint(task);
	if (res != GUARD_RES_NONE)
		return res;
	struct task_struct *owner = mm_owner(task);
	return owner ? group_taint(owner) : GUARD_RES_NONE;
}

// proc_settle turns task's fork snapshot, if any, into rows. Nonzero: not recorded, it stays.
static __noinline int proc_settle(struct task_struct *task)
{
	__u64 ptr = (__u64)task_leader(task);
	struct stamp_pend *p = bpf_map_lookup_elem(&stamp_pending, &ptr);
	if (!p)
		return 0;
	struct proc_key k;
	proc_key_of(task, &k);
	__u32 res = pend_taint(p);
	if (stamp_settle_row(p, &k) || (res != GUARD_RES_NONE && taint_add(&k, res)))
		return -1;
	bpf_map_delete_elem(&stamp_pending, &ptr);
	return 0;
}

// Mark the current process tainted (it holds guarded content in memory): non-whitelisted
// ptrace/process_vm_readv against it is blocked, judged by the whitelist of the resource (or taint
// set) the content came from. Also the owner of the memory it runs in, if another process.
static __noinline int mark_tainted(__u32 res_id)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct proc_key k;
	proc_key_of(task, &k);
	taint_add(&k, res_id);
	struct task_struct *owner = mm_owner(task);
	if (owner && (__u64)task_leader(owner) != (__u64)task_leader(task)) {
		proc_key_of(owner, &k);
		taint_add(&k, res_id);
	}
	return 0;
}

// Add an inode to guard_inodes (runtime discovery from inode_mkdir/path_rename), inheriting the
// resource and watch root of the guarded parent that led here.
static __always_inline void add_inode_to_guard(struct inode *inode, __u32 res_id)
{
	struct inode_key ikey = {};
	if (!inode_key_of(inode, &ikey))
		return;

	if (bpf_map_update_elem(&guard_inodes, &ikey, &res_id, BPF_ANY))
		count_degrade(0);
}

// note_root_moved records a watch root among src and victim in guard_root_moved. Called only on an
// allowed rename (the moved inode and the displaced victim) or an allowed final unlink/rmdir. Out of
// line: one small body after the decision.
static __noinline int note_root_moved(struct inode *src, struct inode *victim)
{
	for (int i = 0; i < 2; i++) {
		struct inode *in = i ? victim : src;
		__u32 res = GUARD_RES_NONE;
		struct inode_key ikey = {};
		if (!in || !inode_is_watch_root(in, &res) || !inode_key_of(in, &ikey))
			continue;
		// Userspace matches it against the root it anchored: a successor's own move must not replace that.
		struct res_config *cfg = res_cfg(res);
		if (cfg && cfg->root_ino == ikey.ino && cfg->root_dev == ikey.dev)
			bpf_map_update_elem(&guard_root_moved, &res, &ikey, BPF_ANY);
	}
	return 0;
}

// succeed_root: an allowed rename puts next in root's place. A regular file is guarded from now on
// (guard_root_next). 1 = root is one.
static __noinline int succeed_root(struct inode *root, struct inode *next)
{
	__u32 res = GUARD_RES_NONE;
	struct inode_key ikey = {};
	if (!root || !next || !inode_is_watch_root(root, &res) || !inode_key_of(next, &ikey) ||
	    (BPF_CORE_READ(next, i_mode) & S_IFMT) != S_IFREG)
		return 0;
	bpf_map_update_elem(&guard_root_next, &res, &ikey, BPF_ANY);
	if (bpf_map_update_elem(&guard_inodes, &ikey, &res, BPF_ANY))
		count_degrade(0);
	return 1;
}

// rename_allowed: what an allowed rename does to the watch roots among its two inodes. One call, so the
// hook, whose frame is at the stack limit, keeps nothing live across it.
// evict: inode leaves its resource for a peer's, and its row with it.
// again: the inode hook, which an exchange runs in both directions with no flag. Only a file with no row
// is new there: the other direction would put the displaced root back.
static __noinline int rename_allowed(struct inode *inode, struct inode *victim, bool exchange, bool evict,
				     bool again)
{
	__u32 row = GUARD_RES_NONE;
	note_root_moved(inode, victim);
	// Never both ways: the first makes inode a root, and the second would hand that back to victim.
	if ((again && read_inode_guard(inode, &row)) || !succeed_root(victim, inode)) {
		if (exchange)
			succeed_root(inode, victim);
	}
	struct inode_key ikey = {};
	if (evict && inode_key_of(inode, &ikey))
		bpf_map_delete_elem(&guard_inodes, &ikey);
	return 0;
}

// guard_moved_in gives what is moved into res a row: a directory so its new location is guarded, a
// file for guarded_by_other_name.
static __noinline int guard_moved_in(struct inode *inode, __u32 res)
{
	if (!inode)
		return 0;
	umode_t type = BPF_CORE_READ(inode, i_mode) & S_IFMT;
	if (type == S_IFREG || (type == S_IFDIR && should_add_new_dir(res)))
		add_inode_to_guard(inode, res);
	return 0;
}

// pid_named returns the pid a "mem" dentry's directory names, else 0. The name is a tgid only for
// /proc/<pid>/mem in the init pid namespace: proc_mem_gate judges the process too.
static __always_inline __u32 pid_named(struct dentry *dentry)
{
	// Check parent dentry (the PID directory)
	struct dentry *parent;
	bpf_probe_read_kernel(&parent, sizeof(parent), &dentry->d_parent);
	if (!parent || parent == dentry)
		return 0;

	const unsigned char *pname_ptr;
	bpf_probe_read_kernel(&pname_ptr, sizeof(pname_ptr), &parent->d_name.name);
	if (!pname_ptr)
		return 0;

	char pname[16];
	if (bpf_probe_read_kernel_str(pname, sizeof(pname), pname_ptr) <= 0)
		return 0;

	// Parse parent name as a numeric PID
	__u32 pid = 0;
	for (int i = 0; i < 12; i++) {
		char c = pname[i];
		if (c >= '0' && c <= '9') {
			pid = pid * 10 + (c - '0');
		} else if (c == '\0') {
			break;
		} else {
			return 0;  // not a numeric directory
		}
	}
	return pid;
}

// ptrace_may_access() mode bits (include/linux/ptrace.h).
#define PTRACE_MODE_READ 0x01
#define PTRACE_MODE_ATTACH 0x02
#define PTRACE_MODE_NOAUDIT 0x04

// emit_process_denial reports a process-gate denial (formerly a silent -EPERM, undiagnosable for
// e.g. browser engines or Wine). `other` is the other task if at hand, else other_tgid names it.
// A NOAUDIT probe (ps/pgrep reading /proc/<pid>/stat) is denied but not reported, as the kernel
// itself does not audit it.
static __always_inline int emit_process_denial(__u32 reason, __u32 type, struct task_struct *other, __u32 other_tgid, __u32 mode, __u32 res_id)
{
	if (mode & PTRACE_MODE_NOAUDIT)
		return -EPERM;
	// The caller's, never the target's; report only.
	struct inode_key exe = {};
	get_current_exe_inode(&exe);
	struct guard_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (e) {
		e->pid = bpf_get_current_pid_tgid() >> 32;
		e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
		e->gid = (bpf_get_current_uid_gid() >> 32) & 0xFFFFFFFF;
		e->type = type;
		e->blocked = 1;
		e->reason = reason;
		e->res_id = res_id;
		e->exe_dev = exe.dev;
		e->exe_ino = exe.ino;
		e->ktime = bpf_ktime_get_boot_ns();
		bpf_get_current_comm(e->comm, sizeof(e->comm));
		e->path[0] = '\0';
		if (other) {
			bpf_probe_read_kernel(&other_tgid, sizeof(other_tgid), &other->tgid);
			bpf_probe_read_kernel_str(e->path, 16, &other->comm);
		}
		e->fd = other_tgid;
		// dest = access mode: ATTACH reaches memory (ptrace, process_vm_readv, /proc/<pid>/mem);
		// READ only metadata (environ, fd, maps).
		if (mode & PTRACE_MODE_ATTACH) {
			e->dest[0] = 'A'; e->dest[1] = 'T'; e->dest[2] = 'T';
			e->dest[3] = 'A'; e->dest[4] = 'C'; e->dest[5] = 'H'; e->dest[6] = '\0';
		} else if (mode & PTRACE_MODE_READ) {
			e->dest[0] = 'R'; e->dest[1] = 'E'; e->dest[2] = 'A';
			e->dest[3] = 'D'; e->dest[4] = '\0';
		} else {
			e->dest[0] = '\0';
		}
		bpf_ringbuf_submit(e, 0);
	}
	return -EPERM;
}


// /proc/<pid>/fd/<n>: opening it goes through file_open with the real file's dentry, so
// is_guarded_access already catches it; only /proc/<pid>/mem needs an explicit check (proc_mem_gate).

// is_sb_root: d is its filesystem's root. Any other dentry without a parent is disconnected: opened by
// handle (open_by_handle_at) while no path to it was cached, so where it lies can't be told.
static __noinline int is_sb_root(struct dentry *d)
{
	return !d || BPF_CORE_READ(d, d_sb, s_root) == d;
}

// True when the accessed file's dentry chain (own inode included) reaches the watch root
// (guard_config[3..4]). A map entry only guards an access when the chain is rooted: a stale entry
// whose inode number was reused elsewhere (ext4) has no root in its chain and must not deny.
//
// Fails closed in every ambiguous case (root not configured; bound exhausted before the fs root; a
// disconnected dentry): the access is treated as rooted.
//
// The superblock is read once from the file; the watch root's chain shares it, so a file on another
// superblock can't have the root in its chain and the check is skipped. Per-ancestor probes are
// inode-number only (probing every ancestor's superblock blew the verifier budget). Superblock, not
// key device: a btrfs subvolume nested in the tree has its own key device but the root's chain.
static __noinline int root_in_chain(struct dentry *dentry, struct inode *file_inode, int bound,
					 __u32 res_id)
{
	struct res_config *cfg = res_cfg(res_id);
	if (!cfg)
		return 0;  // retired/unknown resource: the entry is stale, so it must not deny

	__u64 want_dev = cfg->root_dev;
	__u64 want_ino = cfg->root_ino;
	if (!want_ino || !cfg->root_sbdev)
		return 1;  // root not yet recorded (pre-populate window): fail closed

	bool on_dev = false;
	struct inode_key own = {};
	if (inode_key_of(file_inode, &own)) {
		on_dev = sb_dev(file_inode) == cfg->root_sbdev;
		if (on_dev && ((own.ino == want_ino && own.dev == want_dev) || is_root_next(res_id, &own)))
			return 1;
	}
	// A chain from a file on a different superblock can never contain the watch root.
	if (file_inode && !on_dev)
		return 0;
	if (!dentry)
		return 0;

	// Walk up the chain (the file's own inode was checked above). All ancestors share the file's
	// superblock, so only inodes are probed. Bound per hook: 32 for single-walk hooks (matching
	// file_open), 16 for the verifier-tight two-walk hooks (unlink, link, rename); both exceed real
	// path depth (deepest seen ~12). If exhausted, the final ancestor's parent is probed for the fs
	// root, so a chain exactly at the bound still resolves; only deeper chains fail closed.
	struct dentry *ancestor = dentry;
	for (int i = 0; i < bound; i++) {
		struct dentry *next;
		bpf_probe_read_kernel(&next, sizeof(next), &ancestor->d_parent);
		if (!next || next == ancestor)
			return !is_sb_root(ancestor);  // filesystem root reached, root inode not seen
		ancestor = next;

		struct inode *anc_inode;
		bpf_probe_read_kernel(&anc_inode, sizeof(anc_inode), &ancestor->d_inode);
		if (!anc_inode)
			return 0;
		if (anc_inode == file_inode)
			return 0;

		__u64 anc_ino = 0;
		bpf_probe_read_kernel(&anc_ino, sizeof(anc_ino), &anc_inode->i_ino);
		if (anc_ino == want_ino)
			return 1;
	}

	// A chain exactly `bound` deep lands on the fs root at the last iteration; recognizing it
	// (parent NULL/itself) needs one more hop, done here. Such a root ends the walk without the
	// watch root: not rooted.
	struct dentry *final_next;
	bpf_probe_read_kernel(&final_next, sizeof(final_next), &ancestor->d_parent);
	if (!final_next || final_next == ancestor)
		return !is_sb_root(ancestor);

	// Bound exhausted without reaching the filesystem root: fail closed.
	return 1;
}

// Shared gate for direct map-hit denies in path_*/inode_* hooks: an entry only denies when the
// chain reaches the watch root (same stale-entry containment as is_guarded_access, for inode
// numbers reused outside the tree).
static __always_inline int guarded_map_hit(struct dentry *dentry, struct inode *inode, int bound,
					   __u32 *out_res)
{
	__u32 res = GUARD_RES_NONE;
	if (!dentry || !read_inode_guard(inode, &res))
		return 0;
	if (!root_in_chain(dentry, inode, bound, res))
		return 0;
	if (out_res)
		*out_res = res;
	return 1;
}

// sb_unguarded: inode's superblock is known and hosts no guarded root (guard_fs_sbdevs).
static __always_inline bool sb_unguarded(struct inode *inode)
{
	struct super_block *sb = NULL;
	if (!inode)
		return false;
	bpf_probe_read_kernel(&sb, sizeof(sb), &inode->i_sb);
	if (!sb)
		return false;
	__u64 dev = 0;
	bpf_probe_read_kernel(&dev, sizeof(dev_t), &sb->s_dev);
	return !bpf_map_lookup_elem(&guard_fs_sbdevs, &dev);
}

// off_guarded_fs is a fast "not guarded" (pipes, sockets, tmpfs...) for hooks whose only decision
// is is_guarded_access, which answers 0 there anyway: root_in_chain judges file_inode's superblock,
// the ancestor walk the dentry's. Both must be unguarded: an overlayfs backing file's f_inode and
// f_path differ. Sound because every root superblock is in guard_fs_sbdevs before its resource
// owns any guard_inodes row (populateMaps, fail-closed) and is never removed.
static __always_inline bool off_guarded_fs(struct dentry *dentry, struct inode *file_inode)
{
	if (!dentry || !sb_unguarded(file_inode))
		return false;
	struct inode *d_inode = NULL;
	bpf_probe_read_kernel(&d_inode, sizeof(d_inode), &dentry->d_inode);
	return d_inode == file_inode || sb_unguarded(d_inode);
}

// disconnected_file: a non-directory with no parent (is_sb_root) on a filesystem hosting a guarded root.
// It has no row, so it may be a file made below a root since the last sweep: only what every guard
// admits may use it. Kernel threads pass: an NFS server serves by handle, and only what root exports.
static __noinline int disconnected_file(struct dentry *dentry, struct inode *inode)
{
	umode_t mode = 0;
	if (!inode || sb_unguarded(inode) || is_sb_root(dentry) || is_kthread((struct task_struct *)bpf_get_current_task()))
		return 0;
	bpf_probe_read_kernel(&mode, sizeof(mode), &inode->i_mode);
	return (mode & S_IFMT) != S_IFDIR;
}

static __always_inline bool regular_file(struct inode *inode)
{
	return inode && (BPF_CORE_READ(inode, i_mode) & S_IFMT) == S_IFREG;
}

// named_elsewhere: a regular file may be reached through more than the one name at hand: a hard link, or a
// descriptor on a name removed since (O_PATH, or opened before the guard), which leaves i_nlink at 1 and
// its dentry an alias of the inode. An alias being unlinked from the list as we read it changes the head.
static __noinline int named_elsewhere(struct inode *inode)
{
	if (!regular_file(inode))
		return 0;
	if (BPF_CORE_READ(inode, i_nlink) > 1)
		return 1;
	struct hlist_node *first = BPF_CORE_READ(inode, i_dentry.first);
	return first && (BPF_CORE_READ(first, next) || BPF_CORE_READ(inode, i_dentry.first) != first);
}

// guarded_by_other_name: the file is in a guarded tree under another of its names, or was until that one
// went (guard_left_behind). No link out of a tree is admitted while its guard runs, but one made before
// (or before the file was moved in) stays. Its row alone tells: neither i_nlink nor a hashed dentry does,
// for a descriptor on an outside name removed since, or being removed now. So a row must go when its file
// leaves the tree (settle_moved, guard_inode_free, ReconcileInodes).
static __noinline int guarded_by_other_name(struct inode *inode, __u32 *out_res)
{
	struct inode_key ikey = {};
	if (!out_res || !regular_file(inode) || !inode_key_of(inode, &ikey))
		return 0;
	__u32 res = GUARD_RES_NONE;
	struct left_mark *mark = bpf_map_lookup_elem(&guard_left_behind, &ikey);
	if (mark && (!mark->restored || mark->gen == BPF_CORE_READ(inode, i_generation)))
		res = mark->res_id;
	else if (!read_inode_guard(inode, &res))
		return 0;
	if (!res_cfg(res))
		return 0;
	*out_res = res;
	return 1;
}

// note_named gives a file opened inside res a row of its own when it is reachable otherwise, for
// guarded_by_other_name: one that came in with a directory has none before the next sweep.
static __noinline int note_named(struct inode *inode, __u32 res)
{
	struct inode_key ikey = {};
	if (res != GUARD_RES_GLOBAL && named_elsewhere(inode) && inode_key_of(inode, &ikey) &&
	    bpf_map_update_elem(&guard_inodes, &ikey, &res, BPF_NOEXIST) == -E2BIG)
		count_degrade(0);
	return 0;
}

// guarded_past_rows judges a name neither the file's nor its parent's row settles (runtime-created dir, file
// deeper than the eager scan, map filled mid-scan, stale row): inside the guarded region = guarded, which
// guarded_ancestor_from confines to the root itself. The name used decides before another one does: each
// may lie in a resource of its own. Out of line for file_open's and file_permission's frames.
static __noinline int guarded_past_rows(struct dentry *dentry, struct inode *file_inode, __u32 *out_res)
{
	if (!dentry || !out_res)
		return 0;
	return guarded_ancestor_from(dentry, 1, out_res, ANCESTOR_WALK + 1) ||
	       guarded_by_other_name(file_inode, out_res);
}

static __always_inline int is_guarded_access(struct dentry *dentry, struct inode *file_inode,
					     __u32 *out_res)
{
	// The file's own entry, else its direct parent's. Both are confined by ONE root_in_chain
	// expansion below: inlining that 32-step walk twice (once per branch) is what pushes the
	// two-walk hooks past the verifier's 1M-insn budget.
	__u32 res = GUARD_RES_NONE;
	bool hit = read_inode_guard(file_inode, &res);
	struct dentry *parent = dentry_dir(dentry);

	if (!hit) {
		if (!parent)
			return 0;
		if (parent == dentry) {
			if (!disconnected_file(dentry, file_inode))
				return 0;
			if (out_res)
				*out_res = GUARD_RES_GLOBAL;
			return 1;
		}
		struct inode *parent_inode = dentry_inode(parent);
		hit = parent_inode && parent_inode != file_inode && read_inode_guard(parent_inode, &res);
	}

	// A stale entry (an inode number reused, or a file moved here from another resource) must not
	// decide: confine to the watch root.
	if (hit && root_in_chain(dentry, file_inode, 32, res)) {
		if (out_res)
			*out_res = res;
		return 1;
	}
	return guarded_past_rows(dentry, file_inode, out_res);
}

// fill_path writes dentry's path from its filesystem's root to out, for the event only: no decision reads
// it. The write offset lives in the scratch map: a tracked scalar would fork the verifier at every
// step (E2BIG on 6.1).
static void fill_path(struct dentry *dentry, char *out)
{
	out[0] = '\0';
	__u32 key = 0;
	struct path_scratch *s = bpf_map_lookup_elem(&tmp_buf, &key);
	if (!s || !dentry)
		return;
	s->pos = MAX_PATH - 1;
	s->buf[MAX_PATH - 1] = '\0';

	for (int i = 0; i < 32; i++) {
		struct dentry *parent = dentry_dir(dentry);
		if (!parent || parent == dentry)
			break;
		const unsigned char *name = NULL;
		bpf_probe_read_kernel(&name, sizeof(name), &dentry->d_name.name);
		if (!name)
			break;

		// In place: a copy through the stack takes path_rename's chain (hook, decision, fill_path) to
		// the 512-byte limit, and its byte loop is walked again at every call site.
		__u32 len = 0;
		bpf_probe_read_kernel(&len, sizeof(len), &dentry->d_name.len);
		if (len > NAME_CHUNK - 1)
			len = NAME_CHUNK - 1;
		__u32 pos = s->pos;
		if (!len || pos < len)
			break;
		pos -= len;
		s->pos = pos;
		if (bpf_probe_read_kernel(s->buf + (pos & (MAX_PATH - 1)), len & (NAME_CHUNK - 1), name) || !pos)
			break;
		pos--;
		s->buf[pos & (MAX_PATH - 1)] = '/';
		s->pos = pos;
		dentry = parent;
	}
	bpf_probe_read_kernel_str(out, MAX_PATH, s->buf + (s->pos & (MAX_PATH - 1)));
}

// is_allow_action: GUARD_ALLOW always allows; GUARD_ALLOW_ROOT only for uid 0 (the guard owner).
// NULL denies in whitelist mode.
static __always_inline int is_allow_action(const __u8 *action)
{
	if (!action)
		return 0;
	if (*action == GUARD_ALLOW)
		return 1;
	if (*action == GUARD_ALLOW_ROOT)
		return (bpf_get_current_uid_gid() & 0xffffffff) == 0;
	return 0;
}

// guard_unix_roles: exe inodes (userspace's ConnectConfinedNames and AgentNames, held open so the
// number is never reused). A UNIX_CONFINED exe (ssh-add hands the key it read to whatever agent
// SSH_AUTH_SOCK names) may unix-connect only to a socket bound inside a guarded tree, and only a
// UNIX_AGENT exe may use the server end: a whitelisted binder (systemd binding a user's socket
// unit) is no agent, nor whatever it hands the connection to. A UNIX_AGENT_CLIENT exe (ssh hands
// a key it loads to the agent it names, AddKeysToAgent) gets the latter only for sockets in an
// agent_sockets resource: its other sockets (ControlMaster, X11) are served by anyone. A
// HELPER_CONFINED exe (Discord's crash handler, which reads every report in whatever --database it
// is given) connects no socket, sends only on the unix channels it inherited, and moves or links no
// guarded file out of every guarded tree: its
// tree's content can't leave it, wherever the database it was pointed at leads (a relative
// symlink, a swapped unguarded ancestor).
#define UNIX_CONFINED 1
#define UNIX_AGENT 2
#define UNIX_AGENT_CLIENT 4
#define HELPER_CONFINED 8
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, struct inode_key);
	__type(value, __u8);
} guard_unix_roles SEC(".maps");

// emit_args bundles what a decision needs. BPF passes at most 5 arguments in registers, and this
// carries ten — but more importantly it lets check_and_emit_args be ONE shared body instead of an
// inline expansion per call site. path_rename alone has five, and each expansion re-explores the
// whole decision for the verifier.
struct emit_args {
	struct dentry *dentry;
	struct dentry *dest_dentry;
	const char *dest_str;
	// u16: with move_out the struct would grow by 8 bytes, path_rename's frame past the 512 cap.
	__u16 type;
	__u16 reason;
	__u32 res_id;
	bool dest_is_user;
	bool is_exec_open;
	bool quiet_allow;
	bool write_intent;
	bool move_out; // a rename/link of a guarded file to outside every guarded tree
};

// exec_target_allowed: the file being exec'd is itself whitelisted in res_id; ik then names it. res_id is
// passed: ik's may hold the launcher's refusal. Out of line for its key, see read_path.
static __noinline int exec_target_allowed(struct dentry *dentry, __u32 res_id, struct res_inode_key *ik)
{
	struct inode *target = dentry_inode(dentry);
	if (!target || !ik)
		return 0;
	struct res_inode_key target_ik = {};
	bpf_probe_read_kernel(&target_ik.ino.ino, sizeof(target_ik.ino.ino), &target->i_ino);
	target_ik.ino.dev = inode_dev((__u64)target);
	// This exec runs now, after any supersede of its image.
	target_ik.res_id = res_id | (0U - (__u32)exe_is_superseded(&target_ik.ino));
	if (!is_allow_action(bpf_map_lookup_elem(&guard_exe_actions, &target_ik)))
		return 0;
	*ik = target_ik;
	return 1;
}

static __noinline int check_and_emit_args(struct emit_args *a)
{
	if (!a)
		return -EPERM;
	__u32 type = a->type;
	struct dentry *dentry = a->dentry;
	const char *dest_str = a->dest_str;
	bool dest_is_user = a->dest_is_user;
	struct dentry *dest_dentry = a->dest_dentry;
	bool is_exec_open = a->is_exec_open;
	bool quiet_allow = a->quiet_allow;
	bool write_intent = a->write_intent;
	__u32 reason = a->reason;
	__u32 res_id = a->res_id;

	// An unresolved or retired resource must never reach a policy decision: deny.
	struct res_config *cfg = res_cfg(res_id);
	if (!cfg)
		return -EPERM;

	// Save mode value early to avoid verifier pointer-tracking concerns
	__u64 mode_val = cfg->mode;

	// Kernel threads (no userspace mm) act for user processes (io_uring workers, SQPOLL) and have
	// no exe inode: block unconditionally.
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct mm_struct *current_mm = NULL;
	if (task)
		bpf_probe_read_kernel(&current_mm, sizeof(current_mm), &task->mm);

	int is_blocked;
	struct res_inode_key exe_ik = {};
	if (!current_mm) {
		is_blocked = 1;
	} else {
		exe_ik.res_id = res_id;
		__u8 *action = NULL;
		if (get_current_exe_inode(&exe_ik.ino)) {
			// A refused superseded image misses the lookup through an impossible res_id: a branch
			// here would add a path at every call site of this body.
			exe_ik.res_id = res_id | (0U - (__u32)exe_refused(task, &exe_ik.ino));
			action = bpf_map_lookup_elem(&guard_exe_actions, &exe_ik);
		}

		if (mode_val == GUARD_MODE_BLACKLIST) {
			is_blocked = action != NULL && *action == GUARD_BLOCK;
		} else if (mode_val == GUARD_MODE_READONLY) {
			// Read-only guard: every process may read (allow not logged: a config file is read
			// constantly); modifying ops are gated on the whitelist as in whitelist mode.
			if (event_is_read_class(type, write_intent)) {
				is_blocked = 0;
				quiet_allow = true;
			} else {
				is_blocked = !is_allow_action(action);
			}
		} else {
			is_blocked = !is_allow_action(action);
			// A code-suspect tgid runs code its whitelisted exe doesn't vouch for: nothing below a
			// secret, metadata included (the trust object refuses only its regular-file opens).
			// The uid-0 self entry is not judged. An exec-open below still goes to its target.
			if (!is_blocked && action && *action == GUARD_ALLOW) {
				__u32 why = code_suspect();
				if (why) {
					is_blocked = 1;
					reason |= why << GUARD_REASON_SUSPECT_SHIFT;
				}
			}

			// Exec-open attribution (whitelist mode only): executing a binary is an OPEN performed
			// by the *launcher* (a shell wrapper runs via /bin/sh, whose exe inode isn't
			// whitelisted), so attribute exec-opens to the *target* and allowlist that. The exec fd
			// is never exposed to the caller (execve destroys its address space) and afterwards the
			// process IS the target, so later accesses are checked normally. Blacklist mode keeps
			// caller attribution.
			//
			// Two discriminators cover the exec chain, both attributed by the *accessed file's*
			// inode (only a whitelisted file passes):
			//   - the target's own open carries __FMODE_EXEC in f_flags (task->in_execve is set
			//     only later, in bprm_execve);
			//   - the kernel's load-time accesses (prepare_binprm kernel_read, binfmt mmap, in-tree
			//     interpreter opens) run with task->in_execve set.
			if (is_blocked &&
			    ((type == EVENT_OPEN && is_exec_open) ||
			     BPF_CORE_READ_BITFIELD_PROBED(task, in_execve))) {
				if (exec_target_allowed(dentry, res_id, &exe_ik)) {
					is_blocked = 0;
					reason &= GUARD_REASON_GATE_MASK;
				}
			}

			// Per-binary event mask: only listed event types are permitted; no mask entry = all
			// events.
			if (!is_blocked) {
				__u32 *mask = bpf_map_lookup_elem(&guard_exe_events, &exe_ik);
				if (mask && type < 32 && !(*mask & (1U << type)))
					is_blocked = 1;
			}
			if (!is_blocked && a->move_out) {
				__u8 *role = bpf_map_lookup_elem(&guard_unix_roles, &exe_ik.ino);
				if (role && (*role & HELPER_CONFINED))
					is_blocked = 1;
			}
		}
	}

	// quiet_allow: allowed accesses aren't reported (read-only guards: a config file is read
	// constantly). Denials are always reported.
	if (!is_blocked && quiet_allow)
		return 0;
	if (!is_blocked) {
		__u8 *quiet = bpf_map_lookup_elem(&guard_quiet_allow, &res_id);
		if (quiet && *quiet)
			return 0;
	}

	struct guard_event *e;
	e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (e) {
		e->pid = bpf_get_current_pid_tgid() >> 32;
		e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
		e->gid = (bpf_get_current_uid_gid() >> 32) & 0xFFFFFFFF;
		e->type = type;
		e->fd = 0;
		e->blocked = is_blocked ? 1 : 0;
		e->reason = reason;
		e->res_id = res_id;
		e->exe_dev = exe_ik.ino.dev;
		e->exe_ino = exe_ik.ino.ino;
		e->ktime = bpf_ktime_get_boot_ns();
		bpf_get_current_comm(e->comm, sizeof(e->comm));

		fill_path(dentry, e->path);

		if (dest_str) {
			if (dest_is_user)
				bpf_probe_read_user_str(e->dest, sizeof(e->dest), dest_str);
			else
				bpf_probe_read_kernel_str(e->dest, sizeof(e->dest), dest_str);
		} else if (dest_dentry) {
			fill_path(dest_dentry, e->dest);
		} else {
			e->dest[0] = '\0';
		}

		bpf_ringbuf_submit(e, 0);
	}

	return deny_if(is_blocked);
}

// check_and_emit_ex keeps the original argument list at the call sites and packs it for the shared
// body. The raw block-device gate passes GUARD_REASON_RAW_DEVICE; every other site uses
// check_and_emit, which defaults reason and write_intent.
// emit_with fills the hook's single args slot and calls the shared body. Inlined, so it is not
// bound by BPF's five-register argument limit; only check_and_emit_args is a real call.
static __always_inline int emit_with(struct emit_args *a, __u32 type, struct dentry *dentry,
				     const char *dest_str, bool dest_is_user,
				     struct dentry *dest_dentry, bool is_exec_open,
				     bool quiet_allow, bool write_intent, __u32 reason,
				     __u32 res_id)
{
	a->type = type;
	a->dentry = dentry;
	a->dest_str = dest_str;
	a->dest_is_user = dest_is_user;
	a->dest_dentry = dest_dentry;
	a->is_exec_open = is_exec_open;
	a->quiet_allow = quiet_allow;
	a->write_intent = write_intent;
	a->reason = reason;
	a->res_id = res_id;
	return check_and_emit_args(a);
}

// Every hook that decides declares one `struct emit_args ea`: a compound literal per call site
// costs the caller's frame ~35 bytes each, and path_rename has five — enough to blow the 512-byte
// limit shared across the whole call chain.
#define check_and_emit_ex(_type, _dentry, _dstr, _duser, _ddentry, _exec, _quiet, _wintent, _reason, _res) \
	emit_with(ea, (_type), (_dentry), (_dstr), (_duser), (_ddentry), (_exec), (_quiet), \
		  (_wintent), (_reason), (_res))

#define check_and_emit(_type, _dentry, _dstr, _duser, _ddentry, _exec, _quiet, _res) \
	check_and_emit_ex((_type), (_dentry), (_dstr), (_duser), (_ddentry), (_exec), (_quiet), \
			  false, GUARD_REASON_NONE, (_res))

// Lazy directory discovery for file_open: for a file in a directory not yet in guard_inodes, find
// the farthest guarded ancestor (depth) and add the file's immediate parent to the nearest one's
// resource, only if strictly within the
// depth limit (a boundary directory at exactly the limit is not added, so the guard never extends a
// level deeper than configured).
static __always_inline void discover_guarded_parent(struct dentry *dentry)
{
	if (!dentry)
		return;

	struct dentry *parent;
	bpf_probe_read_kernel(&parent, sizeof(parent), &dentry->d_parent);
	if (!parent || parent == dentry)
		return;

	struct inode *parent_inode;
	bpf_probe_read_kernel(&parent_inode, sizeof(parent_inode), &parent->d_inode);
	if (!parent_inode)
		return;

	__u32 pres = GUARD_RES_NONE;
	if (read_inode_guard(parent_inode, &pres))
		return;

	// Walk up tracking the farthest guarded ancestor; keep going after the first hit, since the
	// farthest one gives the parent's absolute depth. The resource (and so the recursive/depth
	// settings) is only known once an ancestor is found, so the bound starts at the 16-step
	// maximum and the depth limit is applied afterwards.
	struct dentry *ancestor = parent;
	__u64 farthest_steps = 0;
	__u32 found_res = GUARD_RES_NONE;
	__u32 near_res = GUARD_RES_NONE;
	bool found_guarded = false;

	for (int i = 0; i < ANCESTOR_WALK; i++) {
		struct dentry *next;
		bpf_probe_read_kernel(&next, sizeof(next), &ancestor->d_parent);
		if (!next || next == ancestor)
			break;
		ancestor = next;

		struct inode *anc_inode;
		bpf_probe_read_kernel(&anc_inode, sizeof(anc_inode), &ancestor->d_inode);
		if (!anc_inode)
			break;
		if (anc_inode == parent_inode)
			break;

		__u32 anc_res = GUARD_RES_NONE;
		if (read_inode_guard(anc_inode, &anc_res)) {
			if (!found_guarded)
				near_res = anc_res;
			farthest_steps = i + 1;
			found_guarded = true;
			found_res = anc_res;
		}
	}

	if (!found_guarded)
		return;

	// Respect non-recursive mode: only discover parents when recursive=1.
	struct res_config *cfg = res_cfg(found_res);
	if (!cfg || !cfg->recursive)
		return;

	// Add the parent only if the parent is strictly within the depth limit (a parent at exactly
	// `depth` is a boundary dir; adding it would guard one level too deep). Learning is also
	// confined to the watch root so a stale entry (inode reused outside the tree) can't teach the
	// guard another tree's inodes (root_in_chain fails closed on truncation, which just preserves
	// legacy learning; deny-side confinement still applies).
	if (cfg->depth > 0 && farthest_steps >= cfg->depth)
		return;
	// The nearest owner, as guarded_ancestor_within_limit judges it (a [narrow] subtree's own).
	if (root_in_chain(parent, parent_inode, 32, near_res))
		add_inode_to_guard(parent_inode, near_res);
}

// AF_UNIX connect/sendto finds the listener by inode: no file_open, file_permission or
// inode_getattr runs, so a socket bound inside a guarded tree (an agent or RPC socket) is judged
// as CONNECT by the unix_* and socket_* hooks. The judged dentry is the listener's own bound path
// (unix_sock.path), so a symlink or hardlink to the socket can't move it out of the tree.
//
// guard_conns marks the caller's socket with the resource it was admitted to (a unix connect, a
// loopback port's connect or listen). A socket outlives the exe that was admitted (exec-inherited,
// SCM_RIGHTS-passed), so every later message, accept or zerocopy read on it is judged by that mark
// and the exe using it now. Never by the peer: a server closing its end clears that end's path
// while its data is still queued for the client. The mark names the resource's watch root, not its
// slot: a reload moves the resource to a new slot and retires (then reuses) the old one, while
// guard_inodes' row for the root follows it. No BPF_F_CLONE: sock_graft marks a guarded port's
// accepted socket itself.
struct conn_mark {
	struct inode_key root;
	__u32 set;
	__u32 global; // reached two resources: judged by GUARD_RES_GLOBAL
	__u32 event;  // EVENT_CONNECT, or EVENT_MKNOD for a port's listener
	__u32 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct conn_mark);
} guard_conns SEC(".maps");

// mark_conn records sk's admission to res. Unmarkable = denied: an unmarked socket's later use
// would go unjudged.
static __always_inline int mark_conn(struct sock *sk, __u32 res, __u32 event)
{
	struct res_config *cfg = res_cfg(res);
	if (!sk || !cfg)
		return -EPERM;
	struct conn_mark *c = bpf_sk_storage_get(&guard_conns, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (!c)
		return -EPERM;
	if (c->set && (c->root.dev != cfg->root_dev || c->root.ino != cfg->root_ino))
		c->global = 1;
	c->root.dev = cfg->root_dev;
	c->root.ino = cfg->root_ino;
	c->event = event;
	c->set = 1;
	return 0;
}


// guard_agent_conns: the server end of a UNIX_CONFINED exe's connection, tagged at connect, before
// the listener can accept it.
struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u8);
} guard_agent_conns SEC(".maps");

static __always_inline __u8 current_unix_role(void)
{
	struct inode_key ik = {};
	if (!get_current_exe_inode(&ik))
		return 0;
	__u8 *r = bpf_map_lookup_elem(&guard_unix_roles, &ik);
	return r ? *r : 0;
}

// guard_agent_paths: the agent socket paths SSH_AUTH_SOCK may name (userspace's agentSocketEnv).
// A path proves nothing: a mount over an ancestor (FUSE, a user namespace) or a chroot puts any
// listener there. So a UNIX_AGENT_CLIENT's connect dialing one, or the unlisted one its exec named
// (trust_env_dials), is flagged in guard_agent_dials at socket_connect, before the unix hooks
// resolve the peer: it must reach a guarded socket, whose server end is then agents-only.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, struct agent_path);
	__type(value, __u8);
} guard_agent_paths SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u8);
} guard_agent_dials SEC(".maps");

static __always_inline bool agent_dialed(struct sock *sk)
{
	__u8 *d = sk ? bpf_sk_storage_get(&guard_agent_dials, sk, 0, 0) : NULL;
	return d && *d;
}

// env_dialed: k is the path an ARGV_DIAL variable named at the current process's exec.
static __always_inline bool env_dialed(struct agent_path *k)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u64 ptr = (__u64)task_leader(task);
	struct proc_key dk;
	struct suspect_pend *p = bpf_map_lookup_elem(&suspect_pending, &ptr);
	if (p && p->dial)
		dk = p->parent; // that row gone, the process is code-suspect (pend_why)
	else
		proc_key_of(task, &dk);
	struct agent_path *v = bpf_map_lookup_elem(&trust_env_dials, &dk);
	if (!v)
		return false;
	for (int i = 0; i < AGENT_PATH_MAX / 8; i++)
		if (((__u64 *)k->p)[i] != ((__u64 *)v->p)[i])
			return false;
	return true;
}

// note_agent_dial records whether a UNIX_AGENT_CLIENT's connect names an agent path. sun_path is
// read up to addrlen, as the kernel resolves it; no storage for a hit: refused.
static __noinline int note_agent_dial(struct sock *sk, struct sockaddr *addr, int addrlen)
{
	struct agent_path k = {};
	__u16 family = 0;
	if (!sk || !addr || addrlen <= (int)offsetof(struct sockaddr_un, sun_path))
		return 0;
	bpf_probe_read_kernel(&family, sizeof(family), &addr->sa_family);
	if (family != AF_UNIX || !(current_unix_role() & UNIX_AGENT_CLIENT))
		return 0;
	__u32 n = addrlen - offsetof(struct sockaddr_un, sun_path);
	if (n > AGENT_PATH_MAX - 1)
		n = AGENT_PATH_MAX - 1;
	bpf_probe_read_kernel_str(k.p, (n & (AGENT_PATH_MAX - 1)) + 1, ((struct sockaddr_un *)addr)->sun_path);
	if (!bpf_map_lookup_elem(&guard_agent_paths, &k) && !env_dialed(&k)) {
		__u8 *d = bpf_sk_storage_get(&guard_agent_dials, sk, 0, 0);
		if (d)
			*d = 0;
		return 0;
	}
	__u8 *d = bpf_sk_storage_get(&guard_agent_dials, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (!d)
		return emit_process_denial(GUARD_REASON_CONFINED, EVENT_CONNECT, NULL, 0, 0, GUARD_RES_GLOBAL);
	*d = 1;
	return 0;
}

// unguarded_peer: sk reaches a socket outside every guarded tree (or an abstract or unbound one).
// Out of line: one body for both unix hooks.
static __noinline int unguarded_peer(struct sock *sk)
{
	if (!(current_unix_role() & UNIX_CONFINED) && !agent_dialed(sk))
		return 0;
	return emit_process_denial(GUARD_REASON_CONFINED, EVENT_CONNECT, NULL, 0, 0, GUARD_RES_GLOBAL);
}

// confine_peer tags newsk, a UNIX_CONFINED exe's connection's server end (a UNIX_AGENT_CLIENT's
// to a socket in res, an agent_sockets resource, or dialed at an agent path), for agents only. No
// newsk (a datagram) or no storage: refused.
static __noinline int confine_peer(struct sock *sk, struct sock *newsk, __u32 res)
{
	__u8 role = current_unix_role();
	if (!(role & UNIX_CONFINED)) {
		struct res_config *cfg = bpf_map_lookup_elem(&guard_res_config, &res);
		if (!(role & UNIX_AGENT_CLIENT) || (cfg && !cfg->agent_sockets && !agent_dialed(sk)))
			return 0;
	}
	__u8 *t = newsk ? bpf_sk_storage_get(&guard_agent_conns, newsk, 0, BPF_SK_STORAGE_GET_F_CREATE) : NULL;
	if (!t)
		return emit_process_denial(GUARD_REASON_CONFINED, EVENT_CONNECT, NULL, 0, 0, GUARD_RES_GLOBAL);
	*t = 1;
	return 0;
}

// agent_only_use refuses a non-agent's use of a tagged server end.
static __noinline int agent_only_use(struct sock *sk)
{
	if (!sk || !bpf_sk_storage_get(&guard_agent_conns, sk, 0, 0) || (current_unix_role() & UNIX_AGENT))
		return 0;
	return emit_process_denial(GUARD_REASON_AGENT_ONLY, EVENT_CONNECT, NULL, 0, 0, GUARD_RES_GLOBAL);
}

// judge_unix_connect judges sk reaching peer's bound socket (newsk: the server end a stream connect
// queues, NULL for a datagram) and marks sk on admission.
static __always_inline int judge_unix_connect(struct emit_args *ea, struct sock *sk, struct sock *peer,
					      struct sock *newsk)
{
	__u32 res = GUARD_RES_NONE;
	struct dentry *dentry = NULL;
	struct inode *inode = NULL;
	if (!peer)
		return unguarded_peer(sk);
	bpf_probe_read_kernel(&dentry, sizeof(dentry), &((struct unix_sock *)peer)->path.dentry);
	if (!dentry)
		return unguarded_peer(sk);
	bpf_probe_read_kernel(&inode, sizeof(inode), &dentry->d_inode);
	if (off_guarded_fs(dentry, inode) || !is_guarded_access(dentry, inode, &res))
		return unguarded_peer(sk);
	int ret = check_and_emit(EVENT_CONNECT, dentry, NULL, false, NULL, false, false, res);
	if (ret)
		return ret;
	ret = mark_conn(sk, res, EVENT_CONNECT);
	if (ret)
		return ret;
	return confine_peer(sk, newsk, res);
}

static __noinline __u32 unmarked_port_res(struct sock *sk); // the loopback-port section below

// judge_conn_use judges a use of a marked socket. A root no longer in guard_inodes answers to
// GUARD_RES_GLOBAL (fail closed). A unix peer's path is display only (read unreferenced, possibly
// already released); allowed uses are quiet, the admission was logged. An unmarked connection on a
// guarded port (sock_graft's storage charge failed: it can't refuse) is judged as the port's MKNOD.
static __always_inline int judge_conn_use(struct emit_args *ea, struct sock *sk)
{
	struct sock *peer = NULL;
	struct dentry *dentry = NULL;
	if (!sk)
		return 0;
	if (agent_only_use(sk))
		return -EPERM;
	struct conn_mark *c = bpf_sk_storage_get(&guard_conns, sk, 0, 0);
	__u32 res = GUARD_RES_GLOBAL;
	__u32 event = EVENT_MKNOD;
	if (!c) {
		res = unmarked_port_res(sk);
		if (res == GUARD_RES_NONE)
			return 0;
	} else {
		if (!c->global) {
			struct inode_key root = c->root;
			__u32 *found = bpf_map_lookup_elem(&guard_inodes, &root);
			if (found)
				res = *found;
		}
		if (c->event != EVENT_MKNOD)
			event = EVENT_CONNECT;
		if (sk->__sk_common.skc_family == AF_UNIX) {
			bpf_probe_read_kernel(&peer, sizeof(peer), &((struct unix_sock *)sk)->peer);
			if (peer)
				bpf_probe_read_kernel(&dentry, sizeof(dentry), &((struct unix_sock *)peer)->path.dentry);
		}
	}
	return check_and_emit(event, dentry, NULL, false, NULL, false, true, res);
}

// Loopback TCP services (`[port tcp/N]`). A port resource's root is a root-owned anchor file the
// daemon makes for it; guard_ports maps the port to that anchor's key, so a connect or listen
// resolves to the resource through guard_inodes like a file does, and its mark names the same root.
// Only sockets in the daemon's network namespace (guard_port_netns) are judged: a container's own
// loopback is another host's.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32); // TCP port, host order
	__type(value, struct inode_key);
} guard_ports SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64); // net namespace inode number; 0 = every namespace
} guard_port_netns SEC(".maps");

static __always_inline int port_netns_judged(struct sock *sk)
{
	__u32 z = 0;
	__u64 *want = bpf_map_lookup_elem(&guard_port_netns, &z);
	struct net *net = NULL;
	unsigned int inum = 0;
	if (!want || !*want)
		return 1;
	if (bpf_probe_read_kernel(&net, sizeof(net), &sk->__sk_common.skc_net.net) || !net ||
	    bpf_probe_read_kernel(&inum, sizeof(inum), &net->ns.inum))
		return 1;
	return inum == *want;
}

// v4_local: a (network order) address only this host answers on: 127/8, or 0.0.0.0 when wild,
// which connect(2) routes to loopback.
static __always_inline int v4_local(__u32 a, bool wild)
{
	return (bpf_ntohl(a) >> 24) == 127 || (wild && a == 0);
}

// v6_local: ::1, ::ffff:<v4_local>, and :: when wild.
static __always_inline int v6_local(const __u32 *w, bool wild)
{
	if (w[0] || w[1])
		return 0;
	if (w[2] == bpf_htonl(0xffff))
		return v4_local(w[3], wild);
	return !w[2] && (w[3] == bpf_htonl(1) || (wild && !w[3]));
}

// local_dest_port: the port addr (the kernel's copy) names on this host's loopback, 0 if none.
// tcp_v6_connect accepts a 24-byte sockaddr_in6 (SIN6_LEN_RFC2133): read no more than that.
static __always_inline __u32 local_dest_port(struct sockaddr *addr, int len)
{
	__u16 fam = 0;
	if (!addr || len < 2 || bpf_probe_read_kernel(&fam, sizeof(fam), &addr->sa_family))
		return 0;
	if (fam == AF_INET) {
		struct sockaddr_in in = {};
		if (len < (int)sizeof(in) || bpf_probe_read_kernel(&in, sizeof(in), addr))
			return 0;
		return v4_local(in.sin_addr.s_addr, true) ? bpf_ntohs(in.sin_port) : 0;
	}
	if (fam == AF_INET6) {
		struct sockaddr_in6 in6 = {};
		if (len < 24 || bpf_probe_read_kernel(&in6, 24, addr))
			return 0;
		return v6_local(in6.sin6_addr.in6_u.u6_addr32, true) ? bpf_ntohs(in6.sin6_port) : 0;
	}
	return 0;
}

// port_res resolves a guarded port to its resource: GUARD_RES_NONE = not guarded here,
// GUARD_RES_GLOBAL = guarded but its anchor has no live row (fail closed).
static __always_inline __u32 port_res(struct sock *sk, __u32 port)
{
	if (!port)
		return GUARD_RES_NONE;
	struct inode_key *root = bpf_map_lookup_elem(&guard_ports, &port);
	if (!root || !port_netns_judged(sk))
		return GUARD_RES_NONE;
	struct inode_key key = *root;
	__u32 *found = bpf_map_lookup_elem(&guard_inodes, &key);
	return found ? *found : GUARD_RES_GLOBAL;
}

// unmarked_port_res: the resource of an inet stream socket bound to a guarded port (an accepted
// connection; guarded ports sit outside the ephemeral range, so no client's), else GUARD_RES_NONE.
static __noinline __u32 unmarked_port_res(struct sock *sk)
{
	if (!sk)
		return GUARD_RES_NONE;
	__u16 fam = sk->__sk_common.skc_family;
	if ((fam != AF_INET && fam != AF_INET6) || sk->sk_type != SOCK_STREAM)
		return GUARD_RES_NONE;
	return port_res(sk, sk->__sk_common.skc_num);
}

// port_connect_res: the resource an inet stream socket reaches by connecting to addr (connect,
// io_uring connect, a TCP Fast Open sendto), GUARD_RES_NONE if not a guarded loopback port.
// sk is sock->sk loaded once by the caller: a re-read is a fresh, unchecked trusted_ptr_or_null.
static __always_inline __u32 port_connect_res(struct socket *sock, struct sock *sk, struct sockaddr *addr,
					      int len)
{
	if (!sk || sock->type != SOCK_STREAM)
		return GUARD_RES_NONE;
	return port_res(sk, local_dest_port(addr, len));
}

// admit_port judges reaching (CONNECT) or serving (MKNOD) a guarded port and marks sk on admission.
static __always_inline int admit_port(struct emit_args *ea, struct sock *sk, __u32 res, __u32 event)
{
	int ret = check_and_emit(event, NULL, NULL, false, NULL, false, false, res);
	if (ret)
		return ret;
	return mark_conn(sk, res, event);
}

static __noinline int proc_mem_gate(struct file *file, struct dentry *dentry, __u32 type); // beside ptrace_access_check

SEC("lsm/file_open")
int guard_file_open(unsigned long long *ctx)
{
	struct emit_args ea_buf = {};
	struct emit_args *ea = &ea_buf;
	__u32 res = GUARD_RES_NONE;
	struct file *file = (struct file *)ctx[0];
	if (!file)
		return 0;

	struct dentry *dentry;
	bpf_probe_read_kernel(&dentry, sizeof(dentry), &file->f_path.dentry);
	if (!dentry)
		return 0;

	struct inode *inode;
	bpf_probe_read_kernel(&inode, sizeof(inode), &file->f_inode);

	if (proc_mem_gate(file, dentry, EVENT_OPEN))
		return -EPERM;

	// Lazy discovery as in path_mkdir: opening a file whose parent isn't in guard_inodes adds the
	// parent one level at a time. With mkdir-time discovery this maps any runtime-created chain
	// down to the file's parent, so a 16-step walk plus a map hit covers any real depth.
	discover_guarded_parent(dentry);

	if (is_guarded_access(dentry, inode, &res)) {
		__u32 f_flags = 0;
		bpf_probe_read_kernel(&f_flags, sizeof(f_flags), &file->f_flags);
		bool is_exec_open = (f_flags & __FMODE_EXEC) != 0;
		__u32 f_mode = 0;
		bpf_probe_read_kernel(&f_mode, sizeof(f_mode), &file->f_mode);
		bool is_write_open = (f_mode & FMODE_WRITE) != 0;
		int ret = check_and_emit_ex(EVENT_OPEN, dentry, NULL, false, NULL, is_exec_open, false, is_write_open, GUARD_REASON_NONE, res);
		if (ret == 0)
			note_named(inode, res);
		if (ret == 0 && !is_readonly_mode(res))
			mark_tainted(res);
		return ret;
	}

	// Block access to the block device hosting a guarded filesystem (debugfs, dd, fsck read files
	// via raw metadata, bypassing VFS). Coarse by nature: the target is the whole device, hence
	// GUARD_REASON_RAW_DEVICE so userspace doesn't blame a resource.
	if (is_guarded_block_device(inode))
		return check_and_emit_ex(EVENT_OPEN, dentry, NULL, false, NULL, false, false, false, GUARD_REASON_RAW_DEVICE, GUARD_RES_GLOBAL);

	return 0;
}

// btrfs ioctls that copy a filesystem's contents past the VFS: SNAP_CREATE (1), SNAP_CREATE_V2
// (23), SEND (38, native and _32) and TREE_SEARCH[_V2] (17, raw btree items incl. inline file
// data). A snapshot is a new subvolume (new st_dev, same inode numbers), so no guard key matches
// its copy. Matched on magic + nr, ignoring the size bits that differ across struct versions.
#define BTRFS_IOCTL_MAGIC 0x94
static __always_inline bool is_btrfs_copy_ioctl(unsigned int cmd)
{
	if (((cmd >> 8) & 0xff) != BTRFS_IOCTL_MAGIC)
		return false;
	unsigned int nr = cmd & 0xff;
	return nr == 1 || nr == 17 || nr == 23 || nr == 38;
}

// btrfs_copy_gate denies those ioctls on any btrfs superblock hosting a guarded root, judged by
// GUARD_RES_GLOBAL as the raw block-device gate is. Superblock-wide, not per source subvolume:
// SNAP_CREATE names its source by an fd inside the user args, which btrfs copies and resolves
// only after this hook returns (a racing thread or dup2 would swap it), and btrfs refuses a
// snapshot across superblocks.
static __always_inline int btrfs_copy_gate(unsigned long long *ctx)
{
	struct emit_args ea_buf = {};
	struct emit_args *ea = &ea_buf;
	struct file *file = (struct file *)ctx[0];
	if (!file || !is_btrfs_copy_ioctl((unsigned int)ctx[1]))
		return 0;

	struct inode *inode = NULL;
	bpf_probe_read_kernel(&inode, sizeof(inode), &file->f_inode);
	if (!inode)
		return 0;
	struct super_block *sb = NULL;
	bpf_probe_read_kernel(&sb, sizeof(sb), &inode->i_sb);
	if (!sb)
		return 0;
	unsigned long magic = 0;
	bpf_probe_read_kernel(&magic, sizeof(magic), &sb->s_magic);
	if (magic != BTRFS_SUPER_MAGIC)
		return 0;
	__u64 dev = sb_dev(inode);
	if (!bpf_map_lookup_elem(&guard_fs_sbdevs, &dev))
		return 0;

	struct dentry *dentry = NULL;
	bpf_probe_read_kernel(&dentry, sizeof(dentry), &file->f_path.dentry);
	return check_and_emit_ex(EVENT_READ, dentry, NULL, false, NULL, false, false, false,
				 GUARD_REASON_BTRFS_IOCTL, GUARD_RES_GLOBAL);
}

SEC("lsm/file_ioctl")
int guard_file_ioctl(unsigned long long *ctx)
{
	return btrfs_copy_gate(ctx);
}

// Since 6.8 a compat (32-bit) ioctl calls this hook instead of file_ioctl.
SEC("lsm/file_ioctl_compat")
int guard_file_ioctl_compat(unsigned long long *ctx)
{
	return btrfs_copy_gate(ctx);
}

SEC("lsm/mmap_file")
int guard_mmap_file(unsigned long long *ctx)
{
	struct emit_args ea_buf = {};
	struct emit_args *ea = &ea_buf;
	__u32 res = GUARD_RES_NONE;
	struct file *file = (struct file *)ctx[0];
	if (!file)
		return 0;

	// A socket mapping is what TCP_ZEROCOPY_RECEIVE maps received pages into.
	struct socket *sock = bpf_sock_from_file(file);
	if (sock)
		return judge_conn_use(ea, sock->sk);

	struct dentry *dentry;
	bpf_probe_read_kernel(&dentry, sizeof(dentry), &file->f_path.dentry);
	if (!dentry)
		return 0;

	struct inode *inode;
	bpf_probe_read_kernel(&inode, sizeof(inode), &file->f_inode);

	if (!off_guarded_fs(dentry, inode) && is_guarded_access(dentry, inode, &res)) {
		unsigned long prot = (unsigned long)ctx[2];
		unsigned long flags = (unsigned long)ctx[3];
		bool is_write_map = (prot & PROT_WRITE) && (flags & MAP_SHARED);
		int ret = check_and_emit_ex(EVENT_MMAP, dentry, NULL, false, NULL, false, false, is_write_map, GUARD_REASON_NONE, res);
		if (ret == 0 && !is_readonly_mode(res))
			mark_tainted(res);
		return ret;
	}

	return 0;
}

static __noinline int note_bus_send(struct sock *sk); // the session-bus section below

SEC("lsm/file_permission")
int guard_file_permission(unsigned long long *ctx)
{
	struct emit_args ea_buf = {};
	struct emit_args *ea = &ea_buf;
	__u32 res = GUARD_RES_NONE;
	struct file *file = (struct file *)ctx[0];
	int mask = (int)ctx[1];
	if (!file)
		return 0;

	struct dentry *dentry;
	bpf_probe_read_kernel(&dentry, sizeof(dentry), &file->f_path.dentry);
	if (!dentry)
		return 0;

	// The only check a mem fd opened before the target's taint passes.
	if (proc_mem_gate(file, dentry, EVENT_READ))
		return -EPERM;

	struct inode *inode;
	bpf_probe_read_kernel(&inode, sizeof(inode), &file->f_inode);

	// splice/sendfile from a socket (sock_splice_read) never reach socket_recvmsg; only
	// rw_verify_area's file_permission sees them, and splice/sendfile/io_uring writes to one.
	struct socket *sock = bpf_sock_from_file(file);
	if (sock) {
		struct sock *sk = sock->sk;
		if ((mask & MAY_WRITE) && note_bus_send(sk))
			return -EPERM;
		return judge_conn_use(ea, sk);
	}

	if (off_guarded_fs(dentry, inode) || !is_guarded_access(dentry, inode, &res))
		return 0;

	__u32 event_type = (mask & MAY_WRITE) ? EVENT_WRITE : EVENT_READ;
	int ret = check_and_emit(event_type, dentry, NULL, false, NULL, false, false, res);
	if (ret == 0 && !is_readonly_mode(res))
		mark_tainted(res);
	return ret;
}

// ftruncate(2) on an fd that predates the guard (or was dup'ed in) passes neither file_open nor
// file_permission; without this hook a blacklisted process holding such an fd could truncate
// guarded files. Path-based truncate(2) is caught by file_open.
SEC("lsm/file_truncate")
int guard_file_truncate(unsigned long long *ctx)
{
	struct emit_args ea_buf = {};
	struct emit_args *ea = &ea_buf;
	__u32 res = GUARD_RES_NONE;
	struct file *file = (struct file *)ctx[0];
	if (!file)
		return 0;

	struct dentry *dentry;
	bpf_probe_read_kernel(&dentry, sizeof(dentry), &file->f_path.dentry);
	if (!dentry)
		return 0;

	struct inode *inode;
	bpf_probe_read_kernel(&inode, sizeof(inode), &file->f_inode);

	if (!off_guarded_fs(dentry, inode) && is_guarded_access(dentry, inode, &res)) {
		int ret = check_and_emit(EVENT_WRITE, dentry, NULL, false, NULL, false, false, res);
		if (ret == 0 && !is_readonly_mode(res))
			mark_tainted(res);
		return ret;
	}

	return 0;
}

// Name changes are judged twice. The path_* hooks run for syscalls only: a stacked filesystem (overlayfs
// with an upperdir above a guarded tree) or a kernel server changes the names of the tree below it
// through the VFS, which calls just the inode_* hooks. So each judge_* body runs from both, on the
// dentries of the filesystem that changes. again: the inode_* run, which reports no allow: for a syscall
// its path_* hook did, with the same answer.
static __always_inline int judge_unlink(struct dentry *parent, struct dentry *dentry, bool again)
{
	struct emit_args ea_buf = {};
	struct emit_args *ea = &ea_buf;
	__u32 res = GUARD_RES_NONE;
	struct inode *inode;
	bpf_probe_read_kernel(&inode, sizeof(inode), &dentry->d_inode);

	// Captured up front: gates the root-moved note at the bottom.
	__u32 ires = GUARD_RES_NONE;
	bool inode_was_guarded = read_inode_guard(inode, &ires);

	// i_nlink in this pre-hook is the count BEFORE the unlink: 1 = last name; more = another
	// hardlink survives at this exact (dev, ino), so a root unlinked by one name is not released.
	unsigned int nlink = 0;
	if (inode)
		bpf_probe_read_kernel(&nlink, sizeof(nlink), &inode->i_nlink);

	struct inode *parent_inode = dentry_inode(parent);

	// Last: the ancestor walk, for a file deeper than the rows go.
	int ret = 0;
	if (guarded_map_hit(dentry, inode, 16, &res) ||
	    (parent_inode && parent_inode != inode && guarded_map_hit(parent, parent_inode, 12, &res)) ||
	    guarded_ancestor_within_limit(parent, &res, ANCESTOR_WALK))
		ret = check_and_emit(EVENT_DELETE, dentry, NULL, false, NULL, false, again, res);

	// The row stays, as in path_rmdir: may_delete (immutable, sticky) and EBUSY come after this hook.
	if (ret == 0 && inode_was_guarded && nlink <= 1)
		note_root_moved(inode, NULL);
	return ret;
}

SEC("lsm/path_unlink")
int guard_path_unlink(unsigned long long *ctx)
{
	struct dentry *dentry = (struct dentry *)ctx[1];
	return dentry ? judge_unlink(get_dentry_from_path((void *)ctx[0]), dentry, false) : 0;
}

// xres_judge picks the slot deciding a rename/link from source resource src_res. Across two
// guarded resources that is GUARD_RES_GLOBAL (intersection of every whitelist: the daemon only).
// Either side's whitelist alone would let a binary allowed in one resource move the other's
// content across, and guard_inodes keeps one owner per inode, so a moved file keeps its source row,
// which is_guarded_access treats as unguarded off the source root's chain.
static __always_inline __u32 xres_judge(__u32 src_res, bool dst_guarded, __u32 dst_res)
{
	return (dst_guarded && dst_res != src_res) ? GUARD_RES_GLOBAL : src_res;
}

#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE (1 << 1)
#endif

// move_peers: src and dst are lib_dirs with the same writers (res_config.move_peer, set by
// userspace from identical configured writer lists). Out of line: only a cross-resource rename
// pays for it.
static __noinline int move_peers(__u32 src_res, __u32 dst_res)
{
	struct res_config *src = res_cfg(src_res);
	struct res_config *dst = res_cfg(dst_res);
	return src && dst && src->move_peer && src->move_peer == dst->move_peer;
}

// xres_judge_move is xres_judge for path_rename. A non-directory moving between peer lib_dirs (an
// updater unpacking its staging dir into the runtime dirs) is judged by src's whitelist, which is
// dst's, and *evict asks the caller to drop its row once allowed: the row would name src's root,
// which is_guarded_access reads as "not guarded" under dst. Without its row the file is guarded by
// dst's parent row or ancestor walk. A directory stays daemon-only (its children's rows would stay
// behind), as do RENAME_EXCHANGE (the victim moves the other way, keeping its row) and a victim
// that is a watch root (peer_ok false for all three).
static __always_inline __u32 xres_judge_move(__u32 src_res, bool dst_guarded, __u32 dst_res,
					     bool peer_ok, bool *evict)
{
	if (!dst_guarded || dst_res == src_res)
		return src_res;
	if (peer_ok && move_peers(src_res, dst_res)) {
		*evict = true;
		return src_res;
	}
	return GUARD_RES_GLOBAL;
}

// plain_move: one non-directory changes place, the only move two peer resources may share. Out of line,
// with rename_owner: their locals would take path_rename's frame past the stack limit before 6.9.
static __noinline int plain_move(struct inode *inode, unsigned int flags)
{
	umode_t mode = 0;
	if (inode)
		bpf_probe_read_kernel(&mode, sizeof(mode), &inode->i_mode);
	return !(flags & RENAME_EXCHANGE) && (mode & S_IFMT) != S_IFDIR;
}

// rename_owner: the resource whose row covers inode, in the directory parent. The two rows disagree
// where the file is a nested root, or where its own is another resource's (moved here, or linked in
// both): this tree's is then the parent's. root_in_chain confines the answer.
static __noinline __u32 rename_owner(struct inode *inode, struct inode *parent)
{
	__u32 own = GUARD_RES_NONE, up = GUARD_RES_NONE, tmp = GUARD_RES_NONE;
	bool has_own = read_inode_guard(inode, &own);
	if (!parent || parent == inode || !read_inode_guard(parent, &up))
		return has_own ? own : GUARD_RES_NONE;
	return has_own && (own == up || inode_is_watch_root(inode, &tmp)) ? own : up;
}

static __always_inline int judge_rename(struct dentry *old_parent, struct dentry *old_dentry,
					struct dentry *new_parent, struct dentry *new_dentry,
					unsigned int flags, bool again)
{
	struct emit_args ea_buf = {};
	struct emit_args *ea = &ea_buf;
	__u32 res = GUARD_RES_NONE;
	struct inode *inode;
	bpf_probe_read_kernel(&inode, sizeof(inode), &old_dentry->d_inode);

	struct inode *new_parent_inode = dentry_inode(new_parent);

	// Destination resource, if the rename targets a guarded tree: the victim IS a watch root (a
	// rename onto an existing file silently unlinks it — security_path_unlink never fires for a
	// rename target — so clobbering a single-file watch would swap guarded content for an unguarded
	// inode), or the destination directory is guarded (moving INTO a tree). Computed once here and
	// reused below. A rename whose source and destination are DIFFERENT guarded resources is judged
	// by GUARD_RES_GLOBAL (see xres_judge). Both sides are root-confined, so a stale inode never
	// false-denies.
	__u32 dst_res = GUARD_RES_NONE;
	bool dst_victim_root = false, dst_parent_guarded = false;
	struct inode *victim = NULL;
	if (new_dentry) {
		bpf_probe_read_kernel(&victim, sizeof(victim), &new_dentry->d_inode);
		if (victim && inode_is_watch_root(victim, &dst_res))
			dst_victim_root = true;
	}
	if (!dst_victim_root && new_parent_inode && new_parent_inode != inode &&
	    guarded_map_hit(new_parent, new_parent_inode, 12, &dst_res))
		dst_parent_guarded = true;
	bool dst_guarded = dst_victim_root || dst_parent_guarded;
	bool evict = false;
	// Walked here, not after the source side: a guarded source returns early, and a destination
	// dir with no row of its own (moved in, runtime-created, full map) must still make the move
	// cross-resource.
	if (!dst_guarded && new_parent)
		dst_guarded = guarded_ancestor_within_limit(new_parent, &dst_res, ANCESTOR_WALK);
	// Read only by the source-side decisions: the others run with dst_guarded set.
	ea->move_out = !dst_guarded;

	// Source side, one rooted walk: the file and its parent are both on old_dentry's chain, so a
	// single root check confines both map hits (two 32-step walks would exceed the verifier
	// budget).
	struct inode *parent_inode = dentry_inode(old_parent);
	int ret;
	res = rename_owner(inode, parent_inode);
	if (res != GUARD_RES_NONE) {
		if (root_in_chain(old_dentry, inode, 16, res)) {
			res = xres_judge_move(res, dst_guarded, dst_res, !dst_victim_root && plain_move(inode, flags), &evict);
			ret = check_and_emit(EVENT_RENAME, old_dentry, NULL, false, new_dentry, false, again, res);
			goto decided;
		}
	}

	// Deep-file coverage, source side.
	if (old_parent && guarded_ancestor_within_limit(old_parent, &res, ANCESTOR_WALK)) {
		res = xres_judge_move(res, dst_guarded, dst_res, !dst_victim_root && plain_move(inode, flags), &evict);
		ret = check_and_emit(EVENT_RENAME, old_dentry, NULL, false, new_dentry, false, again, res);
		goto decided;
	}

	// Destination-target side (source not guarded): victim is a watch root. RENAME_EXCHANGE with the
	// root as destination lands here too.
	if (dst_victim_root) {
		ret = check_and_emit(EVENT_RENAME, new_dentry, NULL, false, NULL, false, again, dst_res);
		goto decided;
	}

	// Destination guarded (source not): blocks renaming files from outside INTO a guarded dir,
	// mapped or reached by the ancestor walk.
	if (dst_guarded) {
		int ret = check_and_emit(EVENT_RENAME, old_dentry, NULL, false, new_dentry, false, again, dst_res);
		if (ret != 0)
			return ret;  // blocked — reject the rename
		// The path hook runs before checks that can still refuse the rename: a row it left would deny
		// a file that never moved in.
		if (again)
			guard_moved_in(inode, dst_res);
	}
	return 0;

decided:
	// A root can only move past the checks above, so every root move lands here.
	if (ret == 0)
		rename_allowed(inode, victim, flags & RENAME_EXCHANGE, evict, again);
	return ret;
}

SEC("lsm/path_rename")
int guard_path_rename(unsigned long long *ctx)
{
	struct dentry *old_dentry = (struct dentry *)ctx[1];
	if (!old_dentry)
		return 0;
	return judge_rename(get_dentry_from_path((void *)ctx[0]), old_dentry, get_dentry_from_path((void *)ctx[2]),
			    (struct dentry *)ctx[3], (unsigned int)ctx[4], false);
}

// symlink_scan / symlink_scan_step find which watch roots a symlink target names, for
// path_symlink's check (2).
//
// A root P matches when the target is P itself or lies below it (P followed by '/'): prefix
// holds target[0..i) zero-padded, so at every '/' or end it is an exact guard_path key, and a
// similarly named sibling (/bypasses_fake for /bypasses) never forms it. If roots nest (a [narrow]
// subtree), the innermost (deepest) match wins, as guard_inodes records one owning res_id per
// inode and guarded_ancestor_within_limit returns the nearest guarded ancestor's.
// Exactly one decision may be emitted here: two sequential check_and_emit calls cost >1M insns
// because the second re-explores the shared body from every state the first one forked (a single
// call is ~105k). Read-only roots are skipped: the check stops an alias reaching content the
// creator couldn't read, but a read-only tree is world-readable, and denying breaks tooling (Steam
// re-points ~/.steam/bin* with `ln -s`).
//
// Run under bpf_loop, so the verifier checks this body once: unrolled, a map lookup per step with
// the match result carried along pushed path_symlink past the 1M-insn budget.
// Kept in a map, not in the callback's stack context: since kernel 6.7 the verifier re-simulates a
// bpf_loop callback until its state converges, and precisely tracked stack scalars (compared against
// GUARD_RES_NONE) never do. Map contents are not tracked, so this converges.
//
// Per CPU is not per call: an LSM program can be preempted and another symlink judged on the same
// CPU meanwhile, over this one's target. Each call owns a slot; none free refuses the symlink.
#define SYMLINK_SLOTS 8

struct symlink_scan {
	__u64 busy;
	__u32 res;
	__u32 pad;
	char target[MAX_PATH];
	char prefix[MAX_PATH]; // target[0..i) zero-padded, a guard_path key
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, SYMLINK_SLOTS);
	__type(key, __u32);
	__type(value, struct symlink_scan);
} symlink_scans SEC(".maps");

static long symlink_scan_step(__u64 i, __u32 *slot)
{
	__u32 key = *slot;
	struct symlink_scan *scan = bpf_map_lookup_elem(&symlink_scans, &key);
	if (!scan || i >= MAX_PATH)
		return 1;
	__u32 idx = (__u32)i;

	char c = scan->target[idx];
	if ((c == '/' || c == '\0') && idx > 0) {
		__u32 *hit = bpf_map_lookup_elem(&guard_path, scan->prefix);
		if (hit) {
			__u32 owner = *hit;
			if (!is_readonly_mode(owner))
				scan->res = owner;
		}
	}
	if (c == '\0')
		return 1;
	scan->prefix[idx] = c;
	return 0;
}

// symlink_target_res: the resource whose watch root target names, GUARD_RES_NONE for none. Nonzero:
// not judged.
static __noinline int symlink_target_res(const char *target, __u32 *res)
{
	struct symlink_scan *scan = NULL;
	__u32 slot = 0;
	*res = GUARD_RES_NONE;
	for (int i = 0; i < SYMLINK_SLOTS; i++) {
		slot = i;
		scan = bpf_map_lookup_elem(&symlink_scans, &slot);
		if (scan && __sync_val_compare_and_swap(&scan->busy, 0, 1) == 0)
			break;
		scan = NULL;
	}
	if (!scan)
		return -1;
	scan->res = GUARD_RES_NONE;
	__builtin_memset(scan->prefix, 0, MAX_PATH);
	if (bpf_probe_read_kernel_str(scan->target, MAX_PATH, target) > 0)
		bpf_loop(MAX_PATH, symlink_scan_step, &slot, 0);
	*res = scan->res;
	barrier();
	scan->busy = 0;
	return 0;
}

// guarded_dir: names in dir are guarded: dir has a row, or lies deeper in a guarded region than rows do.
static __always_inline int guarded_dir(struct dentry *dir, __u32 *res)
{
	return dir && (guarded_map_hit(dir, dentry_inode(dir), 32, res) ||
		       guarded_ancestor_within_limit(dir, res, ANCESTOR_WALK));
}

static __always_inline void rows_left(__u32 res)
{
	__u64 *n = bpf_map_lookup_elem(&guard_rows_left, &res);
	if (n)
		__sync_fetch_and_add(n, 1);
}

// note_left_behind: the allowed operation takes this name from its file. One of a guarded tree, and not the
// last way to it: see guard_left_behind. A read-only tree's content is no secret, and package stores link it a
// lot: that file is given up. Nonzero: not recorded, so the operation must be refused.
static __noinline int note_left_behind(struct dentry *dentry)
{
	struct inode *inode = dentry_inode(dentry);
	struct inode_key ikey = {};
	__u32 res = GUARD_RES_NONE;
	int root = regular_file(inode) ? inode_is_watch_root(inode, &res) : 0;
	if ((!root && !named_elsewhere(inode)) || !inode_key_of(inode, &ikey) ||
	    (!root && !guarded_dir(dentry_dir(dentry), &res)))
		return 0;
	if (is_readonly_mode(res)) {
		rows_left(res);
		return 0;
	}
	struct left_mark mark = {.res_id = res, .gen = BPF_CORE_READ(inode, i_generation)};
	if (!bpf_map_update_elem(&guard_left_behind, &ikey, &mark, BPF_ANY)) {
		left_changed();
		return 0;
	}
	count_degrade(2);
	return 1;
}

// settle_moved: an allowed rename takes a name inside a tree to another place. A file reachable only by it needs
// no mark, and outside the tree no row: the whitelist gave it up. The kernel can still refuse the rename, but
// then nothing outside reaches the file. What keeps its rows out there (a directory's files, a file reachable
// otherwise) is for ReconcileInodes to judge. A watch root's row stays (note_root_moved).
static __noinline int settle_moved(struct dentry *dentry, struct dentry *to)
{
	struct inode *inode = dentry_inode(dentry);
	struct inode_key ikey = {};
	__u32 res = GUARD_RES_NONE, dst = GUARD_RES_NONE;
	if (sb_unguarded(inode) || !guarded_dir(dentry_dir(dentry), &res) || inode_is_watch_root(inode, &dst) ||
	    !inode_key_of(inode, &ikey))
		return 0;
	int inside = guarded_dir(dentry_dir(to), &dst);
	if ((BPF_CORE_READ(inode, i_mode) & S_IFMT) == S_IFDIR || named_elsewhere(inode)) {
		if (!inside)
			rows_left(res);
		return 0;
	}
	if (!bpf_map_delete_elem(&guard_left_behind, &ikey))
		left_changed();
	if (!inside)
		bpf_map_delete_elem(&guard_inodes, &ikey);
	return 0;
}

SEC("lsm/path_symlink")
int guard_path_symlink(unsigned long long *ctx)
{
	struct emit_args ea_buf = {};
	struct emit_args *ea = &ea_buf;
	__u32 res = GUARD_RES_NONE;
    struct dentry *dentry = (struct dentry *)ctx[1];
    const char *old_name = (const char *)ctx[2];

    // 1. Check if the symlink is being created INSIDE a guarded directory
    if (guarded_dir(get_dentry_from_path((void *)ctx[0]), &res))
        return check_and_emit(EVENT_SYMLINK, dentry, old_name, false, NULL, false, false, res);

    __u32 target_res = GUARD_RES_NONE;
    if (symlink_target_res(old_name, &target_res))
        return -EAGAIN;
    if (target_res == GUARD_RES_NONE)
        return 0;

    return check_and_emit(EVENT_SYMLINK, dentry, old_name, false, NULL, false, false, target_res);
}

static __always_inline int judge_link(struct dentry *old_dentry, struct dentry *new_parent,
				      struct dentry *new_dentry, bool again)
{
	struct emit_args ea_buf = {};
	struct emit_args *ea = &ea_buf;
	__u32 res = GUARD_RES_NONE;
	struct inode *inode;
	bpf_probe_read_kernel(&inode, sizeof(inode), &old_dentry->d_inode);

	// Destination resource, if the link targets a guarded directory: link(2) writes a new name into
	// the destination dir. A hardlink from one guarded resource INTO a different one is judged by
	// GUARD_RES_GLOBAL (see xres_judge). Computed once, reused below; root-confined so a stale inode
	// never false-denies.
	struct inode *new_parent_inode = dentry_inode(new_parent);
	__u32 dst_res = GUARD_RES_NONE;
	bool dst_guarded = new_parent_inode && new_parent_inode != inode &&
			   guarded_map_hit(new_parent, new_parent_inode, 12, &dst_res);
	// See path_rename: a guarded source returns before any later destination walk.
	if (!dst_guarded && new_parent)
		dst_guarded = guarded_ancestor_within_limit(new_parent, &dst_res, ANCESTOR_WALK);
	ea->move_out = !dst_guarded; // see path_rename

	if (guarded_map_hit(old_dentry, inode, 16, &res)) {
		res = xres_judge(res, dst_guarded, dst_res);
		return check_and_emit(EVENT_HARDLINK, old_dentry, NULL, false, new_dentry, false, again, res);
	}

	// Source-side confinement: link(2) needs no read access to the source, so a file created after
	// guard start (only its parent in guard_inodes) could be hardlinked out and read via the escape
	// name. Hook args carry no source parent, so walk from old_dentry, as path_rename's source side
	// does.
	struct dentry *old_parent;
	bpf_probe_read_kernel(&old_parent, sizeof(old_parent), &old_dentry->d_parent);
	if (old_parent && old_parent != old_dentry) {
		struct inode *old_parent_inode;
		bpf_probe_read_kernel(&old_parent_inode, sizeof(old_parent_inode), &old_parent->d_inode);
		if (old_parent_inode && old_parent_inode != inode &&
		    guarded_map_hit(old_parent, old_parent_inode, 16, &res)) {
			res = xres_judge(res, dst_guarded, dst_res);
			return check_and_emit(EVENT_HARDLINK, old_dentry, NULL, false, new_dentry, false, again, res);
		}
	}
	// Deep-file coverage, source side.
	if (old_parent && guarded_ancestor_within_limit(old_parent, &res, ANCESTOR_WALK)) {
		res = xres_judge(res, dst_guarded, dst_res);
		return check_and_emit(EVENT_HARDLINK, old_dentry, NULL, false, new_dentry, false, again, res);
	}

	// Destination guarded (source not guarded): linking from outside INTO a guarded region.
	if (dst_guarded)
		return check_and_emit(EVENT_HARDLINK, old_dentry, NULL, false, new_dentry, false, again, dst_res);

	return 0;
}

SEC("lsm/path_link")
int guard_path_link(unsigned long long *ctx)
{
	struct dentry *old_dentry = (struct dentry *)ctx[0];
	return old_dentry ? judge_link(old_dentry, get_dentry_from_path((void *)ctx[1]), (struct dentry *)ctx[2], false) : 0;
}

SEC("lsm/path_mkdir")
int guard_path_mkdir(unsigned long long *ctx)
{
	struct emit_args ea_buf = {};
	struct emit_args *ea = &ea_buf;
	__u32 res = GUARD_RES_NONE;
	struct dentry *dentry = (struct dentry *)ctx[1];

	// Lazy discovery as in file_open: each runtime mkdir adds the parent one level at a time, so
	// any runtime-created chain is fully mapped at any depth with a short ancestor walk.
	discover_guarded_parent(dentry);

	struct inode *parent_inode = get_inode_from_path((void *)ctx[0]);

	struct dentry *parent = get_dentry_from_path((void *)ctx[0]);

	if (parent && guarded_map_hit(parent, parent_inode, 32, &res)) {
		return check_and_emit(EVENT_MKDIR, dentry, NULL, false, NULL, false, false, res);
	}

	// Deep-file coverage: mkdir inside a guarded region whose parent isn't in the map.
	if (parent && guarded_ancestor_within_limit(parent, &res, ANCESTOR_WALK))
		return check_and_emit(EVENT_MKDIR, dentry, NULL, false, NULL, false, false, res);

	return 0;
}

// Path/attribute bypass coverage: these ops create no struct file, so file_open/file_permission
// don't fire:
//   - truncate(2) -> path_truncate
//   - chmod/chown/utimes -> notify_change -> inode_setattr
//   - setxattr/removexattr -> inode_setxattr/inode_removexattr
//   - mknod(2) -> path_mknod
//   - rmdir(2) -> path_rmdir

SEC("lsm/path_truncate")
int guard_path_truncate(unsigned long long *ctx)
{
	struct emit_args ea_buf = {};
	struct emit_args *ea = &ea_buf;
	__u32 res = GUARD_RES_NONE;
	struct dentry *dentry = get_dentry_from_path((void *)ctx[0]);
	if (!dentry)
		return 0;

	struct inode *inode = get_inode_from_path((void *)ctx[0]);
	if (is_guarded_access(dentry, inode, &res))
		return check_and_emit(EVENT_ATTR, dentry, NULL, false, NULL, false, false, res);

	return 0;
}

// chmod_only_drops_write: a lib_dir lets any process clear write bits of a regular file (Proton's
// steampipe_fixups chmods a-w its own files/lib after every update). That only narrows access: no
// bit is added (exec, setuid) and no content changes. Never on a root-owned file: dropping g/o+w
// would make it system-trusted (inode_is_root_ro), i.e. auto-loadable. chown, utimes, xattrs and
// directories stay whitelist-gated. i_mode is stable here: notify_change holds the inode lock.
static __always_inline int chmod_only_drops_write(__u32 res_id, struct inode *inode, __u32 ia_valid,
						  struct iattr *attr)
{
	struct res_config *cfg = res_cfg(res_id);
	if (!cfg || !cfg->chmod_drop_write || !inode)
		return 0;
	if (!(ia_valid & ATTR_MODE) || (ia_valid & ~(ATTR_MODE | ATTR_CTIME)))
		return 0;
	__u32 uid = 0;
	umode_t old_mode = 0, new_mode = 0;
	bpf_probe_read_kernel(&uid, sizeof(uid), &inode->i_uid); // kuid_t { uid_t val; }
	bpf_probe_read_kernel(&old_mode, sizeof(old_mode), &inode->i_mode);
	bpf_probe_read_kernel(&new_mode, sizeof(new_mode), &attr->ia_mode);
	if (uid == 0 || (old_mode & S_IFMT) != S_IFREG || (new_mode & S_IFMT) != S_IFREG)
		return 0;
	__u32 old_perm = old_mode & S_IALLUGO, new_perm = new_mode & S_IALLUGO;
	return !(new_perm & ~old_perm) && !((old_perm ^ new_perm) & ~S_IWUGO);
}

SEC("lsm/inode_setattr")
int guard_inode_setattr(unsigned long long *ctx)
{
	struct emit_args ea_buf = {};
	struct emit_args *ea = &ea_buf;
	__u32 res = GUARD_RES_NONE;
	// ctx[0]=mnt_idmap, [1]=dentry, [2]=iattr.
	struct dentry *dentry = (struct dentry *)ctx[1];
	if (!dentry)
		return 0;

	struct inode *inode;
	bpf_probe_read_kernel(&inode, sizeof(inode), &dentry->d_inode);

	if (off_guarded_fs(dentry, inode) || !is_guarded_access(dentry, inode, &res))
		return 0;

	struct iattr *attr = (struct iattr *)ctx[2];
	if (attr) {
		__u32 ia_valid;
		bpf_probe_read_kernel(&ia_valid, sizeof(ia_valid), &attr->ia_valid);
		if (ia_valid & ATTR_FILE)
			return 0; // ftruncate, O_TRUNC: file_truncate's
		// path_truncate judged and reported it, unless an overlay came past it (it drops ATTR_FILE).
		if (ia_valid & ATTR_SIZE)
			return check_and_emit(EVENT_ATTR, dentry, NULL, false, NULL, false, true, res);
		if (chmod_only_drops_write(res, inode, ia_valid, attr))
			return 0;
	}

	return check_and_emit(EVENT_ATTR, dentry, NULL, false, NULL, false, false, res);
}

// is_root_dir: a watch root that is a DIRECTORY, whose own metadata is readable: it leaks almost nothing
// (the path is in the config) and denying breaks `mkdir -p`, path probes and `ls` of the parent. A
// single-file watch root IS the secret, so its stat stays denied, as does a [narrow] root's, which its
// parent tree denied before the narrow existed.
static __always_inline int is_root_dir(struct inode *inode)
{
	__u32 res = GUARD_RES_NONE;
	if (!inode || !inode_is_watch_root(inode, &res))
		return 0;
	umode_t mode = 0;
	bpf_probe_read_kernel(&mode, sizeof(mode), &inode->i_mode);
	struct res_config *rc = res_cfg(res);
	return (mode & S_IFMT) == S_IFDIR && rc && !rc->nested;
}

static __always_inline int judge_dentry(struct dentry *dentry, __u32 event)
{
	struct emit_args ea_buf = {};
	struct emit_args *ea = &ea_buf;
	__u32 res = GUARD_RES_NONE;
	if (!dentry)
		return 0;

	struct inode *inode;
	bpf_probe_read_kernel(&inode, sizeof(inode), &dentry->d_inode);

	if (off_guarded_fs(dentry, inode) || !is_guarded_access(dentry, inode, &res))
		return 0;
	if (event == EVENT_STAT && is_root_dir(inode))
		return 0;
	return check_and_emit(event, dentry, NULL, false, NULL, false, false, res);
}

SEC("lsm/inode_setxattr")
int guard_inode_setxattr(unsigned long long *ctx)
{
	return judge_dentry((struct dentry *)ctx[1], EVENT_ATTR);
}

SEC("lsm/inode_removexattr")
int guard_inode_removexattr(unsigned long long *ctx)
{
	return judge_dentry((struct dentry *)ctx[1], EVENT_ATTR);
}

// Since 6.2 the POSIX ACL xattrs (setfacl, getfacl) pass these instead of inode_*xattr.
SEC("lsm/inode_set_acl")
int guard_inode_set_acl(unsigned long long *ctx)
{
	return judge_dentry((struct dentry *)ctx[1], EVENT_ATTR);
}

SEC("lsm/inode_remove_acl")
int guard_inode_remove_acl(unsigned long long *ctx)
{
	return judge_dentry((struct dentry *)ctx[1], EVENT_ATTR);
}

SEC("lsm/inode_get_acl")
int guard_inode_get_acl(unsigned long long *ctx)
{
	return judge_dentry((struct dentry *)ctx[1], EVENT_STAT);
}

// Since 6.17: file_getattr(2)/file_setattr(2) name a file they don't open; also FS_IOC_[GS]ETFLAGS.
SEC("lsm/inode_file_setattr")
int guard_inode_file_setattr(unsigned long long *ctx)
{
	return judge_dentry((struct dentry *)ctx[0], EVENT_ATTR);
}

SEC("lsm/inode_file_getattr")
int guard_inode_file_getattr(unsigned long long *ctx)
{
	return judge_dentry((struct dentry *)ctx[0], EVENT_STAT);
}

// An inotify or fanotify watch reports the names and activity in a tree: judged as listing it.
SEC("lsm/path_notify")
int guard_path_notify(unsigned long long *ctx)
{
	return judge_dentry(get_dentry_from_path((void *)ctx[0]), EVENT_READ);
}

SEC("lsm/path_mknod")
int guard_path_mknod(unsigned long long *ctx)
{
	struct emit_args ea_buf = {};
	struct emit_args *ea = &ea_buf;
	__u32 res = GUARD_RES_NONE;
	struct dentry *dentry = (struct dentry *)ctx[1];
	if (!dentry)
		return 0;

	struct inode *parent_inode = get_inode_from_path((void *)ctx[0]);
	struct dentry *parent = get_dentry_from_path((void *)ctx[0]);
	if (parent && parent_inode && guarded_map_hit(parent, parent_inode, 32, &res))
		return check_and_emit(EVENT_MKNOD, dentry, NULL, false, NULL, false, false, res);

	if (parent && guarded_ancestor_within_limit(parent, &res, ANCESTOR_WALK))
		return check_and_emit(EVENT_MKNOD, dentry, NULL, false, NULL, false, false, res);

	return 0;
}

static __always_inline int judge_rmdir(struct dentry *parent, struct dentry *dentry, bool again)
{
	struct emit_args ea_buf = {};
	struct emit_args *ea = &ea_buf;
	__u32 res = GUARD_RES_NONE;
	struct inode *inode;
	bpf_probe_read_kernel(&inode, sizeof(inode), &dentry->d_inode);
	__u32 ires = GUARD_RES_NONE;
	bool inode_was_guarded = read_inode_guard(inode, &ires);

	int ret;
	if (inode && inode_is_watch_root(inode, &res)) {
		// A root is judged by its own resource: removed from an unguarded parent, the parent's
		// owner can put an unguarded directory or a symlink at its name; from a [narrow]'s parent
		// tree, a writer of that tree would recreate it under the wider whitelist.
		ret = check_and_emit(EVENT_DELETE, dentry, NULL, false, NULL, false, again, res);
	} else if (guarded_dir(parent, &res)) {
		ret = check_and_emit(EVENT_DELETE, dentry, NULL, false, NULL, false, again, res);
	} else {
		ret = 0;
	}

	// Allowed is not done: ENOTEMPTY and may_delete come after this hook, so the row stays (a
	// non-empty root that lost it would take unguarded files) and guard_inode_free drops it.
	if (ret == 0 && inode_was_guarded)
		note_root_moved(inode, NULL);
	return ret;
}

SEC("lsm/path_rmdir")
int guard_path_rmdir(unsigned long long *ctx)
{
	struct dentry *dentry = (struct dentry *)ctx[1];
	return dentry ? judge_rmdir(get_dentry_from_path((void *)ctx[0]), dentry, false) : 0;
}

// The inode_* runs (see judge_unlink); guard_inode_unlink and guard_inode_rename hold theirs.
SEC("lsm/inode_rmdir")
int guard_inode_rmdir(unsigned long long *ctx)
{
	struct dentry *dentry = (struct dentry *)ctx[1];
	return dentry ? judge_rmdir(dentry_dir(dentry), dentry, true) : 0;
}

SEC("lsm/inode_link")
int guard_inode_link(unsigned long long *ctx)
{
	struct dentry *old_dentry = (struct dentry *)ctx[0];
	struct dentry *new_dentry = (struct dentry *)ctx[2];
	return old_dentry && new_dentry ? judge_link(old_dentry, dentry_dir(new_dentry), new_dentry, true) : 0;
}

// inode_new judges a name made in a guarded directory.
static __always_inline int inode_new(struct dentry *dentry, __u32 type)
{
	struct emit_args ea_buf = {};
	struct emit_args *ea = &ea_buf;
	__u32 res = GUARD_RES_NONE;
	if (!guarded_dir(dentry_dir(dentry), &res))
		return 0;
	return check_and_emit(type, dentry, NULL, false, NULL, false, true, res);
}

SEC("lsm/inode_create")
int guard_inode_create(unsigned long long *ctx)
{
	return inode_new((struct dentry *)ctx[1], EVENT_MKNOD);
}

SEC("lsm/inode_mknod")
int guard_inode_mknod(unsigned long long *ctx)
{
	return inode_new((struct dentry *)ctx[1], EVENT_MKNOD);
}

SEC("lsm/inode_mkdir")
int guard_inode_mkdir(unsigned long long *ctx)
{
	return inode_new((struct dentry *)ctx[1], EVENT_MKDIR);
}

SEC("lsm/inode_symlink")
int guard_inode_symlink(unsigned long long *ctx)
{
	return inode_new((struct dentry *)ctx[1], EVENT_SYMLINK);
}

// stat/statx/lstat on a guarded path leaks size, mtime, mode, owner, nlink and existence: denied
// like any access. The hook gets a `struct path *` (ctx[0]), so is_guarded_access confines to the
// watch root like inode_readlink/path_truncate.
//
// Tools that stat before their real syscall (cp, rm, mv, ls) are now denied here first (event STAT,
// not OPEN/DELETE/RENAME). The daemon's root-gated self mask includes EVENT_STAT so its inode scan
// and fscrypt lifecycle keep working.
SEC("lsm/inode_getattr")
int guard_inode_getattr(unsigned long long *ctx)
{
	struct emit_args ea_buf = {};
	struct emit_args *ea = &ea_buf;
	__u32 res = GUARD_RES_NONE;
	struct dentry *dentry = get_dentry_from_path((void *)ctx[0]);
	if (!dentry)
		return 0;

	struct inode *inode = get_inode_from_path((void *)ctx[0]);

	if (off_guarded_fs(dentry, inode) || !is_guarded_access(dentry, inode, &res))
		return 0;
	// disconnected_file: before 6.7 overlayfs stats a copied-up file's origin that way, so `ls` would fail
	// in containers. Metadata of a file that can't be opened; one with a row is judged below.
	if (res == GUARD_RES_GLOBAL)
		return 0;

	if (is_root_dir(inode))
		return 0;

	return check_and_emit(EVENT_STAT, dentry, NULL, false, NULL, false, false, res);
}

SEC("lsm/inode_readlink")
int guard_inode_readlink(unsigned long long *ctx)
{
	struct emit_args ea_buf = {};
	struct emit_args *ea = &ea_buf;
	__u32 res = GUARD_RES_NONE;
	struct dentry *dentry = (struct dentry *)ctx[0];
	if (!dentry)
		return 0;

	struct inode *inode;
	bpf_probe_read_kernel(&inode, sizeof(inode), &dentry->d_inode);

	if (!off_guarded_fs(dentry, inode) && is_guarded_access(dentry, inode, &res))
		return check_and_emit(EVENT_STAT, dentry, NULL, false, NULL, false, false, res);

	return 0;
}

// getxattr/listxattr on a guarded file leak its xattrs; neither creates a struct file or calls
// inode_getattr, so file_open/file_permission/inode_getattr all miss them. Denied like STAT
// (EVENT_STAT) with is_guarded_access's watch-root and whitelist confinement; the daemon's self
// mask includes EVENT_STAT.
SEC("lsm/inode_getxattr")
int guard_inode_getxattr(unsigned long long *ctx)
{
	struct emit_args ea_buf = {};
	struct emit_args *ea = &ea_buf;
	__u32 res = GUARD_RES_NONE;
	struct dentry *dentry = (struct dentry *)ctx[0];
	if (!dentry)
		return 0;

	struct inode *inode;
	bpf_probe_read_kernel(&inode, sizeof(inode), &dentry->d_inode);

	if (!off_guarded_fs(dentry, inode) && is_guarded_access(dentry, inode, &res))
		return check_and_emit(EVENT_STAT, dentry, NULL, false, NULL, false, false, res);

	return 0;
}

SEC("lsm/inode_listxattr")
int guard_inode_listxattr(unsigned long long *ctx)
{
	struct emit_args ea_buf = {};
	struct emit_args *ea = &ea_buf;
	__u32 res = GUARD_RES_NONE;
	struct dentry *dentry = (struct dentry *)ctx[0];
	if (!dentry)
		return 0;

	struct inode *inode;
	bpf_probe_read_kernel(&inode, sizeof(inode), &dentry->d_inode);

	if (!off_guarded_fs(dentry, inode) && is_guarded_access(dentry, inode, &res))
		return check_and_emit(EVENT_STAT, dentry, NULL, false, NULL, false, false, res);

	return 0;
}

// Session buses. The secret gatekeeper (internal/secretgate) attests a caller by the pidfd its bus
// took at connect: the process may have exec'd since, leaving a connection opened by other code under
// a whitelisted image. guard_bus_dirs holds the /run/user/<uid> dirs the daemon registered;
// guard_bus_conns the exec stamp of each process's FIRST connect to their `bus`, so a later exec
// mismatches its exe_stamps row for the rest of its life. No row = unattested (refused). A dir's
// value is its registration time (task start_time's clock): a process started before it may hold a
// connection made unrecorded, so its row is never attested.
struct bus_conn {
	__u64 seq;
	__u64 start;
	__u32 foreign; // another process sent on one of its bus sockets: never attested again
	__u32 htgid;   // host tgid (exe_stamps' key); the row's own key is the tgid the daemon sees
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, struct inode_key);
	__type(value, __u64);
} guard_bus_dirs SEC(".maps");

// The secret gate's relay trusts its bus for every sender and credential: guard_relay_targets names
// the bus socket inode it is about to connect to, and the server side of each connect to one is
// tagged in guard_relay_peers, where only a guard_bus_brokers exe that isn't code-suspect may write.
// A fake bus the user put at that name can't send the relay a byte.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, struct inode_key);
	__type(value, __u8);
} guard_relay_targets SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, struct inode_key);
	__type(value, __u8);
} guard_bus_brokers SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u8);
} guard_relay_peers SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u32); // tgid
	__type(value, struct bus_conn);
} guard_bus_conns SEC(".maps");

// guard_bus_pidns is the daemon's pid namespace when it isn't the init one ({0,0}): a pidfd tells the
// daemon a pid in its own namespace, so rows are keyed by that, and a caller outside it gets none.
struct bus_pidns {
	__u64 dev;
	__u64 ino;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct bus_pidns);
} guard_bus_pidns SEC(".maps");

// bus_key is current's tgid as the daemon sees it; 0 = none (outside its pid namespace).
static __always_inline __u32 bus_key(__u32 htgid)
{
	__u32 z = 0;
	struct bus_pidns *ns = bpf_map_lookup_elem(&guard_bus_pidns, &z);
	if (!ns)
		return 0;
	if (!ns->ino)
		return htgid;
	struct bpf_pidns_info info = {};
	if (bpf_get_ns_current_pid_tgid(ns->dev, ns->ino, &info, sizeof(info)))
		return 0;
	return info.tgid;
}

// guard_bus_socks marks each socket connected to a registered bus with the process that connected it.
// The bus credits whatever is sent on it to that process, so a send by any other (an inherited or
// SCM_RIGHTS-passed fd) marks the owner's row foreign before the message is queued.
struct bus_owner {
	__u32 tgid; // host
	__u32 key;  // its guard_bus_conns key
	__u64 start;
};

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct bus_owner);
} guard_bus_socks SEC(".maps");

// note_bus_send runs before every send on a socket; out of line, so its branches don't fork the
// caller's judge_conn_use. Nonzero: refused (a relay peer's writer isn't a bus broker).
static __noinline int note_bus_send(struct sock *sk)
{
	if (!sk)
		return 0;
	if (bpf_sk_storage_get(&guard_relay_peers, sk, 0, 0)) {
		struct inode_key exe = {};
		if (!get_current_exe_inode(&exe) || !bpf_map_lookup_elem(&guard_bus_brokers, &exe) || code_suspect())
			return -EPERM;
		return 0;
	}
	struct bus_owner *o = bpf_sk_storage_get(&guard_bus_socks, sk, 0, 0);
	if (!o)
		return 0;
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	__u32 key = o->key;
	__u64 start = o->start;
	if (o->tgid == tgid && start == leader_start(task))
		return 0;
	struct bus_conn *bc = bpf_map_lookup_elem(&guard_bus_conns, &key);
	if (bc && bc->start == start)
		bc->foreign = 1;
	return 0;
}

// note_bus_connect records sk's connect to peer when peer is a registered `bus`. A socket that can't
// be marked is refused, as is a relay target's connect whose newsk can't be tagged.
static __always_inline int note_bus_connect(struct sock *sk, struct sock *peer, struct sock *newsk)
{
	struct dentry *dentry = NULL, *parent = NULL;
	struct inode *dir = NULL, *si = NULL;
	const unsigned char *name_ptr = NULL;
	char name[4] = {};
	if (!peer)
		return 0;
	bpf_probe_read_kernel(&dentry, sizeof(dentry), &((struct unix_sock *)peer)->path.dentry);
	if (!dentry)
		return 0;
	bpf_probe_read_kernel(&si, sizeof(si), &dentry->d_inode);
	if (si) {
		struct inode_key tk = {};
		bpf_probe_read_kernel(&tk.ino, sizeof(tk.ino), &si->i_ino);
		tk.dev = inode_dev((__u64)si);
		if (bpf_map_lookup_elem(&guard_relay_targets, &tk) &&
		    !(newsk && bpf_sk_storage_get(&guard_relay_peers, newsk, 0, BPF_SK_STORAGE_GET_F_CREATE)))
			return -EPERM;
	}
	bpf_probe_read_kernel(&name_ptr, sizeof(name_ptr), &dentry->d_name.name);
	if (!name_ptr || bpf_probe_read_kernel(name, sizeof(name), name_ptr) ||
	    name[0] != 'b' || name[1] != 'u' || name[2] != 's' || name[3] != '\0')
		return 0;
	bpf_probe_read_kernel(&parent, sizeof(parent), &dentry->d_parent);
	if (!parent)
		return 0;
	bpf_probe_read_kernel(&dir, sizeof(dir), &parent->d_inode);
	if (!dir)
		return 0;
	struct inode_key ik = {};
	bpf_probe_read_kernel(&ik.ino, sizeof(ik.ino), &dir->i_ino);
	ik.dev = inode_dev((__u64)dir);
	__u64 *registered = bpf_map_lookup_elem(&guard_bus_dirs, &ik);
	if (!registered)
		return 0;
	__u64 since = *registered;

	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	__u32 key = bus_key(tgid);
	if (!key)
		return 0;
	struct bus_conn v = {};
	v.start = leader_start(task);
	v.htgid = tgid;
	// Unmarked, a send by another process on sk would never mark the row foreign.
	struct bus_owner *o = sk ? bpf_sk_storage_get(&guard_bus_socks, sk, 0, BPF_SK_STORAGE_GET_F_CREATE) : NULL;
	if (!o) {
		bpf_map_delete_elem(&guard_bus_conns, &key);
		return -EPERM;
	}
	o->tgid = tgid;
	o->key = key;
	o->start = v.start;
	struct bus_conn *cur = bpf_map_lookup_elem(&guard_bus_conns, &key);
	if (cur && cur->start == v.start && cur->htgid == tgid)
		return 0; // keep this process's first connect
	// Userspace attests by the rows alone.
	struct exec_stamp st = {};
	int settled = !proc_settle(task) && !suspect_settle(task);
	// No stamp: exec'd before the guard. Started before the registration: never attested either.
	v.seq = settled && stamp_of(task, &st) && v.start >= since ? st.seq : 0;
	bpf_map_update_elem(&guard_bus_conns, &key, &v, BPF_ANY); // full: no row, refused
	return 0;
}

SEC("lsm/unix_stream_connect")
int guard_unix_stream_connect(unsigned long long *ctx)
{
	struct emit_args ea_buf = {};
	int ret = note_bus_connect((struct sock *)ctx[0], (struct sock *)ctx[1], (struct sock *)ctx[2]);
	if (ret)
		return ret;
	return judge_unix_connect(&ea_buf, (struct sock *)ctx[0], (struct sock *)ctx[1], (struct sock *)ctx[2]);
}

// Every datagram send, connected or not (seqpacket goes through unix_stream_connect).
SEC("lsm/unix_may_send")
int guard_unix_may_send(unsigned long long *ctx)
{
	struct emit_args ea_buf = {};
	struct socket *sock = (struct socket *)ctx[0];
	struct socket *other = (struct socket *)ctx[1];
	struct sock *peer = NULL;
	if (other)
		bpf_probe_read_kernel(&peer, sizeof(peer), &other->sk);
	return judge_unix_connect(&ea_buf, sock->sk, peer, NULL);
}

SEC("lsm/socket_connect")
int guard_socket_connect(unsigned long long *ctx)
{
	struct emit_args ea_buf = {};
	struct socket *sock = (struct socket *)ctx[0];
	struct sock *sk = sock ? sock->sk : NULL;
	// Any family: libcurl reaches a SOCKS proxy over a unix socket (ALL_PROXY=socks5h://localhost/path).
	if (current_unix_role() & HELPER_CONFINED)
		return emit_process_denial(GUARD_REASON_OFFLINE, EVENT_CONNECT, NULL, 0, 0, GUARD_RES_GLOBAL);
	if (sk && sk->__sk_common.skc_family == AF_UNIX)
		return note_agent_dial(sk, (struct sockaddr *)ctx[1], (int)ctx[2]);
	__u32 res = port_connect_res(sock, sk, (struct sockaddr *)ctx[1], (int)ctx[2]);
	if (res == GUARD_RES_NONE)
		return 0;
	return admit_port(&ea_buf, sk, res, EVENT_CONNECT);
}

// A sendto with an address on an unmarked inet stream socket is a TCP Fast Open connect
// (tcp_sendmsg_fastopen), which never reaches socket_connect. msg_name is the kernel's copy.
SEC("lsm/socket_sendmsg")
int guard_socket_sendmsg(unsigned long long *ctx)
{
	struct emit_args ea_buf = {};
	struct socket *sock = (struct socket *)ctx[0];
	struct msghdr *msg = (struct msghdr *)ctx[1];
	struct sockaddr *name = NULL;
	int namelen = 0;
	if (msg) {
		bpf_probe_read_kernel(&name, sizeof(name), &msg->msg_name);
		bpf_probe_read_kernel(&namelen, sizeof(namelen), &msg->msg_namelen);
	}
	struct sock *sk = sock ? sock->sk : NULL;
	// Every inet send, connected or not (an inherited or passed socket never went through connect),
	// and every addressed one: only the helper's inherited unix channels carry its sends.
	if (sk && (sk->__sk_common.skc_family != AF_UNIX || (name && namelen > 0)) &&
	    (current_unix_role() & HELPER_CONFINED))
		return emit_process_denial(GUARD_REASON_OFFLINE, EVENT_CONNECT, NULL, 0, 0, GUARD_RES_GLOBAL);
	__u32 res = name ? port_connect_res(sock, sk, name, namelen) : GUARD_RES_NONE;
	if (res != GUARD_RES_NONE) {
		struct conn_mark *c = sk ? bpf_sk_storage_get(&guard_conns, sk, 0, 0) : NULL;
		if (!c || !c->set)
			return admit_port(&ea_buf, sk, res, EVENT_CONNECT);
		// A connected socket ignores the address: judged by its mark, which naming another
		// resource widens to GUARD_RES_GLOBAL (as mark_conn does). One decision per path.
		struct res_config *cfg = res_cfg(res);
		if (!cfg || c->root.dev != cfg->root_dev || c->root.ino != cfg->root_ino)
			c->global = 1;
	}
	if (note_bus_send(sk))
		return -EPERM;
	return judge_conn_use(&ea_buf, sk);
}

SEC("lsm/socket_recvmsg")
int guard_socket_recvmsg(unsigned long long *ctx)
{
	struct emit_args ea_buf = {};
	struct socket *sock = (struct socket *)ctx[0];
	return judge_conn_use(&ea_buf, sock->sk);
}

// Only a [port] section's MKNOD binaries listen on its port, and only on loopback: a wildcard or LAN
// address lets clients in through a destination the connect gate doesn't judge. A listen with no
// port yet autobinds an ephemeral one, a range the daemon keeps guarded ports out of.
static __always_inline int judge_listen(struct emit_args *ea, struct sock *sk)
{
	__u16 fam = sk->__sk_common.skc_family;
	if (fam != AF_INET && fam != AF_INET6)
		return 0;
	__u32 res = port_res(sk, sk->__sk_common.skc_num);
	if (res == GUARD_RES_NONE)
		return 0;
	__u32 a6[4] = {};
	int local;
	if (fam == AF_INET) {
		local = v4_local(sk->__sk_common.skc_rcv_saddr, false);
	} else {
		bpf_probe_read_kernel(a6, sizeof(a6), &sk->__sk_common.skc_v6_rcv_saddr);
		local = v6_local(a6, false);
	}
	if (!local)
		return emit_process_denial(GUARD_REASON_PORT_ADDR, EVENT_MKNOD, NULL, 0, 0, res);
	return admit_port(ea, sk, res, EVENT_MKNOD);
}

// An SMC socket (AF_SMC, or IPPROTO_SMC on AF_INET*) binds and listens through an internal TCP
// socket (kernel_bind, kernel_listen) no hook sees, and keeps no port of its own: its listener on a
// guarded port would be neither judged nor marked, so the bind is refused. Every family smc_bind
// takes keeps the port at sockaddr_in's offset.
SEC("lsm/socket_bind")
int guard_socket_bind(unsigned long long *ctx)
{
	struct socket *sock = (struct socket *)ctx[0];
	struct sock *sk = sock ? sock->sk : NULL;
	if (!sk || (sk->__sk_common.skc_family != AF_SMC && sk->sk_protocol != IPPROTO_SMC))
		return 0;
	struct sockaddr_in in = {};
	if ((int)ctx[2] < (int)sizeof(in))
		return 0; // smc_bind refuses it
	if (bpf_probe_read_kernel(&in, sizeof(in), (void *)ctx[1]))
		return -EPERM;
	__u32 res = port_res(sk, bpf_ntohs(in.sin_port));
	if (res == GUARD_RES_NONE)
		return 0;
	return emit_process_denial(GUARD_REASON_PORT_SMC, EVENT_MKNOD, NULL, 0, 0, res);
}

SEC("lsm/socket_listen")
int guard_socket_listen(unsigned long long *ctx)
{
	struct emit_args ea_buf = {};
	struct socket *sock = (struct socket *)ctx[0];
	struct sock *sk = sock ? sock->sk : NULL;
	if (!sk)
		return 0;
	return judge_listen(&ea_buf, sk);
}

// A port's listener handed to another exe (inherited, SCM_RIGHTS) would collect its clients.
// A listener older than the guard (made while the daemon was stopped) was never judged at listen: an
// unmarked one is judged as a listen at each accept, and marked once admitted. An accept already
// blocked when the guard attached passed this hook unjudged: sock_graft covers it.
SEC("lsm/socket_accept")
int guard_socket_accept(unsigned long long *ctx)
{
	struct emit_args ea_buf = {};
	struct socket *sock = (struct socket *)ctx[0];
	struct sock *sk = sock ? sock->sk : NULL;
	if (!sk)
		return 0;
	if (!bpf_sk_storage_get(&guard_conns, sk, 0, 0))
		return judge_listen(&ea_buf, sk);
	return judge_conn_use(&ea_buf, sk);
}

// Every accept of a guarded port grafts its connection here, in the acceptor's context, including
// one that blocked before the guard attached. The hook can't refuse: it marks the connection as
// the port's MKNOD, so every message, splice or zerocopy read on it judges the exe using it. A
// connection it can't mark is judged the same way by judge_conn_use.
SEC("lsm/sock_graft")
int guard_sock_graft(unsigned long long *ctx)
{
	struct sock *sk = (struct sock *)ctx[0];
	if (!sk)
		return 0;
	__u16 fam = sk->__sk_common.skc_family;
	if (fam != AF_INET && fam != AF_INET6)
		return 0;
	__u32 res = port_res(sk, sk->__sk_common.skc_num);
	if (res == GUARD_RES_NONE)
		return 0;
	struct conn_mark *c = bpf_sk_storage_get(&guard_conns, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (!c)
		return 0;
	// An anchor with no live row (or no active slot) is judged by GUARD_RES_GLOBAL: fail closed.
	struct res_config *cfg = res_cfg(res);
	if (cfg) {
		c->root.dev = cfg->root_dev;
		c->root.ino = cfg->root_ino;
	} else {
		c->global = 1;
	}
	c->event = EVENT_MKNOD;
	c->set = 1;
	return 0;
}

// getsockopt(TCP_ZEROCOPY_RECEIVE) reads queued data through tcp_recvmsg_locked, skipping
// socket_recvmsg: every option of a marked socket's protocol level is judged.
SEC("lsm/socket_getsockopt")
int guard_socket_getsockopt(unsigned long long *ctx)
{
	struct emit_args ea_buf = {};
	struct socket *sock = (struct socket *)ctx[0];
	if ((int)ctx[1] == SOL_SOCKET)
		return 0;
	return judge_conn_use(&ea_buf, sock->sk);
}

// No inode_permission hook: its (inode, mask) context has no dentry, so a map hit can't be confined
// to the watch root (it false-denied reused inode numbers in other trees), and access(2)/faccessat
// leak no content. Reads, writes, execs, deletes and stat are enforced in file_open and the
// path_*/inode_* hooks, which carry a dentry.

// judge_mount: at is where something is about to be mounted. Over a guarded path it would show an
// admitted program another tree. A file made since the last sweep has no row: its parent decides.
static __always_inline int judge_mount(struct path *at)
{
	struct emit_args ea_buf = {};
	struct emit_args *ea = &ea_buf;
	__u32 res = GUARD_RES_NONE;
	struct dentry *dentry = NULL;
	struct inode *inode = NULL;
	if (!at)
		return 0;
	bpf_probe_read_kernel(&dentry, sizeof(dentry), &at->dentry);
	if (!dentry)
		return 0;
	bpf_probe_read_kernel(&inode, sizeof(inode), &dentry->d_inode);
	if (!inode || off_guarded_fs(dentry, inode) || !is_guarded_access(dentry, inode, &res))
		return 0;
	// Not write_intent: in GUARD_MODE_READONLY a mount over the guarded dir passes. systemd's
	// namespace setup for the daemon unit's helpers (ExecReload=/bin/kill with
	// ReadWritePaths=/etc/app-listener) bind-mounts the dir and fails with 226/NAMESPACE otherwise.
	return check_and_emit(EVENT_OPEN, dentry, NULL, false, NULL, false, false, res);
}

SEC("lsm/sb_mount")
int guard_sb_mount(unsigned long long *ctx)
{
	return judge_mount((struct path *)ctx[1]);
}

// move_mount(2) (open_tree, fsmount) attaches a mount without passing sb_mount.
SEC("lsm/move_mount")
int guard_move_mount(unsigned long long *ctx)
{
	return judge_mount((struct path *)ctx[1]);
}

// is_inspector: out of line so the answer is a scalar. Inlined, clang ORs the lookup's pointer into
// a neighbouring NULL test, which the verifier rejects ("pointer |= pointer").
static __noinline int is_inspector(struct inode_key *exe)
{
	return bpf_map_lookup_elem(&guard_inspectors, exe) != NULL;
}

// current_is_inspector: the caller runs an [inspectors] image it exec'd before any supersede, and
// has mapped no code trust_mmap would refuse a trusted binary (the inspector is TRUSTED_BINARY from
// its admission on; a process that predates it may carry a preload).
static __always_inline int current_is_inspector(void)
{
	struct inode_key ik = {};
	if (!get_current_exe_inode(&ik) || !is_inspector(&ik))
		return 0;
	if (code_suspect())
		return 0;
	return !exe_refused((struct task_struct *)bpf_get_current_task(), &ik);
}

// guard_task_prctl: this guard's identity IS mm->exe_file; see prctl_gate.h.
SEC("lsm/task_prctl")
int guard_task_prctl(unsigned long long *ctx)
{
	return prctl_gate(ctx);
}

// judge_process_access refuses access to a tainted process (one holding guarded content in memory)
// unless the caller is whitelisted and not code-suspect, or only reads metadata and is an inspector.
// One body for ptrace_access_check and proc_mem_gate: a mem fd's use is judged as a fresh open would be.
static __noinline int judge_process_access(struct task_struct *child, __u32 mode, __u32 reason, __u32 type)
{
	// Judge the caller by the whitelist of the resource whose content the target holds.
	__u32 res = taint_of(child);
	if (res == GUARD_RES_NONE && !(mode & PTRACE_MODE_ATTACH))
		return 0;

	if (mode & PTRACE_MODE_ATTACH) {
		struct inode_key child_ino = {};
		if (get_task_exe_inode(child, &child_ino)) {
			if (is_inspector(&child_ino)) {
				// An inspector reads every resource's tainted processes: whoever takes over its
				// memory must satisfy every guard.
				res = GUARD_RES_GLOBAL;
			} else if (res == GUARD_RES_NONE) {
				// Not tainted, but whoever attaches now reads what it reads later: a process older
				// than the guard, or one whose taint could not be recorded. A read-only tree's writer
				// never is, and its image is what may write that tree (trusted code). Metadata-only
				// inspection stays open.
				__u32 *exe_res = bpf_map_lookup_elem(&guard_exe_union, &child_ino);
				if (exe_res)
					res = *exe_res;
			}
		}
		if (res == GUARD_RES_NONE)
			return 0;
	}

	// The owner's process (the daemon: the guard's only GUARD_ALLOW_ROOT entry) is tainted because
	// it reads what it guards, but its secrets (fscrypt key, edit-auth hash) live in MEMORY,
	// reached only by PTRACE_MODE_ATTACH. Metadata-only access (READ: /proc/<pid>/environ, fd,
	// maps), which journald does to label every log line, is allowed. Identity is the target's exe
	// inode, never its pid.
	if (!(mode & PTRACE_MODE_ATTACH)) {
		struct res_inode_key child_ik = {};
		if (get_task_exe_inode(child, &child_ik.ino)) {
			child_ik.res_id = res | (0U - (__u32)exe_refused(child, &child_ik.ino));
			__u8 *child_action = bpf_map_lookup_elem(&guard_exe_actions, &child_ik);
			if (child_action && *child_action == GUARD_ALLOW_ROOT)
				return 0;
		}
	}

	if (!(mode & PTRACE_MODE_ATTACH) && current_is_inspector())
		return 0;

	// Child is tainted.  Check if the caller is whitelisted.
	struct res_inode_key exe_ik = {};
	if (!get_current_exe_inode(&exe_ik.ino))
		return emit_process_denial(reason, type, child, 0, mode, res);
	exe_ik.res_id = res | (0U - (__u32)exe_refused((struct task_struct *)bpf_get_current_task(),
						       &exe_ik.ino));

	__u8 *action = bpf_map_lookup_elem(&guard_exe_actions, &exe_ik);
	if (is_allow_action(action)) {
		// As for a file (check_and_emit_args): or a marked process takes the secret from a clean one's memory.
		__u32 why = *action == GUARD_ALLOW ? code_suspect() : 0;
		if (!why)
			return 0;
		reason |= why << GUARD_REASON_SUSPECT_SHIFT;
	}
	return deny_if(emit_process_denial(reason, type, child, 0, mode, res));
}

// judge_mem_target is judge_process_access for memory; a process's own memory is never refused.
static __always_inline int judge_mem_target(struct task_struct *target, __u32 type, __u32 reason)
{
	__u32 tgid = 0;
	bpf_probe_read_kernel(&tgid, sizeof(tgid), &target->tgid);
	if (tgid == bpf_get_current_pid_tgid() >> 32)
		return 0;
	return judge_process_access(target, PTRACE_MODE_ATTACH, reason, type);
}

// A perf event copies its target's user stack and registers into a buffer its opener maps, past every
// ptrace and file hook, and stays through the target's exec. Opening one is judged as an attach.
// guard_perf_watched: processes an event was opened on. An open first adds the row, then reads the
// target's taint; an exec of a whitelisted image first taints, then reads the row (perf_watched): one
// of two racing sees the other, though the event joins the target's context only later.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct proc_key);
	__type(value, __u8);
} guard_perf_watched SEC(".maps");

#define PERF_SAMPLE_REGS_USER (1U << 12)
#define PERF_SAMPLE_STACK_USER (1U << 13)
#define PERF_SAMPLE_REGS_INTR (1U << 18)
#define PERF_SAMPLE_MEMORY (PERF_SAMPLE_REGS_USER | PERF_SAMPLE_STACK_USER | PERF_SAMPLE_REGS_INTR)

struct task_struct___two_ctx { // before 6.2: one context per kind of PMU
	struct perf_event_context *perf_event_ctxp[2];
} __attribute__((preserve_access_index));

static __always_inline int ctx_has_events(struct perf_event_context *c)
{
	return c && BPF_CORE_READ(c, nr_events) != 0;
}

// perf_watched: a perf event reads task's memory, or may: its context has one (inherited, or older than
// the guard), or one was opened on its process.
static __noinline int perf_watched(struct task_struct *task)
{
	struct proc_key k;
	proc_key_of(task, &k);
	if (bpf_map_lookup_elem(&guard_perf_watched, &k))
		return 1;
	struct task_struct___two_ctx *old = (void *)task;
	if (bpf_core_field_exists(old->perf_event_ctxp))
		return ctx_has_events(BPF_CORE_READ(old, perf_event_ctxp[0])) ||
		       ctx_has_events(BPF_CORE_READ(old, perf_event_ctxp[1]));
	return ctx_has_events(BPF_CORE_READ(task, perf_event_ctxp));
}

#define CAP_SYS_PTRACE 19
#define CAP_SYS_ADMIN 21
#define CAP_PERFMON 38
#define USERNS_WALK 8

// may_open_perf: perf_check_permission's credential check, which the kernel makes only after this hook.
// Answered here, or a refused open would leave its row, and with it any user could keep another's
// process from starting whitelisted programs. A user namespace nested deeper counts as may.
static __noinline int may_open_perf(struct task_struct *target)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	if (!task || !target)
		return 1;
	if (BPF_CORE_READ(target, tgid) == bpf_get_current_pid_tgid() >> 32)
		return 1;
	const struct cred *cred = BPF_CORE_READ(task, cred);
	const struct cred *tcred = BPF_CORE_READ(target, real_cred);
	__u64 ids = bpf_get_current_uid_gid();
	__u32 uid = (__u32)ids, gid = ids >> 32;
	if (uid == BPF_CORE_READ(tcred, euid.val) && uid == BPF_CORE_READ(tcred, suid.val) &&
	    uid == BPF_CORE_READ(tcred, uid.val) && gid == BPF_CORE_READ(tcred, egid.val) &&
	    gid == BPF_CORE_READ(tcred, sgid.val) && gid == BPF_CORE_READ(tcred, gid.val))
		return 1;

	__u64 caps = 0;
	bpf_probe_read_kernel(&caps, sizeof(caps), __builtin_preserve_access_index(&cred->cap_effective));
	struct user_namespace *own = BPF_CORE_READ(cred, user_ns);
	int level = BPF_CORE_READ(own, level);
	if (!level && (caps & (1ULL << CAP_PERFMON | 1ULL << CAP_SYS_ADMIN)))
		return 1;
	struct user_namespace *ns = BPF_CORE_READ(tcred, user_ns);
	for (int i = 0; i < USERNS_WALK; i++) {
		if (ns == own)
			return !!(caps & 1ULL << CAP_SYS_PTRACE);
		if (BPF_CORE_READ(ns, level) <= level)
			return 0;
		struct user_namespace *up = BPF_CORE_READ(ns, parent);
		if (up == own && BPF_CORE_READ(ns, owner.val) == BPF_CORE_READ(cred, euid.val))
			return 1;
		ns = up;
	}
	return 1;
}

// CPU-wide events (no target) that sample memory are refused to all but what every guard admits: they
// see each process that runs there. Coarse, like the raw block-device gate.
SEC("lsm/perf_event_alloc")
int guard_perf_event_alloc(unsigned long long *ctx)
{
	struct perf_event *event = (struct perf_event *)ctx[0];
	if (!event || BPF_CORE_READ(event, parent))
		return 0; // a child's copy at fork: its original was judged, its exec will be
	struct task_struct *target = BPF_CORE_READ(event, hw.target);
	if (!target) {
		if (!(BPF_CORE_READ(event, attr.sample_type) & PERF_SAMPLE_MEMORY))
			return 0;
		struct res_inode_key ek = {};
		if (get_current_exe_inode(&ek.ino)) {
			ek.res_id = GUARD_RES_GLOBAL |
				    (0U - (__u32)exe_refused((struct task_struct *)bpf_get_current_task(), &ek.ino));
			if (is_allow_action(bpf_map_lookup_elem(&guard_exe_actions, &ek)))
				return 0;
		}
		return emit_process_denial(GUARD_REASON_PERF, EVENT_READ, NULL, 0, PTRACE_MODE_ATTACH, GUARD_RES_GLOBAL);
	}
	if (!may_open_perf(target))
		return -EACCES;
	struct proc_key k;
	__u8 on = 1;
	proc_key_of(target, &k);
	if (bpf_map_update_elem(&guard_perf_watched, &k, &on, BPF_ANY))
		return -ENOMEM;
	return judge_mem_target(target, EVENT_READ, GUARD_REASON_PERF);
}

#define PROC_SUPER_MAGIC 0x9fa0

// proc_mem_gate refuses opening (EVENT_OPEN) or using (EVENT_READ) /proc/<pid>/mem or
// /proc/<pid>/task/<tid>/mem of a process ptrace_access_check would protect. The process comes from
// the kernel's objects, never from the path. Both the mm's owner and the task the file names are
// judged: a CLONE_VM child has its own pid and taint but its parent's mm.
static __noinline int proc_mem_gate(struct file *file, struct dentry *dentry, __u32 type)
{
	const unsigned char *name_ptr = NULL;
	char name[4] = {};
	__u32 name_len = 0;
	bpf_probe_read_kernel(&name_len, sizeof(name_len), &dentry->d_name.len);
	if (name_len != 3)
		return 0;
	bpf_probe_read_kernel(&name_ptr, sizeof(name_ptr), &dentry->d_name.name);
	if (!name_ptr || bpf_probe_read_kernel(name, 3, name_ptr))
		return 0;
	if (name[0] != 'm' || name[1] != 'e' || name[2] != 'm')
		return 0;

	struct inode *inode = BPF_CORE_READ(file, f_inode);
	if (!inode || BPF_CORE_READ(inode, i_sb, s_magic) != PROC_SUPER_MAGIC)
		return 0;
	// Only a per-process inode has a pid: any other procfs file keeps something else in private_data.
	struct proc_inode *pi = (void *)inode - bpf_core_field_offset(struct proc_inode, vfs_inode);
	struct pid *pid = BPF_CORE_READ(pi, pid);
	if (!pid)
		return 0;

	struct hlist_node *link = BPF_CORE_READ(pid, tasks[PIDTYPE_PID].first);
	struct task_struct *target = link ? (void *)link - bpf_core_field_offset(struct task_struct, pid_links) : NULL;
	__u32 named = target ? pid_named(dentry) : 0;
	if (named && named == BPF_CORE_READ(target, tgid)) {
		// Refuses whitelisted callers too, unlike the judgement below.
		__u32 res = group_taint(target);
		if (res != GUARD_RES_NONE)
			return emit_process_denial(GUARD_REASON_PROC_MEM, type, NULL, named, PTRACE_MODE_ATTACH, res);
	}

	struct task_struct *owner = NULL;
	if (type == EVENT_READ) {
		struct mm_struct *mm = BPF_CORE_READ(file, private_data);
		// No users: the memory is gone, and mem_rw returns 0.
		if (!mm || BPF_CORE_READ(mm, mm_users.counter) == 0)
			return 0;
		struct task_struct *cur = (struct task_struct *)bpf_get_current_task();
		if (mm == BPF_CORE_READ(cur, mm))
			return 0;
		struct mm_struct___owner *omm = (void *)mm;
		if (bpf_core_field_exists(omm->owner))
			owner = BPF_CORE_READ(omm, owner);
		if (owner && judge_mem_target(owner, type, GUARD_REASON_PROC_MEM))
			return -EPERM;
	}

	if (target)
		return judge_mem_target(target, type, GUARD_REASON_PROC_MEM);
	// Thread gone and no owner, but the memory lives: whose it is can't be told. An open is left to
	// ptrace_access_check, which mem_open runs next.
	if (type == EVENT_READ && !owner)
		return emit_process_denial(GUARD_REASON_PROC_MEM, type, NULL, 0, PTRACE_MODE_ATTACH, GUARD_RES_GLOBAL);
	return 0;
}

// Block ptrace/process_vm_readv/writev against any tainted process: see judge_process_access.
SEC("lsm/ptrace_access_check")
int guard_ptrace_access_check(unsigned long long *ctx)
{
	// LSM hooks pass a pointer to the arg struct in r1; the declared-args form maps child to r1 and
	// mode to r2, but the kernel only fills r1, so child->tgid would read past the struct. Read
	// args through ctx like the other hooks.
	struct task_struct *child = (struct task_struct *)ctx[0];
	if (!child)
		return 0;
	return judge_process_access(child, (__u32)ctx[1], GUARD_REASON_PTRACE, EVENT_READ);
}

// include/linux/sched.h, include/linux/sched/signal.h: stable since before the 6.1 floor.
#define PF_SIGNALED 0x00000400
#define SIGNAL_GROUP_EXIT 0x00000004

// guard_cred_prepare refuses core dumps of processes that hold, or may read, guarded content: the
// kernel writes a dumping task's memory past every file and ptrace gate, and has no LSM hook for it.
// vfs_coredump prepares creds before it opens any file, pipe or socket, and returns when that
// fails. Its only caller, get_signal(), sets PF_SIGNALED first; a coredump signal (unlike every other
// fatal one) leaves SIGNAL_GROUP_EXIT unset until zap_threads, so the pair names exactly the dumping
// task, whatever core_pattern says. The task still dies of its signal. Identity: taint, or the real
// exe key whitelisted on a resource that isn't read-only (a lib_dir writer holds no secret).
SEC("lsm/cred_prepare")
int guard_cred_prepare(unsigned long long *ctx)
{
	int ret = (int)ctx[3];
	if (ret)
		return ret;
	struct task_struct *t = bpf_get_current_task_btf();
	// Hot hook (every fork): bail on the first test.
	if (!(BPF_CORE_READ(t, flags) & PF_SIGNALED))
		return 0;
	if (BPF_CORE_READ(t, signal, flags) & SIGNAL_GROUP_EXIT)
		return 0;

	__u32 res = taint_of((struct task_struct *)bpf_get_current_task());
	if (res == GUARD_RES_NONE) {
		struct inode *exe = BPF_CORE_READ(t, mm, exe_file, f_inode);
		if (!exe)
			return 0;  // kernel thread: no image, no secrets
		struct inode_key ik = {};
		ik.ino = BPF_CORE_READ(exe, i_ino);
		ik.dev = inode_dev((__u64)exe);
		__u32 *u = bpf_map_lookup_elem(&guard_exe_union, &ik);
		if (!u || is_readonly_mode(*u))
			return 0;
		res = *u;
	}
	return emit_process_denial(GUARD_REASON_COREDUMP, EVENT_READ, t, 0, 0, res);
}

// sheds_tracer_identity: a whitelisted program (or inspector) that traces a process execs. It was let
// attach for what it is, and its tracees go with it to whatever image comes next.
static __noinline int sheds_tracer_identity(void)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	if (!task)
		return 0;
	struct list_head *first = BPF_CORE_READ(task, ptraced.next);
	if (!first || first == __builtin_preserve_access_index(&task->ptraced))
		return 0;
	// The real key, as guard_exe_union's: a multicall applet (nohup, env) execs its caller's command too.
	struct inode_key exe = {};
	return inode_key_of(BPF_CORE_READ(task, mm, exe_file, f_inode), &exe) &&
	       (bpf_map_lookup_elem(&guard_exe_union, &exe) || is_inspector(&exe));
}

SEC("lsm/bprm_check_security")
int guard_bprm_check_security(unsigned long long *ctx)
{
	__u32 res = GUARD_RES_NONE;
	// Executing a whitelisted binary while ptraced hands the tracer the victim's whole memory: the
	// tracer attached before the victim had that identity (so the attach check couldn't deny) and
	// PEEKDATA fires no further hook.
	struct linux_binprm *bprm = (struct linux_binprm *)ctx[0];
	if (!bprm)
		return 0;
	if (sheds_tracer_identity())
		return emit_process_denial(GUARD_REASON_TRACED_EXEC, EVENT_OPEN, NULL, 0, 0, GUARD_RES_GLOBAL);

	struct file *file = NULL;
	bpf_probe_read_kernel(&file, sizeof(file), &bprm->file);
	if (!file)
		return 0;

	struct inode *inode = NULL;
	bpf_probe_read_kernel(&inode, sizeof(inode), &file->f_inode);
	if (!inode)
		return 0;

	struct inode_key target_ik = {};
	bpf_probe_read_kernel(&target_ik.ino, sizeof(target_ik.ino), &inode->i_ino);
	target_ik.dev = inode_dev((__u64)inode);

	// Whitelisted for any resource: this hook is not reached through a guarded path, so there is
	// no inode to resolve a resource from. A superseded image still counts: the union only ever
	// adds protection (taint, the tracer check).
	__u32 *union_res = bpf_map_lookup_elem(&guard_exe_union, &target_ik);
	int inspector = is_inspector(&target_ik);
	if (union_res)
		res = *union_res;
	else if (!inspector)
		return 0;  // target is not whitelisted anywhere: not our concern

	// Read-only guards (lib_dir trees, /etc/app-listener) don't taint, like every other taint site:
	// their contents are world-readable code, and tainting their writers would lock most of e.g.
	// Steam's process tree out of inspection. Must come AFTER the union lookup — the mode belongs
	// to a resource, and the exe only resolves to one here. An exe several non-read-only resources
	// allow resolves to their taint set (GLOBAL if none could be allocated). The traced-exec check
	// below still applies to them: their image may write the tree.
	//
	// Executing a whitelisted image taints the process IMMEDIATELY, so a tracer attaching after
	// exec is denied even before the victim touches the tree. (Exec-open attribution in
	// check_and_emit handles the open itself.)
	if (res != GUARD_RES_NONE && !is_readonly_mode(res))
		mark_tainted(res);
	// A traced inspector would hand its tracer every tainted process's metadata: the tracer must
	// satisfy every guard, as for an attach to it.
	if (inspector)
		res = GUARD_RES_GLOBAL;

	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	if (!task)
		return 0;

	// Its memory would reach whoever opened the event, whitelisted or not: the opener isn't known.
	if (perf_watched(task))
		return emit_process_denial(GUARD_REASON_PERF, EVENT_OPEN, task, 0, 0, res);

	// Whoever the tracer is: it is checked by no hook again, and may exec another program at once
	// (`ssh-agent CMD`, `gpg-agent --daemon CMD`) and keep its tracee. For a traced task ->parent is the
	// tracer. An untraced exec is the exec-open attribution path (a non-whitelisted launcher may run a
	// whitelisted in-tree binary; the exec fd is never exposed to it).
	__u32 ptrace_flags = 0;
	bpf_probe_read_kernel(&ptrace_flags, sizeof(ptrace_flags), &task->ptrace);
	if (!ptrace_flags)
		return 0;
	return emit_process_denial(GUARD_REASON_TRACED_EXEC, EVENT_OPEN, BPF_CORE_READ(task, parent), 0, 0, res);
}

static long note_exe_sb(struct bpf_map *map, struct inode_key *k, __u32 *res, __u64 *sbdev)
{
	exe_note_sb_gone(k, *sbdev);
	return 0;
}

// guard_sb_delete: an unmounted filesystem's whitelisted binaries (exe_supersede.h).
SEC("lsm/sb_delete")
int guard_sb_delete(unsigned long long *ctx)
{
	__u64 sbdev = super_dev((struct super_block *)ctx[0]);
	bpf_for_each_map_elem(&guard_exe_union, note_exe_sb, &sbdev, 0);
	return 0;
}

// guard_inode_free forgets an inode the moment the kernel destroys a DELETED file. guard_inodes is
// keyed on (dev, ino) and filesystems recycle inode numbers, so a stale entry eventually matches an
// unrelated file. It is the only eviction of a deleted file (unlink, rmdir, a rename OVER it): the
// delete hooks run before the kernel can still refuse the delete. Waiting for the hourly
// ReconcileInodes caused false DENYs: past root_in_chain's bounded walk a collision fails closed,
// and a recycled watch-root number exact-matched the root.
//
// inode_gone is the load-bearing check. inode_free_security fires for EVERY inode leaving memory,
// incl. live files evicted from the cache (memory pressure, drop_caches, fscrypt lock). Forgetting
// a live file would unguard it, and a live watch root the entire tree. Only a nameless file is
// really gone, and tmpfs's at unmount: the next filesystem gets its device and numbers. On any other
// filesystem the rows outlive an unmount: it may come back under the same device, and must not be
// readable before the next sweep.
//
// Separate program so it adds nothing to the verifier budget of rename/unlink/link
// (guard_path_rename sits at the 1M-insn limit, issue #45). Best-effort: without it stale entries
// wait for ReconcileInodes.
SEC("lsm/inode_free_security")
int guard_inode_free(unsigned long long *ctx)
{
	struct inode *inode = (struct inode *)ctx_ptr(ctx, 0);
	if (!inode)
		return 0;

	if (!inode_gone(inode))
		return 0; // live file leaving the cache, not a deletion

	__u64 ino = 0;
	bpf_probe_read_kernel(&ino, sizeof(ino), &inode->i_ino);
	struct inode_key ikey = {};
	ikey.dev = inode_dev((__u64)inode);
	ikey.ino = ino;

	// Binaries live on any filesystem, not only guarded ones: before the sbdevs gate.
	exe_note_freed(&ikey, bpf_map_lookup_elem(&guard_exe_union, &ikey) != NULL);
	// A file reusing the number is not that multicall.
	bpf_map_delete_elem(&guard_multicall, &ikey);

	__u64 sbdev = sb_dev(inode);
	if (!bpf_map_lookup_elem(&guard_fs_sbdevs, &sbdev))
		return 0;

	// Read the owning resource before dropping the entry: it names whose watch root this may be.
	__u32 *val = bpf_map_lookup_elem(&guard_inodes, &ikey);
	__u32 owner = val ? *val : GUARD_RES_NONE;
	bpf_map_delete_elem(&guard_inodes, &ikey);
	if (!bpf_map_delete_elem(&guard_left_behind, &ikey))
		left_changed();

	// A deleted watch root protects nothing and its number is about to be reused: forget it (0
	// matches no inode) so another file can't exact-match the root. Userspace re-anchors on its
	// next sweep.
	if (owner < GUARD_MAX_RES) {
		struct res_config *cfg = bpf_map_lookup_elem(&guard_res_config, &owner);
		if (cfg && cfg->root_dev == ikey.dev && cfg->root_ino == ino)
			cfg->root_ino = 0;
		struct inode_key *next = bpf_map_lookup_elem(&guard_root_next, &owner);
		if (next && next->dev == ikey.dev) // compare-and-swap: a save may be replacing it
			__sync_val_compare_and_swap(&next->ino, ino, 0);
	}
	return 0;
}

// guard_bprm_committed clears taint when the process exec'd an image this guard doesn't whitelist.
// Taint = holds this resource's secrets in memory; it's inherited across fork but must not survive
// exec (the address space is discarded), else every descendant of e.g. the Steam client (Proton,
// helpers, the game) stays "holding credentials" and desktop tools (GameMode, PipeWire, Wine's
// wineserver) are refused.
//
// Runs at bprm_committed_creds, after the point of no return: clearing earlier
// (bprm_check_security) would fail open, since a failed exec leaves the OLD secret-holding image
// running untainted.
//
// A whitelisted image stays tainted (marked in bprm_check_security; it may read the resource from
// its first instruction). What still crosses an exec: open fds (stay guarded; each read is
// whitelist-checked) and argv/envp (data the whitelisted parent chose to pass, outside taint's
// scope).
SEC("lsm/bprm_committed_creds")
int guard_bprm_committed(unsigned long long *ctx)
{
	proc_settle((struct task_struct *)bpf_get_current_task());
	exe_stamp_exec();

	struct proc_key pk;
	current_key(&pk);
	__u64 *taint_res = bpf_map_lookup_elem(&guard_tainted_pids, &pk);
	if (!taint_res)
		return 0;
	__u32 res = *taint_res;

	struct linux_binprm *bprm = (struct linux_binprm *)ctx[0];
	if (!bprm)
		return 0;
	struct file *file = NULL;
	bpf_probe_read_kernel(&file, sizeof(file), &bprm->file);
	if (!file)
		return 0; // unresolvable image: keep the taint (fail closed)
	struct inode *inode = NULL;
	bpf_probe_read_kernel(&inode, sizeof(inode), &file->f_inode);
	if (!inode)
		return 0;
	struct inode_key ik = {};
	bpf_probe_read_kernel(&ik.ino, sizeof(ik.ino), &inode->i_ino);
	ik.dev = inode_dev((__u64)inode);

	// A multicall's applet is attested only after this hook (guard_exec_applet): keep the taint
	// while any of its applets is whitelisted (userspace unions them under the real key).
	if (bpf_map_lookup_elem(&guard_multicall, &ik) && bpf_map_lookup_elem(&guard_exe_union, &ik))
		return 0;

	// Keep the taint while the new image may still read what the process holds: judged by the
	// owning resource's whitelist, or — for content from several resources (GLOBAL, a taint set) —
	// by whether ANY resource allows it. A set's whitelist is an intersection: clearing on it would
	// drop protection a separate per-resource guard kept.
	struct res_config *tcfg = bpf_map_lookup_elem(&guard_res_config, &res);
	if (res == GUARD_RES_GLOBAL || (tcfg && tcfg->taint_set)) {
		if (bpf_map_lookup_elem(&guard_exe_union, &ik))
			return 0;
	} else {
		struct res_inode_key rik = {};
		rik.res_id = res;
		rik.ino = ik;
		__u8 *action = bpf_map_lookup_elem(&guard_exe_actions, &rik);
		if (is_allow_action(action))
			return 0; // a whitelisted image may read the resource: stays tainted
	}

	bpf_map_delete_elem(&guard_tainted_pids, &pk);
	return 0;
}

// mc_at keeps the mask in the code: clang drops one it can prove redundant, which a 6.5 verifier can't.
static __always_inline long mc_at(long i)
{
	barrier_var(i);
	return i & (MAX_PATH - 1);
}

// mc_basename copies the last '/'-separated component of the string read into s (n: the read's
// return, NUL included) into name, NUL-padded. 0 when it is empty, too long for name, or the read
// may have been truncated: such an exec gets no applet.
static __always_inline int mc_basename(const char *s, long n, char *name)
{
	if (n <= 1 || n >= MAX_PATH)
		return 0;
	long len = n - 1;
	long start = -1;
	for (int k = 1; k <= MC_NAME; k++) {
		long idx = len - k;
		if (idx < 0) {
			start = 0;
			break;
		}
		if (s[mc_at(idx)] == '/') {
			start = idx + 1;
			break;
		}
	}
	long blen = len - start;
	if (start < 0 || blen <= 0 || blen >= MC_NAME)
		return 0;
	for (int k = 0; k < MC_NAME; k++)
		name[k] = k < blen ? s[mc_at(start + k)] : 0;
	return 1;
}

// guard_exec_applet attests which applet a multicall exec runs, before any of its code does. uutils
// takes the applet from the basename of AT_EXECFN (bprm->filename) or of argv[0], by rules that vary
// between builds; when both basenames are the same applet name every rule picks it, so that is the
// only exec tagged with it. Anything else (exec -a, fexecve, a script, a suffix name like gcat, the
// coreutils name with argv[1]) stays MC_TAG_NONE, which no row admits.
SEC("tp_btf/sched_process_exec")
int guard_exec_applet(unsigned long long *ctx)
{
	struct task_struct *p = (struct task_struct *)ctx[0];
	struct linux_binprm *bprm = (struct linux_binprm *)ctx[2];
	if (!p || !bprm)
		return 0;
	struct file *file = NULL;
	bpf_probe_read_kernel(&file, sizeof(file), &bprm->file);
	if (!file)
		return 0;
	struct inode *inode = NULL;
	bpf_probe_read_kernel(&inode, sizeof(inode), &file->f_inode);
	if (!inode)
		return 0;
	struct inode_key real = {};
	bpf_probe_read_kernel(&real.ino, sizeof(real.ino), &inode->i_ino);
	real.dev = inode_dev((__u64)inode);
	if (!bpf_map_lookup_elem(&guard_multicall, &real))
		return 0;

	struct proc_key pk;
	current_key(&pk);
	struct exec_stamp *st = bpf_map_lookup_elem(&exe_stamps, &pk);
	if (!st)
		return 0;
	// A script or binfmt_misc image runs with an argv the kernel rewrote.
	const char *filename = NULL, *interp = NULL;
	bpf_probe_read_kernel(&filename, sizeof(filename), &bprm->filename);
	bpf_probe_read_kernel(&interp, sizeof(interp), &bprm->interp);
	if (!filename || filename != interp)
		return 0;

	__u32 z = 0;
	struct mc_scratch *s = bpf_map_lookup_elem(&mc_scratch, &z);
	if (!s)
		return 0;
	s->execfn.exe = real;
	s->argv0.exe = real;
	long n = bpf_probe_read_kernel_str(s->path, MAX_PATH, filename);
	if (!mc_basename(s->path, n, s->execfn.name))
		return 0;
	struct mm_struct *mm = BPF_CORE_READ(p, mm);
	if (!mm)
		return 0;
	unsigned long arg_start = BPF_CORE_READ(mm, arg_start);
	n = bpf_probe_read_user_str(s->path, MAX_PATH, (void *)arg_start);
	if (!mc_basename(s->path, n, s->argv0.name))
		return 0;
	__u64 *a = (__u64 *)s->argv0.name, *b = (__u64 *)s->execfn.name;
	if (a[0] != b[0] || a[1] != b[1])
		return 0;
	__u32 *tag = bpf_map_lookup_elem(&guard_multicall_names, &s->execfn);
	if (tag)
		st->tag = *tag;
	return 0;
}

// Fork (proc_state.h): the child runs its parent's image and inherits its address space, guarded
// content included, so it gets the exec stamp and the taint.
static __always_inline int proc_snapshot(struct task_struct *parent, __u64 child)
{
	struct stamp_pend p = {};
	stamp_snapshot(parent, child, &p);
	__u32 res = taint_of(parent);
	p.taint = res == GUARD_RES_NONE ? 0 : (__u64)res + 1;
	return bpf_map_update_elem(&stamp_pending, &child, &p, BPF_ANY);
}

// A process settles before its first thread, so an exec by another thread than the leader finds its
// rows. A fork whose state can't be recorded is refused.
SEC("lsm/task_alloc")
int guard_task_alloc(unsigned long long *ctx)
{
	__u64 child = ctx[0];
	struct task_struct *cur = (struct task_struct *)bpf_get_current_task();
	if (is_kthread(cur)) {
		bpf_map_delete_elem(&stamp_pending, &child);
		return 0;
	}
	int unsettled = proc_settle(cur);
	if (ctx[1] & CLONE_THREAD)
		return unsettled ? -EAGAIN : 0;
	return proc_snapshot(cur, child) ? -EAGAIN : 0;
}

SEC("tp_btf/sched_process_fork")
int guard_sched_process_fork(unsigned long long *ctx)
{
	struct task_struct *parent = (struct task_struct *)ctx[0];
	struct task_struct *child = (struct task_struct *)ctx[1];
	if (!parent || !child || !leads(child))
		return 0;
	__u64 ptr = (__u64)child;
	// No snapshot: forked while task_alloc wasn't attached.
	if (!bpf_map_lookup_elem(&stamp_pending, &ptr) && !is_kthread(parent) && proc_snapshot(parent, ptr)) {
		struct proc_key k;
		proc_key_of(child, &k);
		exe_stamp_lost(&k);
		count_degrade(1);
		return 0;
	}
	proc_settle(child);
	return 0;
}

// guard_carry_taint gives the taint of a retired slot to its reload replacement, by swap: a taint
// merged meanwhile keeps its value. Run by userspace (Guard.AdoptTaint).
struct taint_carry {
	__u32 from;
	__u32 to;
};

static long carry_row(struct bpf_map *map, struct proc_key *k, __u64 *val, struct taint_carry *c)
{
	__sync_val_compare_and_swap(val, c->from, c->to);
	return 0;
}

static long carry_pending(struct bpf_map *map, __u64 *k, struct stamp_pend *p, struct taint_carry *c)
{
	__sync_val_compare_and_swap(&p->taint, (__u64)c->from + 1, (__u64)c->to + 1);
	return 0;
}

// guard_owner: the process that attached these guards, while it exists. Pinned with them: a later process
// admits itself under what a killed daemon left only once this is empty (guard.LeftGuards). By the kernel's
// own key: a pid means nothing to a reader in another pid namespace, or once it is reused.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__type(key, struct proc_key);
	__type(value, __u8);
} guard_owner SEC(".maps");

SEC("syscall")
int guard_own(void *ctx)
{
	struct proc_key k;
	__u8 one = 1;
	current_key(&k);
	return bpf_map_update_elem(&guard_owner, &k, &one, BPF_ANY) ? 1 : 0;
}

SEC("syscall")
int guard_carry_taint(struct taint_carry *arg)
{
	struct taint_carry c = {.from = arg->from, .to = arg->to};
	// Snapshots first: one settled in between becomes a row the second walk sees.
	bpf_for_each_map_elem(&stamp_pending, carry_pending, &c, 0);
	bpf_for_each_map_elem(&guard_tainted_pids, carry_row, &c, 0);
	return 0;
}

// Per task, threads and failed forks included (leads): only the leader takes the rows with it, or a
// thread's exit would strip a running process's taint and reopen process_vm_readv/ptrace.
SEC("lsm/task_free")
int guard_task_free(unsigned long long *ctx)
{
	struct task_struct *task = (struct task_struct *)ctx[0];
	if (!task)
		return 0;
	__u64 ptr = (__u64)task;
	bpf_map_delete_elem(&stamp_pending, &ptr);
	if (!leads(task))
		return 0;
	struct proc_key k;
	proc_key_of(task, &k);
	bpf_map_delete_elem(&guard_tainted_pids, &k);
	bpf_map_delete_elem(&exe_stamps, &k);
	bpf_map_delete_elem(&guard_perf_watched, &k);
	bpf_map_delete_elem(&guard_owner, &k);
	// Keyed by host tgid only while the daemon is in the init pid namespace; otherwise a dead
	// process's row stays until its key's next connect, and its htgid's stamp no longer matches.
	__u32 tgid = k.tgid;
	struct bus_conn *bc = bpf_map_lookup_elem(&guard_bus_conns, &tgid);
	if (bc && bc->start == k.start && bc->htgid == tgid)
		bpf_map_delete_elem(&guard_bus_conns, &tgid);
	return 0;
}

// The inode_* run of judge_unlink / judge_rename, then superseded keys (exe_supersede.h): a whitelisted
// binary losing its last link. Separate programs, so guard_path_rename's verifier budget is untouched.
SEC("lsm/inode_unlink")
int guard_inode_unlink(unsigned long long *ctx)
{
	struct dentry *dentry = (struct dentry *)ctx[1];
	if (!dentry)
		return 0;
	int ret = judge_unlink(dentry_dir(dentry), dentry, true);
	if (ret)
		return ret;
	if (note_left_behind(dentry))
		return -EPERM;
	struct inode *inode = dentry_inode(dentry);
	struct inode_key k = {};
	if (!exe_last_link_key(inode, &k) || !bpf_map_lookup_elem(&guard_exe_union, &k))
		return 0;
	return deny_if(exe_note_supersede(&k, 0));
}

// A rename over a file unlinks the victim with no inode_unlink. The hook carries no flags: for
// RENAME_EXCHANGE it runs once per side, marking a whitelisted side that keeps its link (stricter:
// later execs of it are refused), and one with other names as left behind.
SEC("lsm/inode_rename")
int guard_inode_rename(unsigned long long *ctx)
{
	struct dentry *old_dentry = (struct dentry *)ctx[1];
	struct dentry *new_dentry = (struct dentry *)ctx[3];
	if (!old_dentry || !new_dentry)
		return 0;
	int ret = judge_rename(dentry_dir(old_dentry), old_dentry, dentry_dir(new_dentry), new_dentry, 0, true);
	if (ret)
		return ret;
	settle_moved(old_dentry, new_dentry);
	if (note_left_behind(new_dentry))
		return -EPERM;
	struct inode *victim = dentry_inode(new_dentry);
	struct inode_key k = {};
	if (!exe_last_link_key(victim, &k) || !bpf_map_lookup_elem(&guard_exe_union, &k))
		return 0;
	return deny_if(exe_note_supersede(&k, 0));
}

// guard_refuse_traced marks code-suspect every process running a whitelisted image under a perf event, or
// a tracer that image's whitelist doesn't admit (a code-suspect one never): attached before the image was
// whitelisted, it would read all the process reads from then on, through no further hook. Run by
// userspace between the image's guard_exe_union row, which refuses later attaches, and its first ALLOW
// row. Writes each marked tgid.
SEC("iter/task")
int guard_refuse_traced(struct bpf_iter__task *ctx)
{
	struct task_struct *task = ctx->task;
	if (!task)
		return 0;
	int watched = perf_watched(task);
	if (!watched && !BPF_CORE_READ(task, ptrace))
		return 0;
	struct inode_key exe = {};
	if (!get_task_exe_inode(task, &exe))
		return 0;
	__u32 *res = bpf_map_lookup_elem(&guard_exe_union, &exe);
	if (!res)
		return 0;
	struct task_struct *tracer = BPF_CORE_READ(task, parent);
	struct res_inode_key tk = {};
	if (!watched && tracer && !suspect_of(tracer) && get_task_exe_inode(tracer, &tk.ino)) {
		tk.res_id = *res | (0U - (__u32)exe_refused(tracer, &tk.ino));
		if (is_allow_action(bpf_map_lookup_elem(&guard_exe_actions, &tk)))
			return 0;
	}
	struct proc_key k;
	proc_key_of(task, &k);
	__u32 failed = suspect_set(&k, SUSPECT_PRELOAD) ? 1U << 31 : 0;
	__u32 out = k.tgid | failed;
	bpf_seq_write(ctx->meta->seq, &out, sizeof(out));
	return 0;
}
