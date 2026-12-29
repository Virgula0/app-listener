#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "inode_dev.h"

#define MAX_PATH 256
#define MON_PROT_EXEC 0x4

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
	// EVENT_EXEC names a new executable (path = its file, dest = bprm->filename) so userspace can
	// map exe_dev/exe_ino to a path after a short-lived process exited. Never a file access.
	EVENT_EXEC,
};

// probe_id (struct event.probe): the kernel function whose probe emitted the event, its fexit twin
// included. Order MUST match monitor.probeNames (TestProbeNamesMatchBPF checks it).
enum probe_id {
	PROBE_NONE,
	PROBE_VFS_OPEN,
	PROBE_VFS_READ,
	PROBE_VFS_WRITE,
	PROBE_VFS_READV,
	PROBE_VFS_COPY_FILE_RANGE,
	PROBE_DO_SPLICE,
	PROBE_DUNDER_DO_SPLICE,
	PROBE_DO_SPLICE_DIRECT,
	PROBE_SPLICE_FILE_RANGE,
	PROBE_DO_SENDFILE,
	PROBE_SPLICE_FILE_TO_PIPE,
	PROBE_VFS_ITER_READ,
	PROBE_IO_READ,
	PROBE_IO_WRITE,
	PROBE_SECURITY_MMAP_FILE,
	PROBE_SECURITY_FILE_MPROTECT,
	PROBE_SECURITY_PATH_MKNOD,
	PROBE_SECURITY_INODE_GETATTR,
	PROBE_SECURITY_INODE_GETXATTR,
	PROBE_SECURITY_INODE_LISTXATTR,
	PROBE_SECURITY_UNIX_STREAM_CONNECT,
	PROBE_SECURITY_UNIX_MAY_SEND,
	PROBE_SECURITY_FILE_PERMISSION,
	PROBE_SECURITY_FILE_TRUNCATE,
	PROBE_SCHED_PROCESS_EXEC,
	PROBE_VFS_MKDIR,
	PROBE_VFS_RMDIR,
	PROBE_VFS_UNLINK,
	PROBE_VFS_RENAME,
	PROBE_VFS_SYMLINK,
	PROBE_VFS_LINK,
	PROBE_NOTIFY_CHANGE,
	PROBE_VFS_SETXATTR,
	PROBE_VFS_REMOVEXATTR,
	PROBE_VFS_MKNOD,
	PROBE_VFS_READLINK,
	PROBE_DO_FACCESSAT,
	PROBE_SYS_ENTER_MMAP,
	// A rename's replaced inode when it is the renaming process's own exe (trace_vfs_rename).
	PROBE_VFS_RENAME_VICTIM,
	// vfs_open inside do_handle_open (fexit_vfs_open).
	PROBE_OPEN_BY_HANDLE_AT,
	PROBE_SECURITY_INODE_SET_ACL,
	PROBE_SECURITY_INODE_GET_ACL,
	PROBE_SECURITY_INODE_REMOVE_ACL,
	PROBE_SECURITY_INODE_FILE_GETATTR,
	PROBE_SECURITY_INODE_FILE_SETATTR,
	PROBE_SECURITY_PATH_NOTIFY,
};

struct event {
	__u32 pid;
	__u32 uid;
	__u32 gid;
	__u32 type;
	__u32 fd;
	__u32 probe; // enum probe_id
	char comm[16];
	char path[MAX_PATH];
	char dest[MAX_PATH];
	// Identity of the dentry the kernel paths were walked from; dev == 0 means path/dest are
	// user strings. read_path stops at the superblock root, so userspace maps (dev, path) to
	// the mount through /proc/self/mountinfo, whose major:minor is this same kernel s_dev.
	__u32 dev;
	__u32 mode;
	__u64 ino;
	// The calling process's executable (mm->exe_file), keyed as the guard keys it (inode_dev);
	// 0/0 for kernel threads.
	__u64 exe_dev;
	__u64 exe_ino;
	// prot of an mmap/mprotect event (MON_PROT_EXEC = a code mapping); 0 otherwise.
	__u32 prot;
	__u32 pad2;
	// bytes: a read/write-class call's return value (fexit programs only): the size transferred,
	// or -errno when it failed. 0 = not known (entry probes, every other event).
	__s64 bytes;
	// start_time: the process's (group leader's) start_boottime; ktime: CLOCK_BOOTTIME now.
	__u64 start_time;
	__u64 ktime;
	// file_dev: the walked dentry's inode keyed like exe_dev (inode_dev: stat's device, btrfs
	// subvolume included), with ino the file's identity; 0 for user-string events.
	__u64 file_dev;
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} rb SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, char[MAX_PATH]);
} tmp_buf SEC(".maps");

// ringbuf_drops and lineage_drops count records lost to a full rb and lineage_rb (Monitor.Drops).
// Globals, not a map lookup: no NULL branch at the ~40 inlined reservation sites (verifier cost).
volatile __u64 ringbuf_drops;
volatile __u64 lineage_drops;

static __always_inline void count_drop(void)
{
	__sync_fetch_and_add(&ringbuf_drops, 1);
}

// own_ns_dev/own_ns_ino/own_tgid name the loading process in its own pid namespace (0 = unset):
// its events are skipped before reserving, counted in own_skipped. A namespaced getpid() is not
// the tgid BPF sees, so a raw tgid compare would skip some other host process instead.
const volatile __u64 own_ns_dev;
const volatile __u64 own_ns_ino;
const volatile __u32 own_tgid;
volatile __u64 own_skipped;
// own_kernel_tgid: the loader's tgid as every event's pid field reports it (Monitor.OwnPID).
volatile __u32 own_kernel_tgid;

static __always_inline bool is_own(void)
{
	struct bpf_pidns_info ns = {};
	if (!own_tgid || bpf_get_ns_current_pid_tgid(own_ns_dev, own_ns_ino, &ns, sizeof(ns)))
		return false;
	if (ns.tgid != own_tgid)
		return false;
	__sync_fetch_and_add(&own_skipped, 1);
	own_kernel_tgid = bpf_get_current_pid_tgid() >> 32;
	return true;
}

// dentry_dev is dentry's inode_dev, 0 without an inode. Called before the ringbuf reservation, as
// task_exe is.
static __always_inline __u64 dentry_dev(struct dentry *dentry)
{
	struct inode *inode = NULL;
	if (!dentry || bpf_probe_read_kernel(&inode, sizeof(inode), &dentry->d_inode) || !inode)
		return 0;
	return inode_dev((__u64)inode);
}

static __always_inline void fill_identity(struct event *e, struct dentry *dentry, __u64 file_dev)
{
	e->dev = 0;
	e->mode = 0;
	e->ino = 0;
	e->file_dev = file_dev;
	if (!dentry)
		return;
	e->dev = BPF_CORE_READ(dentry, d_sb, s_dev);
	struct inode *inode = BPF_CORE_READ(dentry, d_inode);
	if (!inode)
		return;
	e->ino = BPF_CORE_READ(inode, i_ino);
	e->mode = BPF_CORE_READ(inode, i_mode);
}

struct exe_id {
	__u64 dev;
	__u64 ino;
};

// task_exe reads task's exe identity; 0/0 without an mm. Called before the ringbuf reservation:
// inode_dev is a global function.
static __always_inline void task_exe(struct task_struct *task, struct exe_id *id)
{
	struct mm_struct *mm = NULL;
	struct file *exe = NULL;
	struct inode *inode = NULL;

	if (!task || bpf_probe_read_kernel(&mm, sizeof(mm), &task->mm) || !mm)
		return;
	if (bpf_probe_read_kernel(&exe, sizeof(exe), &mm->exe_file) || !exe)
		return;
	if (bpf_probe_read_kernel(&inode, sizeof(inode), &exe->f_inode) || !inode)
		return;
	bpf_probe_read_kernel(&id->ino, sizeof(id->ino), &inode->i_ino);
	id->dev = inode_dev((__u64)inode);
}

static __always_inline void current_exe(struct exe_id *id)
{
	task_exe((struct task_struct *)bpf_get_current_task(), id);
}

static __always_inline __u64 proc_start_time(struct task_struct *task)
{
	return BPF_CORE_READ(task, group_leader, start_boottime);
}

// reserve_with reserves an event for the caller's exe id and start time, read before: no global
// function may run while a reservation is held.
static __always_inline struct event *reserve_with(__u32 type, __u32 fd, __u32 prot, __u32 probe,
						  const struct exe_id *id, __u64 start)
{
	if (type != EVENT_EXEC && is_own())
		return NULL;
	struct event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) {
		count_drop();
		return NULL;
	}

	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->gid = (bpf_get_current_uid_gid() >> 32) & 0xFFFFFFFF;
	e->type = type;
	e->fd = fd;
	e->probe = probe;
	e->exe_dev = id->dev;
	e->exe_ino = id->ino;
	e->prot = prot;
	e->pad2 = 0;
	e->bytes = 0;
	e->start_time = start;
	e->ktime = bpf_ktime_get_boot_ns();
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	return e;
}

static __always_inline struct event *reserve_event(__u32 type, __u32 fd, __u32 prot, __u32 probe)
{
	struct exe_id id = {};
	current_exe(&id);
	__u64 start = proc_start_time((struct task_struct *)bpf_get_current_task());
	return reserve_with(type, fd, prot, probe, &id, start);
}

static __always_inline int emit_user(__u32 type, __u32 fd, const char *path, const char *dest, __u32 prot,
				     __u32 probe)
{
	struct event *e = reserve_event(type, fd, prot, probe);
	if (!e)
		return 0;

	fill_identity(e, NULL, 0);

	if (path)
		bpf_probe_read_user_str(e->path, sizeof(e->path), path);
	else
		e->path[0] = '\0';

	if (dest)
		bpf_probe_read_user_str(e->dest, sizeof(e->dest), dest);
	else
		e->dest[0] = '\0';

	bpf_ringbuf_submit(e, 0);
	return 0;
}

static __always_inline int emit_event(__u32 type, __u32 fd, const char *path, const char *dest, __u32 probe)
{
	return emit_user(type, fd, path, dest, 0, probe);
}

static __always_inline int emit_kern(__u32 type, __u32 fd, const char *path, const char *dest,
				     struct dentry *dentry, __u32 prot, __s64 bytes, __u32 probe)
{
	__u64 file_dev = dentry_dev(dentry);
	struct event *e = reserve_event(type, fd, prot, probe);
	if (!e)
		return 0;

	fill_identity(e, dentry, file_dev);
	e->bytes = bytes;

	if (path)
		bpf_probe_read_kernel_str(e->path, sizeof(e->path), path);
	else
		e->path[0] = '\0';

	if (dest)
		bpf_probe_read_kernel_str(e->dest, sizeof(e->dest), dest);
	else
		e->dest[0] = '\0';

	bpf_ringbuf_submit(e, 0);
	return 0;
}

static __always_inline int emit_event_kern(__u32 type, __u32 fd, const char *path, const char *dest,
					   struct dentry *dentry, __u32 probe)
{
	return emit_kern(type, fd, path, dest, dentry, 0, 0, probe);
}

// VFS-level kprobes: catch open/read/write from the common syscall families (normal syscalls,
// execve, sendfile, splice, copy_file_range, open_by_handle_at). io_uring bypasses the vfs_*
// helpers and is handled by the io_read/io_write kprobes below.
//
// The dentry tree is walked manually because bpf_d_path isn't available in non-sleepable
// kprobe/fentry programs (vfs_open/read/write aren't sleepable).
//
// vfs_open: ALL opens. vfs_read: ALL reads. vfs_write: ALL writes.

static __always_inline long read_path(struct dentry *dentry, char *buf, int buf_size)
{
	char tmp[64];
	int pos = buf_size - 1;
	buf[pos & (MAX_PATH - 1)] = '\0';

	// A superblock root (e.g. a tmpfs mountpoint) is named "/": emit it. Pipe, socket and
	// anon-inode dentries are parentless too but named otherwise; they stay dropped.
	struct dentry *root_parent;
	struct qstr root_q;
	if (dentry && !bpf_probe_read_kernel(&root_parent, sizeof(root_parent), &dentry->d_parent) &&
	    root_parent == dentry &&
	    !bpf_probe_read_kernel(&root_q, sizeof(root_q), &dentry->d_name) && root_q.len == 1) {
		char root_name = 0;
		bpf_probe_read_kernel(&root_name, 1, root_q.name);
		if (root_name == '/') {
			buf[(pos - 1) & (MAX_PATH - 1)] = '/';
			return pos - 1;
		}
	}

	#pragma unroll
	for (int i = 0; i < 48; i++) {
		if (!dentry)
			break;

		struct dentry *d_parent;
		if (bpf_probe_read_kernel(&d_parent, sizeof(d_parent), &dentry->d_parent))
			break;
		if (d_parent == dentry || !d_parent)
			break;

		struct qstr d_name;
		if (bpf_probe_read_kernel(&d_name, sizeof(d_name), &dentry->d_name))
			break;

		const unsigned char *name_ptr;
		if (bpf_probe_read_kernel(&name_ptr, sizeof(name_ptr), &d_name.name))
			break;

		long ret = bpf_probe_read_kernel_str(tmp, sizeof(tmp), name_ptr);
		if (ret <= 1)
			break;

		int name_len = ret - 1;

		if (pos < name_len)
			break;

		pos -= name_len;

		#pragma unroll
		for (int j = 0; j < 64; j++) {
			if (j >= name_len) break;
			buf[(pos + j) & (MAX_PATH - 1)] = tmp[j];
		}

		if (pos <= 0)
			break;

		pos--;
		buf[pos & (MAX_PATH - 1)] = '/';

		dentry = d_parent;
	}

	return pos < buf_size - 1 ? pos : -1;
}

static void fill_path(struct dentry *dentry, char *out)
{
	if (!dentry) {
		out[0] = '\0';
		return;
	}
	__u32 key = 0;
	char *buf = bpf_map_lookup_elem(&tmp_buf, &key);
	if (!buf) {
		out[0] = '\0';
		return;
	}

	long off = read_path(dentry, buf, MAX_PATH);

	if (off >= 0 && off < MAX_PATH) {
		bpf_probe_read_kernel_str(out, MAX_PATH, buf + off);
	} else {
		out[0] = '\0';
	}
}

// handle_tids marks a thread inside do_handle_open: its vfs_open is reported by fexit_vfs_open, with
// the call's result, instead of by trace_vfs_open. do_handle_open, not the syscall's tracepoint,
// which misses 32-bit callers. handle_opens (Monitor WithHandleOpens) compiles the lookup in.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);
	__type(value, __u8);
} handle_tids SEC(".maps");

const volatile bool handle_opens;

static __always_inline bool in_handle_open(void)
{
	__u64 tid = bpf_get_current_pid_tgid();
	return bpf_map_lookup_elem(&handle_tids, &tid) != NULL;
}

SEC("kprobe/vfs_open")
int trace_vfs_open(struct pt_regs *ctx)
{
	struct path *path = (struct path *)PT_REGS_PARM1(ctx);
	if ((handle_opens && in_handle_open()) || is_own() || !path)
		return 0;

	struct dentry *dentry;
	if (bpf_probe_read_kernel(&dentry, sizeof(dentry), &path->dentry))
		return 0;
	if (!dentry)
		return 0;

	char buf[MAX_PATH] = {};
	long off = read_path(dentry, buf, sizeof(buf));
	if (off < 0)
		return 0;

	return emit_event_kern(EVENT_OPEN, 0, buf + off, NULL, dentry, PROBE_VFS_OPEN);
}

// emit_file: a read/write-class event on file. The entry kprobes pass bytes 0 (unknown); their
// fexit twins below pass the call's return value. NewMonitor attaches the twin where it can.
static __always_inline int emit_file(__u32 type, struct file *file, __s64 bytes, __u32 probe)
{
	struct dentry *dentry = NULL;
	if (is_own() || !file || bpf_probe_read_kernel(&dentry, sizeof(dentry), &file->f_path.dentry) ||
	    !dentry)
		return 0;

	char buf[MAX_PATH] = {};
	long off = read_path(dentry, buf, sizeof(buf));
	if (off < 0)
		return 0;

	return emit_kern(type, 0, buf + off, NULL, dentry, 0, bytes, probe);
}

SEC("kprobe/vfs_read")
int trace_vfs_read(struct pt_regs *ctx)
{
	return emit_file(EVENT_READ, (struct file *)PT_REGS_PARM1(ctx), 0, PROBE_VFS_READ);
}

SEC("kprobe/vfs_write")
int trace_vfs_write(struct pt_regs *ctx)
{
	return emit_file(EVENT_WRITE, (struct file *)PT_REGS_PARM1(ctx), 0, PROBE_VFS_WRITE);
}

// Additional VFS kprobes for syscalls that bypass vfs_read/vfs_write:
//   vfs_readv             - readv, preadv (modern kernels)
//   vfs_copy_file_range   - copy_file_range
//   do_splice             - splice (when in is a file)
//   do_splice_direct      - sendfile (via do_sendfile -> do_splice_direct)
//   security_mmap_file    - mmap (kprobe alternative to tracepoint)

SEC("kprobe/vfs_readv")
int trace_vfs_readv(struct pt_regs *ctx)
{
	return emit_file(EVENT_READ, (struct file *)PT_REGS_PARM1(ctx), 0, PROBE_VFS_READV);
}

SEC("kprobe/vfs_copy_file_range")
int trace_vfs_copy_file_range(struct pt_regs *ctx)
{
	return emit_file(EVENT_READ, (struct file *)PT_REGS_PARM1(ctx), 0, PROBE_VFS_COPY_FILE_RANGE);
}

SEC("kprobe/do_splice")
int trace_do_splice(struct pt_regs *ctx)
{
	return emit_file(EVENT_READ, (struct file *)PT_REGS_PARM1(ctx), 0, PROBE_DO_SPLICE);
}

SEC("kprobe/do_splice_direct")
int trace_do_splice_direct(struct pt_regs *ctx)
{
	return emit_file(EVENT_READ, (struct file *)PT_REGS_PARM1(ctx), 0, PROBE_DO_SPLICE_DIRECT);
}

SEC("kprobe/splice_file_range")
int trace_splice_file_range(struct pt_regs *ctx)
{
	return emit_file(EVENT_READ, (struct file *)PT_REGS_PARM1(ctx), 0, PROBE_SPLICE_FILE_RANGE);
}

// file_of_fd resolves fd in the current task's fd table via CO-RE; NULL when it can't.
static __always_inline struct file *file_of_fd(int fd)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct files_struct *files = NULL;
	struct fdtable *fdt = NULL;
	struct file **fd_array = NULL;
	struct file *file = NULL;
	int max_fds = 0;

	if (!task || bpf_probe_read_kernel(&files, sizeof(files), &task->files) || !files)
		return NULL;
	if (bpf_probe_read_kernel(&fdt, sizeof(fdt), &files->fdt) || !fdt)
		return NULL;
	if (bpf_probe_read_kernel(&max_fds, sizeof(max_fds), &fdt->max_fds) || fd < 0 || fd >= max_fds)
		return NULL;
	if (bpf_probe_read_kernel(&fd_array, sizeof(fd_array), &fdt->fd) || !fd_array)
		return NULL;
	if (bpf_probe_read_kernel(&file, sizeof(file), &fd_array[fd]))
		return NULL;
	return file;
}

// do_sendfile: fallback for sendfile into a pipe (splice_file_to_pipe), used only when the
// sendfile_tids trio below can't attach; resolves in_fd before the kernel does, so it races dup2.
SEC("kprobe/do_sendfile")
int trace_do_sendfile(struct pt_regs *ctx)
{
	return emit_file(EVENT_READ, file_of_fd((int)PT_REGS_PARM2(ctx)), 0, PROBE_DO_SENDFILE);
}

// vfs_iter_read: catch-all for read-like operations on newer kernels.
SEC("kprobe/vfs_iter_read")
int trace_vfs_iter_read(struct pt_regs *ctx)
{
	return emit_file(EVENT_READ, (struct file *)PT_REGS_PARM1(ctx), 0, PROBE_VFS_ITER_READ);
}

// io_uring read/write. io_uring does NOT go through vfs_read/vfs_readv/vfs_iter_read (its path is
// io_read() -> call_read_iter() -> f_op->read_iter(), mirrored for writes), so every vfs_* kprobe
// above misses a READV/WRITEV on a watched file. io_read()/io_write() take the request as arg1;
// io_kiocb.file (first member of an anonymous union) is the already-resolved target. Runs inline in
// the submitter, or in an io-wq worker sharing the owner's tgid, so the pid is the real process
// either way.
static __always_inline struct file *io_req_file(struct io_kiocb *req)
{
	struct file *file = NULL;
	if (!req || bpf_probe_read_kernel(&file, sizeof(file), &req->file))
		return NULL;
	return file;
}

SEC("kprobe/io_read")
int trace_io_read(struct pt_regs *ctx)
{
	return emit_file(EVENT_READ, io_req_file((struct io_kiocb *)PT_REGS_PARM1(ctx)), 0, PROBE_IO_READ);
}

SEC("kprobe/io_write")
int trace_io_write(struct pt_regs *ctx)
{
	return emit_file(EVENT_WRITE, io_req_file((struct io_kiocb *)PT_REGS_PARM1(ctx)), 0, PROBE_IO_WRITE);
}

// fexit twins of the read/write-class kprobes above: the same event, emitted after the call with
// its return value as bytes. Args are read from ctx by index and the return value through
// bpf_get_func_ret, which never depend on the target's arity.
static __always_inline __s64 func_ret(void *ctx)
{
	__u64 ret = 0;
	bpf_get_func_ret(ctx, &ret);
	return (__s64)ret;
}

#define FEXIT_FILE_ARG(prog, fn, type, arg, probe)                                  \
	SEC("fexit/" #fn)                                                           \
	int prog(unsigned long long *ctx)                                           \
	{                                                                           \
		return emit_file(type, (struct file *)ctx[arg], func_ret(ctx), probe); \
	}

FEXIT_FILE_ARG(fexit_vfs_read, vfs_read, EVENT_READ, 0, PROBE_VFS_READ)
FEXIT_FILE_ARG(fexit_vfs_write, vfs_write, EVENT_WRITE, 0, PROBE_VFS_WRITE)
FEXIT_FILE_ARG(fexit_vfs_readv, vfs_readv, EVENT_READ, 0, PROBE_VFS_READV)
FEXIT_FILE_ARG(fexit_vfs_copy_file_range, vfs_copy_file_range, EVENT_READ, 0, PROBE_VFS_COPY_FILE_RANGE)
FEXIT_FILE_ARG(fexit_do_splice, do_splice, EVENT_READ, 0, PROBE_DO_SPLICE)
// __do_splice: bpf2go would name fexit___do_splice like fexit_do_splice.
FEXIT_FILE_ARG(fexit_dunder_do_splice, __do_splice, EVENT_READ, 0, PROBE_DUNDER_DO_SPLICE)
FEXIT_FILE_ARG(fexit_do_splice_direct, do_splice_direct, EVENT_READ, 0, PROBE_DO_SPLICE_DIRECT)
FEXIT_FILE_ARG(fexit_splice_file_range, splice_file_range, EVENT_READ, 0, PROBE_SPLICE_FILE_RANGE)
FEXIT_FILE_ARG(fexit_vfs_iter_read, vfs_iter_read, EVENT_READ, 0, PROBE_VFS_ITER_READ)

// sendfile into a pipe reads through splice_file_to_pipe, which no other probe covers (into
// anything else it is do_splice_direct). Its in is the file do_sendfile's fdget holds across the
// call: in_fd may name another file by fexit (dup2/close from another thread while the pipe is
// full) and the file may be gone after fdput. sendfile_tids marks a thread inside do_sendfile so
// splice(2)'s own splice_file_to_pipe calls, reported by do_splice, aren't reported twice.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);
	__type(value, __u8);
} sendfile_tids SEC(".maps");

// No room for the mark: report now, from the fd table, rather than not at all.
SEC("fentry/do_sendfile")
int fentry_do_sendfile(unsigned long long *ctx)
{
	__u64 tid = bpf_get_current_pid_tgid();
	__u8 one = 1;
	if (bpf_map_update_elem(&sendfile_tids, &tid, &one, BPF_ANY))
		return emit_file(EVENT_READ, file_of_fd((int)ctx[1]), 0, PROBE_DO_SENDFILE);
	return 0;
}

// A sendfile that failed before splice_file_to_pipe (rw_verify_area: the guard's EPERM) is
// reported from the fd table: nothing was read, so a racing dup2 can only misname a failed attempt.
SEC("fexit/do_sendfile")
int fexit_do_sendfile(unsigned long long *ctx)
{
	__u64 tid = bpf_get_current_pid_tgid();
	bpf_map_delete_elem(&sendfile_tids, &tid);
	__s64 ret = func_ret(ctx);
	if (ret < 0)
		return emit_file(EVENT_READ, file_of_fd((int)ctx[1]), ret, PROBE_DO_SENDFILE);
	return 0;
}

SEC("fexit/splice_file_to_pipe")
int fexit_splice_file_to_pipe(unsigned long long *ctx)
{
	__u64 tid = bpf_get_current_pid_tgid();
	if (!bpf_map_lookup_elem(&sendfile_tids, &tid))
		return 0;
	return emit_file(EVENT_READ, (struct file *)ctx[0], func_ret(ctx), PROBE_SPLICE_FILE_TO_PIPE);
}

// No room for the mark: trace_vfs_open reports the open, without the syscall's name.
SEC("fentry/do_handle_open")
int fentry_do_handle_open(unsigned long long *ctx)
{
	__u64 tid = bpf_get_current_pid_tgid();
	__u8 one = 1;
	bpf_map_update_elem(&handle_tids, &tid, &one, BPF_ANY);
	return 0;
}

SEC("fexit/do_handle_open")
int fexit_do_handle_open(unsigned long long *ctx)
{
	__u64 tid = bpf_get_current_pid_tgid();
	bpf_map_delete_elem(&handle_tids, &tid);
	return 0;
}

SEC("fexit/vfs_open")
int fexit_vfs_open(unsigned long long *ctx)
{
	struct path *path = (struct path *)ctx[0];
	struct dentry *dentry = NULL;
	if (!in_handle_open() || is_own() || !path ||
	    bpf_probe_read_kernel(&dentry, sizeof(dentry), &path->dentry) || !dentry)
		return 0;

	char buf[MAX_PATH] = {};
	long off = read_path(dentry, buf, sizeof(buf));
	if (off < 0)
		return 0;

	// vfs_open returns int: only its low 32 bits are defined.
	return emit_kern(EVENT_OPEN, 0, buf + off, NULL, dentry, 0, (int)func_ret(ctx), PROBE_OPEN_BY_HANDLE_AT);
}

#define MON_EAGAIN 11
#define MON_EIOCBQUEUED 529

// io_read/io_write return 0 (IOU_COMPLETE / IOU_OK) when the request completed inline, its result
// in req->cqe.res; -EAGAIN (re-issued: that later call reports it) and -EIOCBQUEUED (completes
// asynchronously) carry no size yet; any other negative is the request's error. int, not long.
static __always_inline __s64 io_bytes(struct io_kiocb *req, int ret)
{
	if (ret > 0 || ret == -MON_EAGAIN || ret == -MON_EIOCBQUEUED)
		return 0;
	if (ret < 0)
		return ret;
	if (!bpf_core_field_exists(req->cqe))
		return 0;
	return BPF_CORE_READ(req, cqe.res);
}

SEC("fexit/io_read")
int fexit_io_read(unsigned long long *ctx)
{
	struct io_kiocb *req = (struct io_kiocb *)ctx[0];
	return emit_file(EVENT_READ, io_req_file(req), io_bytes(req, (int)func_ret(ctx)), PROBE_IO_READ);
}

SEC("fexit/io_write")
int fexit_io_write(unsigned long long *ctx)
{
	struct io_kiocb *req = (struct io_kiocb *)ctx[0];
	return emit_file(EVENT_WRITE, io_req_file(req), io_bytes(req, (int)func_ret(ctx)), PROBE_IO_WRITE);
}

SEC("kprobe/security_mmap_file")
int trace_security_mmap_file(struct pt_regs *ctx)
{
	struct file *file = (struct file *)PT_REGS_PARM1(ctx);
	__u32 prot = (__u32)PT_REGS_PARM2(ctx);
	if (!file)
		return 0;

	struct dentry *dentry;
	if (bpf_probe_read_kernel(&dentry, sizeof(dentry), &file->f_path.dentry))
		return 0;
	if (!dentry)
		return 0;

	char buf[MAX_PATH] = {};
	long off = read_path(dentry, buf, sizeof(buf));
	if (off < 0)
		return 0;

	return emit_kern(EVENT_MMAP, 0, buf + off, NULL, dentry, prot, 0, PROBE_SECURITY_MMAP_FILE);
}

// security_file_mprotect: a file mapping made executable after mmap (some loaders map, then
// mprotect PROT_EXEC). Only that transition is emitted.
SEC("kprobe/security_file_mprotect")
int trace_security_file_mprotect(struct pt_regs *ctx)
{
	struct vm_area_struct *vma = (struct vm_area_struct *)PT_REGS_PARM1(ctx);
	__u32 prot = (__u32)PT_REGS_PARM3(ctx);
	if (!vma || !(prot & MON_PROT_EXEC))
		return 0;

	struct file *file = NULL;
	if (bpf_probe_read_kernel(&file, sizeof(file), &vma->vm_file) || !file)
		return 0;
	struct dentry *dentry = NULL;
	if (bpf_probe_read_kernel(&dentry, sizeof(dentry), &file->f_path.dentry) || !dentry)
		return 0;

	char buf[MAX_PATH] = {};
	long off = read_path(dentry, buf, sizeof(buf));
	if (off < 0)
		return 0;

	return emit_kern(EVENT_MMAP, 0, buf + off, NULL, dentry, prot, 0, PROBE_SECURITY_FILE_MPROTECT);
}

// Record probes (Monitor.AttachRecordProbes): the guard's own LSM chokepoints for what the vfs_*
// probes above miss, so a recording learns every op the guard will judge. path_mknod: O_CREAT
// opens and regular-file mknod (vfs_mknod sees only devices/FIFOs/sockets). file_permission:
// writev, pwritev, splice/sendfile/copy_file_range destinations. file_truncate: ftruncate and
// O_TRUNC opens, which the guard judges as WRITE. inode_getxattr/listxattr: judged as STAT.
// inode_*_acl, inode_file_[gs]etattr: STAT to read, ATTR to change. path_notify: READ.
#define MON_MAY_WRITE 0x2

static __always_inline int emit_dentry(__u32 type, struct dentry *dentry, __u32 probe)
{
	if (!dentry)
		return 0;

	char buf[MAX_PATH] = {};
	long off = read_path(dentry, buf, sizeof(buf));
	if (off < 0)
		return 0;

	return emit_event_kern(type, 0, buf + off, NULL, dentry, probe);
}

SEC("kprobe/security_path_mknod")
int trace_security_path_mknod(struct pt_regs *ctx)
{
	return emit_dentry(EVENT_MKNOD, (struct dentry *)PT_REGS_PARM2(ctx), PROBE_SECURITY_PATH_MKNOD);
}

// stat(2) and fstat: NewMonitor attaches this, not vfs_getattr, which vfs_statx_path inlines on
// some kernels (7.0); vfs_getattr is security_inode_getattr's only caller.
SEC("kprobe/security_inode_getattr")
int trace_security_inode_getattr(struct pt_regs *ctx)
{
	struct path *path = (struct path *)PT_REGS_PARM1(ctx);
	struct dentry *dentry = NULL;
	if (!path || bpf_probe_read_kernel(&dentry, sizeof(dentry), &path->dentry))
		return 0;
	return emit_dentry(EVENT_STAT, dentry, PROBE_SECURITY_INODE_GETATTR);
}

SEC("kprobe/security_inode_getxattr")
int trace_security_inode_getxattr(struct pt_regs *ctx)
{
	return emit_dentry(EVENT_STAT, (struct dentry *)PT_REGS_PARM1(ctx), PROBE_SECURITY_INODE_GETXATTR);
}

SEC("kprobe/security_inode_listxattr")
int trace_security_inode_listxattr(struct pt_regs *ctx)
{
	return emit_dentry(EVENT_STAT, (struct dentry *)PT_REGS_PARM1(ctx), PROBE_SECURITY_INODE_LISTXATTR);
}

SEC("kprobe/security_inode_set_acl")
int trace_security_inode_set_acl(struct pt_regs *ctx)
{
	return emit_dentry(EVENT_ATTR, (struct dentry *)PT_REGS_PARM2(ctx), PROBE_SECURITY_INODE_SET_ACL);
}

SEC("kprobe/security_inode_get_acl")
int trace_security_inode_get_acl(struct pt_regs *ctx)
{
	return emit_dentry(EVENT_STAT, (struct dentry *)PT_REGS_PARM2(ctx), PROBE_SECURITY_INODE_GET_ACL);
}

SEC("kprobe/security_inode_remove_acl")
int trace_security_inode_remove_acl(struct pt_regs *ctx)
{
	return emit_dentry(EVENT_ATTR, (struct dentry *)PT_REGS_PARM2(ctx), PROBE_SECURITY_INODE_REMOVE_ACL);
}

SEC("kprobe/security_inode_file_getattr")
int trace_security_inode_file_getattr(struct pt_regs *ctx)
{
	return emit_dentry(EVENT_STAT, (struct dentry *)PT_REGS_PARM1(ctx), PROBE_SECURITY_INODE_FILE_GETATTR);
}

SEC("kprobe/security_inode_file_setattr")
int trace_security_inode_file_setattr(struct pt_regs *ctx)
{
	return emit_dentry(EVENT_ATTR, (struct dentry *)PT_REGS_PARM1(ctx), PROBE_SECURITY_INODE_FILE_SETATTR);
}

SEC("kprobe/security_path_notify")
int trace_security_path_notify(struct pt_regs *ctx)
{
	struct path *path = (struct path *)PT_REGS_PARM1(ctx);
	struct dentry *dentry = NULL;
	if (!path || bpf_probe_read_kernel(&dentry, sizeof(dentry), &path->dentry))
		return 0;
	return emit_dentry(EVENT_READ, dentry, PROBE_SECURITY_PATH_NOTIFY);
}

// AF_UNIX connect/sendto: the guard's CONNECT, judged on the listener's bound dentry.
static __always_inline int emit_unix_peer(struct sock *peer, __u32 probe)
{
	struct dentry *dentry = NULL;
	if (!peer || bpf_probe_read_kernel(&dentry, sizeof(dentry),
					   &((struct unix_sock *)peer)->path.dentry))
		return 0;
	return emit_dentry(EVENT_CONNECT, dentry, probe);
}

SEC("kprobe/security_unix_stream_connect")
int trace_security_unix_stream_connect(struct pt_regs *ctx)
{
	return emit_unix_peer((struct sock *)PT_REGS_PARM2(ctx), PROBE_SECURITY_UNIX_STREAM_CONNECT);
}

SEC("kprobe/security_unix_may_send")
int trace_security_unix_may_send(struct pt_regs *ctx)
{
	struct socket *other = (struct socket *)PT_REGS_PARM2(ctx);
	struct sock *sk = NULL;
	if (!other || bpf_probe_read_kernel(&sk, sizeof(sk), &other->sk))
		return 0;
	return emit_unix_peer(sk, PROBE_SECURITY_UNIX_MAY_SEND);
}

static __always_inline int emit_file_write(struct file *file, __u32 probe)
{
	struct dentry *dentry = NULL;
	if (!file || bpf_probe_read_kernel(&dentry, sizeof(dentry), &file->f_path.dentry))
		return 0;
	return emit_dentry(EVENT_WRITE, dentry, probe);
}

SEC("kprobe/security_file_permission")
int trace_security_file_permission(struct pt_regs *ctx)
{
	if (!((int)PT_REGS_PARM2(ctx) & MON_MAY_WRITE))
		return 0;
	return emit_file_write((struct file *)PT_REGS_PARM1(ctx), PROBE_SECURITY_FILE_PERMISSION);
}

SEC("kprobe/security_file_truncate")
int trace_security_file_truncate(struct pt_regs *ctx)
{
	return emit_file_write((struct file *)PT_REGS_PARM1(ctx), PROBE_SECURITY_FILE_TRUNCATE);
}

// sched_process_exec runs after the exec succeeded: current's exe identity is the new image.
// tp_btf needs no tracefs (often absent in containers).
SEC("tp_btf/sched_process_exec")
int trace_sched_process_exec(unsigned long long *ctx)
{
	struct linux_binprm *bprm = (struct linux_binprm *)ctx[2];
	if (!bprm)
		return 0;
	struct file *file = NULL;
	if (bpf_probe_read_kernel(&file, sizeof(file), &bprm->file) || !file)
		return 0;
	struct dentry *dentry = NULL;
	if (bpf_probe_read_kernel(&dentry, sizeof(dentry), &file->f_path.dentry) || !dentry)
		return 0;
	const char *filename = NULL;
	bpf_probe_read_kernel(&filename, sizeof(filename), &bprm->filename);

	char buf[MAX_PATH] = {};
	long off = read_path(dentry, buf, sizeof(buf));
	if (off < 0)
		return 0;

	return emit_kern(EVENT_EXEC, 0, buf + off, filename, dentry, 0, 0, PROBE_SCHED_PROCESS_EXEC);
}

// VFS kprobes for metadata operations. They replace tracepoint/syscalls/sys_enter_* because
// tracepoints need debugfs/tracefs, often absent in containers.
//   vfs_mkdir   - mkdir, mkdirat
//   vfs_rmdir   - rmdir, unlinkat(AT_REMOVEDIR)
//   vfs_unlink  - unlink, unlinkat
//   vfs_rename  - rename, renameat2
//   vfs_symlink - symlink, symlinkat
//   vfs_link    - link, linkat
//
// Handlers needing two path buffers (rename, link) use fill_path() with the tmp_buf percpu array to
// stay under the 512-byte BPF stack limit.

SEC("kprobe/vfs_mkdir")
int trace_vfs_mkdir(struct pt_regs *ctx)
{
	struct dentry *dentry = (struct dentry *)PT_REGS_PARM3(ctx);
	if (!dentry)
		return 0;

	char buf[MAX_PATH] = {};
	long off = read_path(dentry, buf, sizeof(buf));
	if (off < 0)
		return 0;

	return emit_event_kern(EVENT_MKDIR, 0, buf + off, NULL, dentry, PROBE_VFS_MKDIR);
}

SEC("kprobe/vfs_rmdir")
int trace_vfs_rmdir(struct pt_regs *ctx)
{
	struct dentry *dentry = (struct dentry *)PT_REGS_PARM3(ctx);
	if (!dentry)
		return 0;

	char buf[MAX_PATH] = {};
	long off = read_path(dentry, buf, sizeof(buf));
	if (off < 0)
		return 0;

	return emit_event_kern(EVENT_DELETE, 0, buf + off, NULL, dentry, PROBE_VFS_RMDIR);
}

SEC("kprobe/vfs_unlink")
int trace_vfs_unlink(struct pt_regs *ctx)
{
	struct dentry *dentry = (struct dentry *)PT_REGS_PARM3(ctx);
	if (!dentry)
		return 0;

	char buf[MAX_PATH] = {};
	long off = read_path(dentry, buf, sizeof(buf));
	if (off < 0)
		return 0;

	return emit_event_kern(EVENT_DELETE, 0, buf + off, NULL, dentry, PROBE_VFS_UNLINK);
}

SEC("kprobe/vfs_rename")
int trace_vfs_rename(struct pt_regs *ctx)
{
	struct renamedata *rd = (struct renamedata *)PT_REGS_PARM1(ctx);
	if (!rd)
		return 0;

	struct dentry *old_dentry, *new_dentry;
	if (bpf_probe_read_kernel(&old_dentry, sizeof(old_dentry), &rd->old_dentry))
		return 0;
	if (bpf_probe_read_kernel(&new_dentry, sizeof(new_dentry), &rd->new_dentry))
		return 0;
	if (!old_dentry || !new_dentry)
		return 0;

	__u64 file_dev = dentry_dev(old_dentry);
	struct event *e = reserve_event(EVENT_RENAME, 0, 0, PROBE_VFS_RENAME);
	if (!e)
		return 0;

	fill_path(old_dentry, e->path);
	fill_path(new_dentry, e->dest);
	fill_identity(e, old_dentry, file_dev);

	bpf_ringbuf_submit(e, 0);
	return 0;
}

// A second program on vfs_rename, with its own verifier budget: a positive new_dentry is the inode
// the rename replaces. When that is the caller's own exe it is reported (Path its name, Dest the
// file moved over it), as an unlink of it would be.
SEC("kprobe/vfs_rename")
int trace_vfs_rename_victim(struct pt_regs *ctx)
{
	struct renamedata *rd = (struct renamedata *)PT_REGS_PARM1(ctx);
	if (!rd)
		return 0;

	struct dentry *old_dentry, *new_dentry;
	if (bpf_probe_read_kernel(&old_dentry, sizeof(old_dentry), &rd->old_dentry))
		return 0;
	if (bpf_probe_read_kernel(&new_dentry, sizeof(new_dentry), &rd->new_dentry))
		return 0;
	if (!old_dentry || !new_dentry)
		return 0;

	__u64 victim_dev = dentry_dev(new_dentry);
	if (!victim_dev)
		return 0;
	struct exe_id id = {};
	current_exe(&id);
	if (BPF_CORE_READ(new_dentry, d_inode, i_ino) != id.ino || victim_dev != id.dev)
		return 0;
	__u64 start = proc_start_time((struct task_struct *)bpf_get_current_task());
	struct event *e = reserve_with(EVENT_RENAME, 0, 0, PROBE_VFS_RENAME_VICTIM, &id, start);
	if (!e)
		return 0;

	fill_path(new_dentry, e->path);
	fill_path(old_dentry, e->dest);
	fill_identity(e, new_dentry, victim_dev);

	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("kprobe/vfs_symlink")
int trace_vfs_symlink(struct pt_regs *ctx)
{
	struct dentry *dentry = (struct dentry *)PT_REGS_PARM3(ctx);
	if (!dentry)
		return 0;

	const char *symname = (const char *)PT_REGS_PARM4(ctx);

	char buf[MAX_PATH] = {};
	long off = read_path(dentry, buf, sizeof(buf));
	if (off < 0)
		return 0;

	return emit_event_kern(EVENT_SYMLINK, 0, buf + off, symname, dentry, PROBE_VFS_SYMLINK);
}

SEC("kprobe/vfs_link")
int trace_vfs_link(struct pt_regs *ctx)
{
	struct dentry *old_dentry = (struct dentry *)PT_REGS_PARM1(ctx);
	struct dentry *new_dentry = (struct dentry *)PT_REGS_PARM4(ctx);
	if (!old_dentry || !new_dentry)
		return 0;

	__u64 file_dev = dentry_dev(old_dentry);
	struct event *e = reserve_event(EVENT_HARDLINK, 0, 0, PROBE_VFS_LINK);
	if (!e)
		return 0;

	fill_path(old_dentry, e->path);
	fill_path(new_dentry, e->dest);
	fill_identity(e, old_dentry, file_dev);

	bpf_ringbuf_submit(e, 0);
	return 0;
}

// Metadata-operation coverage: path-based ops that never create a struct file, so never hit
// vfs_open. Enum values and order MUST match the Go EventType enum
// (internal/infrastructure/event.go).
//   notify_change            - chmod/chown/utimes/truncate size (vfs_truncate -> do_truncate -> notify_change); also O_TRUNC opens (the size does change)
//   vfs_setxattr/removexattr - extended attributes
//   vfs_mknod                - device nodes / FIFOs / sockets
//   vfs_getattr              - stat/lstat/statx/fstat (same chokepoint as the guard's inode_getattr hook)
//   vfs_readlink             - symlink body reads
//   do_faccessat             - access(2)/faccessat(2); the user-supplied pathname is emitted directly (arg 2)

SEC("kprobe/notify_change")
int trace_notify_change(struct pt_regs *ctx)
{
	struct dentry *dentry = (struct dentry *)PT_REGS_PARM2(ctx);
	if (!dentry)
		return 0;

	char buf[MAX_PATH] = {};
	long off = read_path(dentry, buf, sizeof(buf));
	if (off < 0)
		return 0;

	return emit_event_kern(EVENT_ATTR, 0, buf + off, NULL, dentry, PROBE_NOTIFY_CHANGE);
}

SEC("kprobe/vfs_setxattr")
int trace_vfs_setxattr(struct pt_regs *ctx)
{
	struct dentry *dentry = (struct dentry *)PT_REGS_PARM2(ctx);
	if (!dentry)
		return 0;

	char buf[MAX_PATH] = {};
	long off = read_path(dentry, buf, sizeof(buf));
	if (off < 0)
		return 0;

	return emit_event_kern(EVENT_ATTR, 0, buf + off, NULL, dentry, PROBE_VFS_SETXATTR);
}

SEC("kprobe/vfs_removexattr")
int trace_vfs_removexattr(struct pt_regs *ctx)
{
	struct dentry *dentry = (struct dentry *)PT_REGS_PARM2(ctx);
	if (!dentry)
		return 0;

	char buf[MAX_PATH] = {};
	long off = read_path(dentry, buf, sizeof(buf));
	if (off < 0)
		return 0;

	return emit_event_kern(EVENT_ATTR, 0, buf + off, NULL, dentry, PROBE_VFS_REMOVEXATTR);
}

SEC("kprobe/vfs_mknod")
int trace_vfs_mknod(struct pt_regs *ctx)
{
	struct dentry *dentry = (struct dentry *)PT_REGS_PARM3(ctx);
	if (!dentry)
		return 0;

	char buf[MAX_PATH] = {};
	long off = read_path(dentry, buf, sizeof(buf));
	if (off < 0)
		return 0;

	return emit_event_kern(EVENT_MKNOD, 0, buf + off, NULL, dentry, PROBE_VFS_MKNOD);
}

SEC("kprobe/vfs_readlink")
int trace_vfs_readlink(struct pt_regs *ctx)
{
	struct dentry *dentry = (struct dentry *)PT_REGS_PARM1(ctx);
	if (!dentry)
		return 0;

	char buf[MAX_PATH] = {};
	long off = read_path(dentry, buf, sizeof(buf));
	if (off < 0)
		return 0;

	return emit_event_kern(EVENT_STAT, 0, buf + off, NULL, dentry, PROBE_VFS_READLINK);
}

SEC("kprobe/do_faccessat")
int trace_do_faccessat(struct pt_regs *ctx)
{
	const char *pathname = (const char *)PT_REGS_PARM2(ctx);
	if (!pathname)
		return 0;

	return emit_event(EVENT_STAT, 0, pathname, NULL, PROBE_DO_FACCESSAT);
}

// Memory-mapped I/O: reads happen with no read-family syscall. Keeps the mmap tracepoint because it
// also captures the fd and works alongside security_mmap_file.

SEC("tracepoint/syscalls/sys_enter_mmap")
int trace_mmap(struct trace_event_raw_sys_enter *ctx)
{
	__s32 fd = (__s32)ctx->args[4];
	if (fd >= 0)
		return emit_user(EVENT_MMAP, fd, NULL, NULL, (__u32)ctx->args[2], PROBE_SYS_ENTER_MMAP);
	return 0;
}

// Lineage records (NewMonitor WithLineage): EXEC/FORK/EXIT of every process, on their own ring
// buffer, written with bpf_ringbuf_output from a per-CPU scratch. pid/ppid are tgids and start
// times group leaders' start_boottime, so (pid, start_time) names one process across pid reuse.
// type values match ebpf.LineageType.
#define LINEAGE_EXEC 1
#define LINEAGE_FORK 2
#define LINEAGE_EXIT 3

struct lineage {
	__u32 type;
	__u32 pid;
	__u32 ppid;
	__u32 uid;
	__u64 start_time;
	__u64 parent_start_time;
	__u64 exe_dev;
	__u64 exe_ino;
	__u64 ktime;
	// exit_code: EXIT's wait(2) status (exit code << 8 | signal).
	__s32 exit_code;
	__u32 pad;
	__u8 comm[16];
	__u8 exec_name[MAX_PATH];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} lineage_rb SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct lineage);
} lineage_buf SEC(".maps");

struct proc_id {
	__u64 pid;
	__u64 start_time;
};

// lineage_exited: processes already given an EXIT record (see trace_lineage_exit).
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct proc_id);
	__type(value, __u8);
} lineage_exited SEC(".maps");

// lineage_begin fills the scratch record for task; the parent is its real_parent.
static __always_inline struct lineage *lineage_begin(__u32 type, struct task_struct *task)
{
	struct exe_id id = {};
	task_exe(task, &id);

	__u32 zero = 0;
	struct lineage *l = bpf_map_lookup_elem(&lineage_buf, &zero);
	if (!l)
		return NULL;

	struct task_struct *parent = BPF_CORE_READ(task, real_parent);
	l->type = type;
	l->pid = BPF_CORE_READ(task, tgid);
	l->ppid = BPF_CORE_READ(parent, tgid);
	l->uid = BPF_CORE_READ(task, cred, uid.val);
	l->start_time = proc_start_time(task);
	l->parent_start_time = proc_start_time(parent);
	l->exe_dev = id.dev;
	l->exe_ino = id.ino;
	l->ktime = bpf_ktime_get_boot_ns();
	l->exit_code = 0;
	l->pad = 0;
	bpf_probe_read_kernel_str(l->comm, sizeof(l->comm), &task->comm);
	l->exec_name[0] = '\0';
	return l;
}

static __always_inline int lineage_submit(struct lineage *l)
{
	if (bpf_ringbuf_output(&lineage_rb, l, sizeof(*l), 0))
		__sync_fetch_and_add(&lineage_drops, 1);
	return 0;
}

SEC("tp_btf/sched_process_exec")
int trace_lineage_exec(unsigned long long *ctx)
{
	struct task_struct *task = (struct task_struct *)ctx[0];
	struct linux_binprm *bprm = (struct linux_binprm *)ctx[2];
	struct lineage *l = lineage_begin(LINEAGE_EXEC, task);
	if (!l)
		return 0;
	const char *filename = NULL;
	if (bprm && !bpf_probe_read_kernel(&filename, sizeof(filename), &bprm->filename) && filename)
		bpf_probe_read_kernel_str(l->exec_name, sizeof(l->exec_name), filename);
	return lineage_submit(l);
}

// FORK of a new process only (a thread shares its tgid). The parent is the forking process, which
// a CLONE_PARENT child's real_parent is not.
SEC("tp_btf/sched_process_fork")
int trace_lineage_fork(unsigned long long *ctx)
{
	struct task_struct *parent = (struct task_struct *)ctx[0];
	struct task_struct *child = (struct task_struct *)ctx[1];
	if (BPF_CORE_READ(child, pid) != BPF_CORE_READ(child, tgid))
		return 0;
	struct lineage *l = lineage_begin(LINEAGE_FORK, child);
	if (!l)
		return 0;
	l->ppid = BPF_CORE_READ(parent, tgid);
	l->parent_start_time = proc_start_time(parent);
	return lineage_submit(l);
}

// sched_process_exit fires per thread, after do_exit dropped signal->live: the process is gone once
// it reads 0. Threads exiting together can all see 0, so lineage_exited keeps one record each.
// Only ctx[0] is read: the group_dead argument is 6.16+.
SEC("tp_btf/sched_process_exit")
int trace_lineage_exit(unsigned long long *ctx)
{
	struct task_struct *task = (struct task_struct *)ctx[0];
	struct signal_struct *sig = BPF_CORE_READ(task, signal);
	if (!sig || BPF_CORE_READ(sig, live.counter) != 0)
		return 0;
	struct proc_id key = {.pid = BPF_CORE_READ(task, tgid), .start_time = proc_start_time(task)};
	__u8 one = 1;
	if (bpf_map_update_elem(&lineage_exited, &key, &one, BPF_NOEXIST))
		return 0;
	struct lineage *l = lineage_begin(LINEAGE_EXIT, task);
	if (!l)
		return 0;
	int code = BPF_CORE_READ(sig, group_exit_code);
	l->exit_code = code ? code : BPF_CORE_READ(task, exit_code);
	return lineage_submit(l);
}

char LICENSE[] SEC("license") = "GPL";
