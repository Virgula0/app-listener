// provenance.h: files whose content is vouched for by who created them. Shared by guard_trust.bpf.c
// and networkguard.bpf.c, included after their fill_inode_key.
//
// Creation. The new name is visible before the creating open reaches file_open, so another process
// may already hold a writable fd that found no row to taint. The kernel counts a writer
// (i_writecount) before its file_open runs: with the row written first and the count read after a full
// barrier, either that writer's hook finds the row or foreign_writer sees the writer.
#ifndef PROVENANCE_H
#define PROVENANCE_H

// foreign_writer: anything but the creating open (f_mode) writes or wrote inode. row: any word of the
// row just written.
static __always_inline int foreign_writer(struct inode *inode, __u32 f_mode, __u64 *row)
{
	__sync_val_compare_and_swap(row, 0, 0); // full barrier
	int writers = 0;
	__s64 size = 0;
	if (bpf_probe_read_kernel(&writers, sizeof(writers), &inode->i_writecount) ||
	    bpf_probe_read_kernel(&size, sizeof(size), &inode->i_size))
		return 1;
	return writers > ((f_mode & 0x2 /* FMODE_WRITE */) ? 1 : 0) || size != 0;
}

// Runtime-generated code: GPU drivers (NVIDIA above all) JIT into a file they create themselves
// (memfd, O_TMPFILE, mkstemp) and map it executable. No ordinary trust source covers such an inode,
// but "this very process made it and nothing else has written it" is kernel-attestable: an attacker
// handing a process their own memfd (LD_PRELOAD=/proc/self/fd/N) is another process.
//
// The creator is identified by its whole IMAGE: execve keeps the process while replacing the program,
// so the mm (fresh per execve, distinct per fork) and the exe count too.
struct jit_origin {
	__u64 mm;
	struct inode_key exe;
	struct proc_key proc;
	__u64 state;   // JIT_*
	__u64 stamped; // the creator had an exec stamp: without one now it is gone
};

// One word, changed by compare-and-swap: of a mapping and a foreign write-open at once, one sees the
// other.
#define JIT_TAINTED 1 // write-opened by something else: for good
#define JIT_MAPPED 2  // the creator runs it

// LRU: an evicted entry is no provenance, which means untrusted, never a recycled inode number trusted.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct inode_key);
	__type(value, struct jit_origin);
} jit_origins SEC(".maps");

// jit_state sets bit and returns the state before, JIT_TAINTED when it can't.
static __always_inline __u64 jit_state(struct jit_origin *o, __u64 bit)
{
	for (int i = 0; i < 3; i++) { // two bits: at most two lost swaps
		__u64 old = o->state;
		if ((old & bit) || __sync_val_compare_and_swap(&o->state, old, old | bit) == old)
			return old;
	}
	return JIT_TAINTED;
}

static __always_inline int fill_current_image(struct jit_origin *img)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct mm_struct *mm = NULL;
	struct file *exe = NULL;
	struct inode *inode = NULL;
	bpf_probe_read_kernel(&mm, sizeof(mm), &task->mm);
	if (!mm)
		return 0;
	bpf_probe_read_kernel(&exe, sizeof(exe), &mm->exe_file);
	if (!exe)
		return 0;
	bpf_probe_read_kernel(&inode, sizeof(inode), &exe->f_inode);
	if (!fill_inode_key(inode, &img->exe))
		return 0;
	img->mm = (__u64)mm;
	proc_key_of(task, &img->proc);
	return 1;
}

static __always_inline int same_image(struct jit_origin *o, struct jit_origin *img)
{
	return o->proc.tgid == img->proc.tgid && o->proc.start == img->proc.start && o->mm == img->mm &&
	       o->exe.dev == img->exe.dev && o->exe.ino == img->exe.ino;
}

// jit_record_creation claims inode for the current image. Only for a certain creation, and only by a
// creator the caller vouches for: a missing row safely means "not self-made". f_mode: the creating
// open's, 0 for a memfd, which nothing else can reach yet.
static __noinline __attribute__((unused)) int jit_record_creation(struct inode *inode, __u32 f_mode)
{
	struct inode_key k = {};
	struct jit_origin o = {};
	if (!fill_inode_key(inode, &k) || !fill_current_image(&o))
		return 0;
	struct proc_key pk = o.proc;
	o.stamped = bpf_map_lookup_elem(&exe_stamps, &pk) != NULL;
	bpf_map_update_elem(&jit_origins, &k, &o, BPF_ANY);
	struct jit_origin *row = bpf_map_lookup_elem(&jit_origins, &k);
	if (row && f_mode && foreign_writer(inode, f_mode, &row->state))
		jit_state(row, JIT_TAINTED);
	return 0;
}

// jit_foreign_write: an open for writing by anything but the creating image taints the inode, the
// /proc/<pid>/fd/N route included. If the creator already runs it, the new bytes run there: it is
// marked why. Nonzero when that could not be recorded: the open must be refused.
static __noinline __attribute__((unused)) int jit_foreign_write(struct inode *inode, __u32 why)
{
	struct inode_key k = {};
	struct jit_origin img = {};
	if (!fill_inode_key(inode, &k))
		return 0;
	struct jit_origin *o = bpf_map_lookup_elem(&jit_origins, &k);
	if (!o)
		return 0;
	if (fill_current_image(&img) && same_image(o, &img))
		return 0; // the creator writing its own output
	if (!(jit_state(o, JIT_TAINTED) & JIT_MAPPED))
		return 0;
	struct proc_key creator = o->proc;
	// A row for a dead process would never be dropped.
	if (o->stamped && !bpf_map_lookup_elem(&exe_stamps, &creator))
		return 0;
	return suspect_set(&creator, why);
}

// jit_self_created: the image asking to map inode made it and nothing else opened it for writing.
// The caller then lets it run.
static __noinline __attribute__((unused)) int jit_self_created(struct inode *inode)
{
	struct inode_key k = {};
	struct jit_origin img = {};
	if (!fill_inode_key(inode, &k))
		return 0;
	struct jit_origin *o = bpf_map_lookup_elem(&jit_origins, &k);
	if (!o || !fill_current_image(&img) || !same_image(o, &img))
		return 0;
	return !(jit_state(o, JIT_MAPPED) & JIT_TAINTED);
}

#endif
