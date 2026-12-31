// guard_trust.bpf.c: the trusted-binary / trusted-library object.
//
// One daemon-wide object (attached ONCE, not per resource) owning guard_trusted_files: inodes of
// every whitelisted application binary (TRUSTED_BINARY) and every user-writable library the
// operator trusts for them (TRUSTED_LIB, via allow_lib). Kept separate so it adds nothing to the
// per-resource guards' verifier-tight programs (issue #45) and attaches once, under the
// per-function trampoline limit.
//
// It closes two gaps inode-keyed access control can't, both on files OUTSIDE every guarded tree:
//   #1 writer attribution: a whitelisted binary at a USER-WRITABLE path (home-directory apps: Claude, Discord) may only be replaced/modified by an updater of a resource whitelisting it (guard_bin_owner/guard_bin_updaters), never by same-user malware or another resource's binary. Root-owned system binaries (/usr/bin/...) are deliberately NOT protected: users can't modify them, and protecting them would break package upgrades.
//   #2 library load allowlist: a whitelisted process may map executable code only from a library a non-whitelisted process couldn't have written. A library qualifies if it is:
//     - an explicit TRUSTED_LIB (allow_lib), or
//     - a root-owned file in a root-only-writable directory on a superblock root mounted without nosuid in pid 1's mount namespace (system libs under /usr/lib, /opt; auto-trusted, survives package updates; see guard_vouched_devs), or
//     - inside a GUARDED resource tree (only whitelisted binaries create/modify files there, so nothing can be planted). A read-only lib_dir tree is trusted only for its own writers. An exe a writer created and the daemon has not admitted yet loads it as its creator (trust_creator_libdir). This is how bundled per-launch libraries (Steam/Proton/Wine) work: guard their library dirs and they become loadable with no per-file allow_lib.
//     - a #3 reserved name below its root, mapped by one of that name's writers (glob_lib_trusted).
//   LD_PRELOAD of an attacker .so under /tmp or an unguarded $HOME path is refused. A process that
//   mapped such code before its exe was whitelisted is refused the secrets (trust_code_suspect), and
//   so is a Node/Electron or JVM binary started with env or flags that run other code
//   (NODE_OPTIONS=--require, ELECTRON_RUN_AS_NODE, JAVA_TOOL_OPTIONS, --inspect; trust_launch).
//   #3 reserved glob names: the catalog refresh turns whitelist globs with user-writable wildcard
//     dirs (Steam's common/*/files/bin/wineserver) into trust grants, so only the entry's own
//     binaries may bind a name such a glob fixes anywhere below its fixed root (see glob_denied).
//     Catalog library patterns (Discord's *.so, lib*, *.node) reuse it to make an app's
//     self-updated libraries loadable (#2).
//
// Both are ALWAYS enforced once attached (no observe/enforce toggle). Attach is best-effort; a
// rejected program never affects the per-resource guards.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <errno.h>
#include "inode_dev.h"
#include "verdict.h"

#define MAX_PATH 256
#define PROT_EXEC 0x4
// Ignored by the kernel, but glibc's loader sets it on every segment of a library and on no data file. A
// library with no executable segment still runs code: init_array pointers into libc, IFUNC relocations.
#define MAP_DENYWRITE 0x0800
#define FMODE_WRITE 0x2
#define FMODE_CREATED (1 << 20) // set by the open that created the inode, before file_open runs
#define S_IWGRP 00020
#define S_IWOTH 00002
#define S_IFMT 00170000
#define S_IFDIR 0040000
#define RENAME_EXCHANGE (1 << 1)

// Open flags for provenance. Only flags that GUARANTEE creation are accepted: O_CREAT|O_EXCL fails
// if the name exists, __O_TMPFILE always makes a new anonymous inode. Bare O_CREAT is NOT enough:
// it succeeds on an existing file, so an attacker's planted .so could acquire this process's
// provenance.
#define O_CREAT 00000100
#define O_EXCL 00000200
#define __O_TMPFILE 020000000

// IS_ERR_VALUE: the top 4 KiB of the address space is the kernel's error range.
#define BPF_IS_ERR_PTR(p) ((unsigned long)(p) > (unsigned long)-4096)

// guard_trusted_files value flags.
#define TRUSTED_BINARY 1 // a whitelisted application binary
#define TRUSTED_LIB 2    // a user-writable library explicitly trusted (allow_lib)
#define TRUSTED_NODE 4   // a whitelisted Node/Electron runtime (launch env/argv judged, trust_launch)
#define TRUSTED_JVM 8    // a whitelisted JVM launcher (launch env judged, trust_launch)
#define TRUSTED_CHROMIUM 16 // a whitelisted Chromium-based binary (launch argv judged, trust_launch)
#define TRUSTED_ELECTRON 32 // a generic Electron: runs the app its first positional argv names
#define TRUSTED_BUN 64      // a Bun runtime or `bun build --compile` exe (launch env judged)
#define TRUSTED_BUNFIG 128  // a Bun image that runs ./bunfig.toml's preload (not a runtime class)
#define TRUSTED_RUNTIMES (TRUSTED_NODE | TRUSTED_JVM | TRUSTED_CHROMIUM | TRUSTED_ELECTRON | TRUSTED_BUN)

// trust_event.kind
#define TRUST_LIBLOAD 0    // a whitelisted binary mapped an untrusted library
#define TRUST_WRITEBLOCK 1 // a non-app tried to modify a protected binary
#define TRUST_PLANT 2      // a non-writer tried to bind a reserved glob name
#define TRUST_SUSPECT 3    // a code-suspect process of a whitelisted exe opened a guarded file
#define TRUST_LAUNCH 4     // the same, marked for its launch env/argv (trust_launch)
#define TRUST_ARGV 5       // the same, marked by one of its exe's argv/env rules (trust_argv)
#define TRUST_ARGV_MATCH 6 // a launch matched a deny rule: marked (path: the completing word)
#define TRUST_ARGV_WARN 7  // a launch matched a warn rule: logged only
#define TRUST_BUNFIG 8     // a code-suspect TRUSTED_BUNFIG process opened a guarded file (marked at exec)
#define TRUST_PROFILE 9    // the same, marked for running on a profile its caller made
#define TRUST_PROFILE_MARK 10 // a browser locked or opened a profile anchor outside every secret root
#define TRUST_ANCHORED 11  // an app opened its anchored input outside every root reserving it
#define TRUST_UNJUDGED 12  // a code-suspect process whose launch was never judged opened a guarded file

struct inode_key {
	__u64 dev;
	__u64 ino;
};

#include "env_dial.h" // before proc_state.h, which carries its rows across fork
#include "exe_supersede.h"
#include "procs_iter.h"

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, struct inode_key);
	__type(value, __u8);
} guard_trusted_files SEC(".maps");

// guard_trusted_dirs maps (dev, ino) of every guarded resource ROOT to who may load libraries from
// below it. A whitelist-mode root (TRUSTED_DIR_ANY) is write-protected from everyone but its own
// whitelist and unreadable to the rest, so any whitelisted binary may load from it. A read-only
// lib_dir root is readable by all and written by its lib_binary writers only, so its libraries
// are trusted only for exes carrying one of its bits in guard_libdir_users: a directory planted
// before it became guarded must not load into another app (ssh, gpg). Populated by userspace from
// the daemon's resource list.
#define TRUSTED_DIR_ANY (1ULL << 63)

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct inode_key);
	__type(value, __u64);
} guard_trusted_dirs SEC(".maps");

// guard_libdir_users: exe inode -> the lib_dir bits (guard_trusted_dirs) it may load from.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, struct inode_key);
	__type(value, __u64);
} guard_libdir_users SEC(".maps");

// #3 maps. A bit is one reserved name pattern (userspace assigns them, at most 64): a name is
// reserved below a root when both carry the bit, and a writer may bind it when the writer does.
#define GLOB_NAME_MAX 32
#define GLOB_EXACT 1
#define GLOB_PREFIX 2
#define GLOB_SUFFIX 3
#define GLOB_AFFIX_MAX 16

struct glob_name_key {
	__u8 kind;
	__u8 len;
	__u8 pad[6];
	char s[GLOB_NAME_MAX];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, struct glob_name_key);
	__type(value, __u64);
} guard_glob_names SEC(".maps");

// guard_glob_affixes lists the distinct (kind, len) prefix/suffix shapes in guard_glob_names, so a
// name is probed with one lookup per shape. kind 0 ends the list.
struct glob_affix {
	__u8 kind;
	__u8 len;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, GLOB_AFFIX_MAX);
	__type(key, __u32);
	__type(value, struct glob_affix);
} guard_glob_affixes SEC(".maps");

// guard_glob_roots: a glob's fixed root (or its deepest existing ancestor) -> bits reserved at any
// depth below it. Any depth over-approximates the glob, never under-approximates it.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct inode_key);
	__type(value, __u64);
} guard_glob_roots SEC(".maps");

// guard_glob_children: each existing fixed component between $HOME and a root, as (parent, name).
// Roots are keyed by inode, so renaming one away and recreating it would yield an unregistered
// root; reserving the name in its parent makes the recreation need a writer too.
struct glob_child_key {
	struct inode_key parent;
	char s[GLOB_NAME_MAX];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct glob_child_key);
	__type(value, __u64);
} guard_glob_children SEC(".maps");

// guard_glob_writers: exe inode -> bits it may bind. Only the owning catalog entry's binaries, not
// every whitelisted one: git whitelisted for ~/.config/git must not `git clone` a wineserver.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, struct inode_key);
	__type(value, __u64);
} guard_glob_writers SEC(".maps");

// guard_glob_root_writers: exe inode -> bits it may bind while running as uid 0. Holds only the
// daemon's own binary, and only while it commits a maintainer run (cmd/functions/daemon
// maintain.go): an app's runtime holds files named like its binaries (Steam's game-bin/steam).
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4);
	__type(key, struct inode_key);
	__type(value, __u64);
} guard_glob_root_writers SEC(".maps");

// guard_glob_anchored[0]: the bits of anchored input names. A writer of one opens a matching name
// only below a root reserving it for that bit (trust_input_misplaced).
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} guard_glob_anchored SEC(".maps");

// #1 updater scoping. A bit is one set of resources (userspace assigns them): a protected file
// carries the bits of the resources whitelisting it, an exe the bits of the resources it may update.
// An exe may modify a protected file only when they share a bit, so a binary whitelisted for one
// resource (git, cp) is not the updater of another resource's binary. Interpreters and general
// tools get no updater bits at all.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, struct inode_key);
	__type(value, __u64);
} guard_bin_owner SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, struct inode_key);
	__type(value, __u64);
} guard_bin_updaters SEC(".maps");

// guard_bin_origin: inode -> the updater exe that created it. The daemon re-admits a replaced
// whitelisted binary only when its new inode was created by one of that binary's updaters and
// never write-opened by any other exe since (tainted). LRU: an evicted entry means no provenance,
// which refuses re-admission (fail closed).
// rules: its creator's guard_bin_rules set + 1 (0: none), by which its launches are judged until then.
struct bin_origin {
	struct inode_key exe;
	__u64 tainted;
	__u64 rules;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct inode_key);
	__type(value, struct bin_origin);
} guard_bin_origin SEC(".maps");

// guard_exe_union: guard.bpf.c's map (supersedeMaps), here only for whether an exe has a row.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct inode_key);
	__type(value, __u32);
} guard_exe_union SEC(".maps");

// guard_vouched_devs: sb->s_dev (sb_dev; on btrfs no file's key device) of every non-FUSE
// superblock with a mount WITHOUT nosuid in pid 1's mount namespace, synced by userspace from
// /proc/1/mountinfo; value = the guard_dev_seq snapshot taken before that read. Only root makes
// such a mount, so only there do on-disk root ownership bits mean root wrote the file:
// udisks2/fusermount/fstab `user` force nosuid for user images. Judged per superblock, not per
// mount, because sandboxes (bwrap, Flatpak, NoNewPrivileges units) remount the same system
// superblocks nosuid in their own namespaces.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, __u64);
} guard_vouched_devs SEC(".maps");

// guard_dead_devs: dev -> guard_dev_seq when its superblock shut down (trust_sb_delete). A vouched
// entry synced under an older snapshot may describe that dead superblock (userspace read mountinfo
// before it died), and the dev can already name a user's new one (a reused loop minor): stale.
// Userspace prunes tombstones its latest completed sync covers.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);
	__type(value, __u64);
} guard_dead_devs SEC(".maps");

// guard_dev_seq: [0] superblock shutdown counter, [1] tombstones that could not be recorded
// (userspace then drops every vouched dev and re-syncs).
#define DEV_SEQ_NOW 0
#define DEV_SEQ_LOST 1

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u64);
} guard_dev_seq SEC(".maps");

struct trust_event {
	__u32 pid;
	__u32 uid;
	__u32 kind;
	char comm[16];
	char path[MAX_PATH];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, char[MAX_PATH]);
} trust_tmp SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 18); // 256 KiB — observe/deny events are low-rate
} trust_rb SEC(".maps");

// trust_launch: what in a runtime's launch makes it run code its caller chose. Filled by userspace
// (guard.launchRules). An ENV name is risky set at all (LAUNCH_PRESENT) or unless every token of its
// value is an OPT entry (LAUNCH_TOKENS). An ARG flag is looked up whole, then by its first word, then
// its first two (--inspect-brk-extensions under "--inspect", --remote-debugging-port under
// "--remote-debugging"); a whole-name LAUNCH_ALLOW entry exempts it. A generic Electron's first argv
// not starting with '-' is the app it runs: it must be a LAUNCH_APP entry, matched whole (no '='
// cut, no '_' folding: Electron path.resolve()s it). classes: the TRUSTED_RUNTIMES it applies to.
#define LAUNCH_ENV 1
#define LAUNCH_ARG 2
#define LAUNCH_OPT 3
#define LAUNCH_APP 4
#define LAUNCH_PRESENT 1
#define LAUNCH_TOKENS 2
#define LAUNCH_ALLOW 3
#define LAUNCH_KEY 44
#define LAUNCH_BUF 256 // power of two: indexes are masked into it
#define LAUNCH_STEPS 16384

struct launch_key {
	__u32 kind;
	char name[LAUNCH_KEY];
};

struct launch_rule {
	__u8 classes;
	__u8 mode;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, struct launch_key);
	__type(value, struct launch_rule);
} trust_launch SEC(".maps");

// trust_argv: per-binary argv/env rules (issue #113), a tripwire: a whitelisted CLI started with words
// that print or spend its secret (`gh auth token`) is marked code-suspect (SUSPECT_ARGV). An ARGV_WORD
// entry's value has bit rule*ARGV_WORDS+pos set for each rule word it is; a rule matches once its
// words appear in argv in order, others between (unanchored: a global flag taking a separate value
// would shift any anchor). A word starting with '-' is compared up to '='. An ARGV_WORD_FOLD entry is a
// rule word of a parser that ignores ASCII case, stored lowercase and looked up with the argv word
// lowercased, in sets flagged ARGV_FOLDED only. An ARGV_ARGV0 entry is a basename argv[0] must not
// have, in sets flagged ARGV_HAS_ARGV0 only. An ARGV_ENV entry matches
// when the variable is set (value ARGV_DENY or ARGV_WARN), unless the whole NAME=value string is an
// ARGV_ENV_OK entry (a root-owned CA bundle). An ARGV_DIAL one records the value instead of marking
// (env_dial.h). Filled by userspace (guard/trust_argv.go).
#define ARGV_RULES 16
#define ARGV_WORDS 4
#define ARGV_WORD 1
#define ARGV_ENV 2
#define ARGV_ENV_OK 3
#define ARGV_PROFILE 4 // a profile anchor: a file name the browser creates or opens in its profile
#define ARGV_WORD_FOLD 5
#define ARGV_ARGV0 6 // a multicall binary runs another program under this argv[0] basename
#define ARGV_KEYWORD 7 // a config keyword in a short_line letter's value (ssh -oKeyword=value)
#define ARGV0_NAME 16 // longest ARGV_ARGV0 name with its NUL: MaxArgv0Len in userspace
#define ARGV_DENY 1
#define ARGV_WARN 2
#define ARGV_DIAL 3
#define ARGV_KEY 64

struct argv_key {
	__u32 set;
	__u32 kind;
	char name[ARGV_KEY];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct argv_key);
	__type(value, __u64);
} trust_argv SEC(".maps");

// trust_argv_sets[set]: each rule's word count, 4 bits per rule (0: none), and the rules that only
// log. short_deny/short_arg: getopt letters (A-Z, a-z, 0-9 = bits 0-61) refused anywhere in an
// option cluster, and those taking the rest of it as their value (`ssh -4F/x`). short_with: if set,
// a short_deny letter matches only once a short_with letter is in the argv too, in either order
// (`ssh-keygen -R h -f /tmp/link`: the name -f gives is where its copy lands). short_line: short_arg
// letters whose value is a config line, its keyword judged by ARGV_KEYWORD. ARGV_ROOT_ONLY: any
// launch by a non-root uid matches (sshd reads a config of the caller's choosing and prints its
// lines). Written before any guard_bin_rules row names the set, never changed after.
#define ARGV_ROOT_ONLY 1
#define ARGV_ANCHORED 2 // the set has ARGV_PROFILE entries (trust_profile_anchor)
#define ARGV_FOLDED 4   // the set has ARGV_WORD_FOLD entries
#define ARGV_HAS_ARGV0 8 // the set has ARGV_ARGV0 entries
#define ARGV_OWN_MOUNTS 16 // the binary runs in a container its app builds (foreign_mounts)

struct argv_set {
	__u64 lens;
	__u64 warn;
	__u64 short_deny;
	__u64 short_arg;
	__u64 short_with;
	__u64 short_line;
	__u64 flags;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, struct argv_set);
} trust_argv_sets SEC(".maps");

// guard_bin_rules[exe]: the trust_argv set of a whitelisted binary that has rules. A row like
// guard_bin_owner's (trustBitMaps): a replacement admitted for the binary inherits it.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, struct inode_key);
	__type(value, __u64);
} guard_bin_rules SEC(".maps");

// trust_host_root[0]: the daemon's "/" (NewTrustGuard). Unset, no chroot matches it.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct inode_key);
} trust_host_root SEC(".maps");

// launch_scan is trust_exec_launch's walk over the new image's argv and env strings, one bpf_loop
// step at a time (kept in a per-CPU map: the callback re-reads it, see symlink_scan_step).
struct launch_scan {
	__u64 pos;     // user address of the next string
	__u64 arg_end; // argv ends, env begins
	__u64 env_end;
	__u32 classes; // the exe's TRUSTED_RUNTIMES bits
	__u32 tok;     // >0: judging the tokens of buf's value from this offset
	__u32 intok;   // inside a judged token: skipping to its end
	__u32 vpos;    // offset of buf's value (after '=')
	__u32 cont;    // the next read continues an over-long string
	__u32 first;   // argv[0] not consumed yet
	__u32 app;     // a generic Electron's app argument judged
	__u32 risky;
	__u32 done;
	__u32 rules;    // the exe has a trust_argv set
	__u32 set;
	__u32 argv_hit; // a deny rule matched
	__u32 fold;     // the set is ARGV_FOLDED
	__u32 argv0;    // the set is ARGV_HAS_ARGV0
	__u32 kwoff;     // argv_short: buf's line value starts here
	__u32 line_next; // argv_short: the next argv word is a line value
	__u32 kw;        // >0: judging a line's keyword at buf[kw - 1], one byte per step
	__u32 kwlen;     // keyword bytes in akey.name so far
	__u32 kwquote;   // inside a quote opened before the keyword
	__u64 lens;     // trust_argv_sets[set]
	__u64 warn;
	__u64 short_deny;
	__u64 short_arg;
	__u64 short_with;
	__u64 short_line;
	__u64 short_seen; // short_deny and short_with letters seen in any cluster so far
	__u8 prog[ARGV_RULES]; // each rule's words seen so far
	struct launch_key key;
	struct argv_key akey;
	struct agent_path dial; // env_dial's value
	char buf[LAUNCH_BUF];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct launch_scan);
} trust_launch_scan SEC(".maps");

char LICENSE[] SEC("license") = "GPL";

// fill_inode_key resolves inode's (dev, ino) with the same encoding as the rest of the guard
// (inode_dev). 0 if unreadable.
static __always_inline int fill_inode_key(struct inode *inode, struct inode_key *k)
{
	if (!inode)
		return 0;
	bpf_probe_read_kernel(&k->ino, sizeof(k->ino), &inode->i_ino);
	k->dev = inode_dev((__u64)inode);
	return 1;
}

// protected_flags: inode's trust flags for protection #1. A freed key's number now names another
// file, which inherits none of them; a key only superseded keeps them, as its inode may still be
// linked (a failed unlink after the mark). A number reused before the freed mark lands stays
// protected until it does: a false deny, never a gap.
static __noinline __u8 protected_flags(struct inode *inode)
{
	struct inode_key k = {};
	if (!fill_inode_key(inode, &k))
		return 0;
	struct exe_supersede *s = bpf_map_lookup_elem(&exe_superseded, &k);
	if (s && s->freed)
		return 0;
	__u8 *f = bpf_map_lookup_elem(&guard_trusted_files, &k);
	return f ? *f : 0;
}

// task_exe_inode returns a process's main exe inode (mm->exe_file); NULL for kernel
// threads or an unresolvable exe.
static __always_inline struct inode *task_exe_inode(struct task_struct *task)
{
	if (!task)
		return NULL;
	struct mm_struct *mm;
	bpf_probe_read_kernel(&mm, sizeof(mm), &task->mm);
	if (!mm)
		return NULL;
	struct file *exe_file;
	bpf_probe_read_kernel(&exe_file, sizeof(exe_file), &mm->exe_file);
	if (!exe_file)
		return NULL;
	struct inode *inode = NULL;
	bpf_probe_read_kernel(&inode, sizeof(inode), &exe_file->f_inode);
	return inode;
}

static __always_inline struct inode *current_exe_inode(void)
{
	return task_exe_inode((struct task_struct *)bpf_get_current_task());
}

// current_exe_key: the current exe's key, unless this process exec'd a superseded image after the
// supersede (exe_supersede.h): such a process holds none of the binary's trust.
static __always_inline int current_exe_key(struct inode_key *k)
{
	if (!fill_inode_key(current_exe_inode(), k))
		return 0;
	return !exe_refused((struct task_struct *)bpf_get_current_task(), k);
}

static __always_inline __u8 current_exe_flags(void)
{
	struct inode_key k = {};
	if (!current_exe_key(&k))
		return 0;
	__u8 *f = bpf_map_lookup_elem(&guard_trusted_files, &k);
	return f ? *f : 0;
}

// mappable_flags: the trust flags a mapping of inode may rely on. A superseded inode, or a reused
// number carrying its rows, has none.
static __always_inline __u8 mappable_flags(struct inode *inode)
{
	struct inode_key k = {};
	if (!fill_inode_key(inode, &k) || exe_is_superseded(&k))
		return 0;
	__u8 *f = bpf_map_lookup_elem(&guard_trusted_files, &k);
	return f ? *f : 0;
}

// inode_is_root_ro: owned by root and not modifiable in place by a normal user: not other-writable,
// and group-writable only if the group is root (0775 root:root is common in packages, e.g. VS
// Code's .node modules, and group root is already root-equivalent).
static __always_inline int inode_is_root_ro(struct inode *inode)
{
	if (!inode)
		return 0;
	__u32 uid = 0xffffffff;
	bpf_probe_read_kernel(&uid, sizeof(uid), &inode->i_uid); // kuid_t { uid_t val; }
	if (uid != 0)
		return 0;
	umode_t mode = 0;
	bpf_probe_read_kernel(&mode, sizeof(mode), &inode->i_mode);
	if (mode & S_IWOTH)
		return 0;
	if (mode & S_IWGRP) {
		__u32 gid = 0xffffffff;
		bpf_probe_read_kernel(&gid, sizeof(gid), &inode->i_gid); // kgid_t { gid_t val; }
		if (gid != 0)
			return 0;
	}
	return 1;
}

// FUSE and fuseblk both report FUSE_SUPER_MAGIC (fs/fuse). An unprivileged user can mount a FUSE
// filesystem (fusermount) whose server reports ANY file as root-owned and non-writable, so on-disk
// ownership there proves nothing about root control. Never auto-trust a file on such a filesystem
// (finding 5); genuine self-updated libraries live on the real fs and are covered by the guarded-tree
// / reserved-library rules instead.
#define FUSE_SUPER_MAGIC 0x65735546

static __always_inline int inode_on_user_mountable_fs(struct inode *inode)
{
	if (!inode)
		return 1; // no inode to vouch for: conservatively untrusted
	struct super_block *sb = NULL;
	bpf_probe_read_kernel(&sb, sizeof(sb), &inode->i_sb);
	if (!sb)
		return 1;
	unsigned long magic = 0;
	bpf_probe_read_kernel(&magic, sizeof(magic), &sb->s_magic);
	return magic == FUSE_SUPER_MAGIC;
}

// is_system_trusted: the file is root-owned and not group/other-writable AND sits directly in a
// directory that is likewise. Two levels are enough to tell /usr/lib, /opt/... (auto-trusted) from
// anything a non-root user could replace: a user-writable directory lets its owner swap even a
// root-owned file by unlink+create, so the parent must be root-owned too. Files on a user-mountable
// filesystem (FUSE) are never system-trusted whatever ownership they report — the file and its
// parent share the superblock, so one check covers both.
static __always_inline int is_system_trusted(struct inode *inode, struct dentry *dentry)
{
	if (inode_on_user_mountable_fs(inode))
		return 0;
	if (!inode_is_root_ro(inode))
		return 0;
	if (!dentry)
		return 0;
	struct dentry *parent;
	bpf_probe_read_kernel(&parent, sizeof(parent), &dentry->d_parent);
	if (!parent || parent == dentry)
		return 0;
	struct inode *pinode;
	bpf_probe_read_kernel(&pinode, sizeof(pinode), &parent->d_inode);
	return inode_is_root_ro(pinode);
}

// mount_vouches_ownership: root vouches for the ownership bits on the file's superblock
// (guard_vouched_devs) and it has not shut down since that was synced. A user-built image
// (loop-mounted ext4, ISO) can present ANY file as root-owned; such a file is never system-trusted.
// nodev is not checked: snap squashfs mounts carry it. Missing entry or unreadable sb: untrusted.
static __always_inline int mount_vouches_ownership(struct inode *inode)
{
	__u64 dev = sb_dev(inode);
	if (!dev)
		return 0;
	__u64 *synced = bpf_map_lookup_elem(&guard_vouched_devs, &dev);
	if (!synced)
		return 0;
	__u64 *died = bpf_map_lookup_elem(&guard_dead_devs, &dev);
	return !died || *died <= *synced;
}

// updater_origin: the current exe's untainted guard_bin_origin row. Keyed by the raw inode, not
// current_exe_key: a freed binary's reused number stays refused until the prune forgets it, but the
// row is this inode's own (written at its creation, the old inode's dropped when it was freed).
static __always_inline struct bin_origin *updater_origin(void)
{
	struct inode_key ek = {};
	if (!fill_inode_key(current_exe_inode(), &ek))
		return NULL;
	struct bin_origin *o = bpf_map_lookup_elem(&guard_bin_origin, &ek);
	return o && !o->tainted ? o : NULL;
}

// trust_creator_libdir: the current exe is not whitelisted (yet), and its inode was created by an
// updater holding one of a lib_dir's bits (users) and never written by another exe since
// (guard_bin_origin). A self-updating app (Steam) execs its new binary before the daemon re-admits
// it; its libraries must not mark the process code-suspect for life. Sound because every byte that
// process runs is the creator's choice: the creator could have built that lib_dir's code into the
// binary itself, and its launch was judged as a runtime's (trust_exec_launch). Global: verified
// once (1M-insn budget).
__noinline int trust_creator_libdir(__u64 users)
{
	if (current_exe_flags() & TRUSTED_BINARY)
		return 0; // a whitelisted exe loads only what its own bits allow
	if (inode_on_user_mountable_fs(current_exe_inode()))
		return 0;
	struct bin_origin *o = updater_origin();
	if (!o)
		return 0;
	struct inode_key ck = o->exe;
	__u64 *bits = bpf_map_lookup_elem(&guard_libdir_users, &ck);
	return bits && (*bits & users);
}

// under_guarded_tree: the innermost guarded root at or above the file (guard_trusted_dirs) admits
// the current exe. Each ancestor is keyed by its own inode_dev: a btrfs subvolume nested in the
// tree has another key device than the root above it.
static __always_inline int under_guarded_tree(struct inode *inode, struct dentry *dentry)
{
	if (!inode || !dentry)
		return 0;
	struct inode_key k = {};
	struct dentry *d = dentry;
	for (int i = 0; i < 32; i++) {
		if (!d)
			break;
		struct inode *di;
		bpf_probe_read_kernel(&di, sizeof(di), &d->d_inode);
		if (di) {
			bpf_probe_read_kernel(&k.ino, sizeof(k.ino), &di->i_ino);
			k.dev = inode_dev((__u64)di);
			__u64 *users = bpf_map_lookup_elem(&guard_trusted_dirs, &k);
			if (users) {
				if (*users & TRUSTED_DIR_ANY)
					return 1;
				__u64 u = *users;
				struct inode_key ek = {};
				if (!current_exe_key(&ek))
					return 0;
				__u64 *bits = bpf_map_lookup_elem(&guard_libdir_users, &ek);
				if (bits && (*bits & u))
					return 1;
				return trust_creator_libdir(u);
			}
		}
		struct dentry *parent;
		bpf_probe_read_kernel(&parent, sizeof(parent), &d->d_parent);
		if (!parent || parent == d)
			break;
		d = parent;
	}
	return 0;
}

#include "provenance.h"

// jit_claim records the current process's new inode when it runs a whitelisted binary.
static __always_inline void jit_claim(struct inode *inode, __u32 f_mode)
{
	if (current_exe_flags() & TRUSTED_BINARY)
		jit_record_creation(inode, f_mode);
}

static __always_inline struct dentry *path_dentry(void *ctx_path)
{
	struct path *p = (struct path *)ctx_path;
	if (!p)
		return NULL;
	struct dentry *d = NULL;
	bpf_probe_read_kernel(&d, sizeof(d), &p->dentry);
	return d;
}

static __always_inline long read_path(struct dentry *dentry, char *buf, int buf_size)
{
	char tmp[64];
	int pos = MAX_PATH;
	pos--;
	buf[pos & (MAX_PATH - 1)] = '\0';

	struct dentry *d = dentry;
	for (int i = 0; i < 32; i++) {
		if (!d)
			break;
		struct dentry *parent;
		bpf_probe_read_kernel(&parent, sizeof(parent), &d->d_parent);
		if (!parent || parent == d)
			break;
		const unsigned char *name_ptr;
		bpf_probe_read_kernel(&name_ptr, sizeof(name_ptr), &d->d_name.name);
		if (!name_ptr)
			break;
		long ret = bpf_probe_read_kernel_str(tmp, sizeof(tmp), name_ptr);
		if (ret <= 1)
			break;
		int name_len = ret - 1;
		if (pos < name_len)
			break;
		pos -= name_len;
		int start_pos = pos & (MAX_PATH - 1);
		for (int j = 0; j < 64; j++) {
			if (j >= name_len)
				break;
			buf[(start_pos + j) & (MAX_PATH - 1)] = tmp[j & 63];
		}
		if (pos <= 0)
			break;
		pos--;
		buf[pos & (MAX_PATH - 1)] = '/';
		d = parent;
	}
	return pos;
}

static __always_inline void fill_path(struct dentry *dentry, char *out)
{
	if (!dentry) {
		out[0] = '\0';
		return;
	}
	__u32 key = 0;
	char *buf = bpf_map_lookup_elem(&trust_tmp, &key);
	if (!buf) {
		out[0] = '\0';
		return;
	}
	long off = read_path(dentry, buf, MAX_PATH);
	if (off < MAX_PATH) {
		off &= (MAX_PATH - 1);
		bpf_probe_read_kernel_str(out, MAX_PATH, buf + off);
	} else {
		out[0] = '\0';
	}
}

// trust_emit: one global body for every report: the path walk inlined at each site cost ~200k
// verifier steps apiece (1M-insn budget).
__noinline int trust_emit(__u64 d, __u32 kind)
{
	struct trust_event *e = bpf_ringbuf_reserve(&trust_rb, sizeof(*e), 0);
	if (!e)
		return 0;
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->kind = kind;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	fill_path((struct dentry *)d, e->path);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// A hook's ctx dentry is a typed pointer, which a global function refuses: pass it as a scalar.
static __always_inline void emit(struct dentry *dentry, __u32 kind)
{
	__u64 d = 0;
	bpf_probe_read_kernel(&d, sizeof(d), &dentry);
	trust_emit(d, kind);
}

// --- #3: reserved glob names ---

static __always_inline int dentry_is_dir(struct dentry *d)
{
	struct inode *inode = NULL;
	bpf_probe_read_kernel(&inode, sizeof(inode), &d->d_inode);
	if (!inode)
		return 0;
	umode_t mode = 0;
	bpf_probe_read_kernel(&mode, sizeof(mode), &inode->i_mode);
	return (mode & S_IFMT) == S_IFDIR;
}

static __always_inline struct dentry *dentry_parent(struct dentry *d)
{
	struct dentry *parent = NULL;
	bpf_probe_read_kernel(&parent, sizeof(parent), &d->d_parent);
	return parent;
}

static __always_inline __u64 current_writer_bits(void)
{
	struct inode_key k = {};
	if (!current_exe_key(&k))
		return 0;
	__u64 bits = 0;
	__u64 *v = bpf_map_lookup_elem(&guard_glob_writers, &k);
	if (v)
		bits = *v;
	if ((bpf_get_current_uid_gid() & 0xffffffff) == 0) {
		v = bpf_map_lookup_elem(&guard_glob_root_writers, &k);
		if (v)
			bits |= *v;
	}
	return bits;
}

// Why mark_argv marked a launch no rule word names.
#define WHY_UID 0
#define WHY_MOUNTNS 1
#define WHY_CHROOT 2
#define WHY_SECCOMP 3

static __always_inline int mark_current(__u32 why)
{
	struct proc_key k;
	current_key(&k);
	return suspect_set(&k, why);
}

// mark_argv marks the current process SUSPECT_ARGV and logs why in place of a rule's word. Nonzero:
// not marked.
static __noinline int mark_argv(__u32 why)
{
	int failed = mark_current(SUSPECT_ARGV) != 0;
	struct trust_event *e = bpf_ringbuf_reserve(&trust_rb, sizeof(*e), 0);
	if (!e)
		return failed;
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->kind = TRUST_ARGV_MATCH;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	if (why == WHY_MOUNTNS)
		__builtin_memcpy(e->path, "mount-namespace", 16);
	else if (why == WHY_CHROOT)
		__builtin_memcpy(e->path, "chroot", 7);
	else if (why == WHY_SECCOMP)
		__builtin_memcpy(e->path, "seccomp-filter", 15);
	else
		__builtin_memcpy(e->path, "uid", 4);
	bpf_ringbuf_submit(e, 0);
	return failed;
}

// user_made: ns is below the host's user namespace, so an unprivileged user holds every capability
// in it. Unreadable counts as such.
static __always_inline int user_made(struct user_namespace *ns)
{
	int level = 1;
	return !ns || bpf_probe_read_kernel(&level, sizeof(level), &ns->level) || level != 0;
}

static __always_inline struct mnt_namespace *current_mnt_ns(void)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct nsproxy *ns = NULL;
	struct mnt_namespace *mnt = NULL;
	bpf_probe_read_kernel(&ns, sizeof(ns), &task->nsproxy);
	if (ns)
		bpf_probe_read_kernel(&mnt, sizeof(mnt), &ns->mnt_ns);
	return mnt;
}

// foreign_mounts: the current process's mount namespace was made inside a user namespace, where any
// user mounts over any path: a whitelisted ssh reads their /etc/ssh/ssh_config, gh their CA bundle.
static __always_inline int foreign_mounts(void)
{
	struct mnt_namespace *mnt = current_mnt_ns();
	struct user_namespace *owner = NULL;
	if (mnt)
		bpf_probe_read_kernel(&owner, sizeof(owner), &mnt->user_ns);
	return user_made(owner);
}

// foreign_root: the current process, in a user namespace, has a root its caller chose: another
// directory, the same one in another mount namespace (chroot through /proc/<pid>/root), or one a
// process sharing its fs_struct (CLONE_FS) can still move. At exec only: browsers chroot their
// sandboxed children later.
static __noinline int foreign_root(void)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	if (!user_made(BPF_CORE_READ(task, cred, user_ns)))
		return 0;
	struct fs_struct *fs = BPF_CORE_READ(task, fs);
	if (!fs || BPF_CORE_READ(fs, users) != 1)
		return 1;
	struct vfsmount *vfs = BPF_CORE_READ(fs, root.mnt);
	if (!vfs)
		return 1;
	struct mount *root = (void *)vfs - bpf_core_field_offset(struct mount, mnt);
	struct mnt_namespace *ns = BPF_CORE_READ(root, mnt_ns);
	if (!ns || ns != current_mnt_ns())
		return 1;
	struct inode_key k = {};
	if (!fill_inode_key(BPF_CORE_READ(fs, root.dentry, d_inode), &k))
		return 1;
	__u32 z = 0;
	struct inode_key *host = bpf_map_lookup_elem(&trust_host_root, &z);
	return !host || host->ino != k.ino || host->dev != k.dev;
}

// SECCOMP_RET_ERRNO with errno 0: the syscall isn't run and returns 0, for an open the caller's stdin.
#define SECCOMP_FORGED 0x00050000
#define FILTER_STEPS (1 << 18) // instructions of all filters; past it they count as forging
#define INSN_EXIT 0x95
#define INSN_MOV32_K 0xb4
#define INSN_XOR32_K 0xa4
#define INSN_MOV32_X 0xbc
#define INSN_XOR32_X 0xac
#define INSN_XOR64_X 0xaf
#define INSN_CALL 0x85
#define CLASS_JMP 0x05
#define CLASS_JMP32 0x06
#define REGS(dst, src) ((dst) | (src) << 4)
#define REG_AX 11 // the JIT's blinding register; 12 since 7.2. A filter's own code uses neither

struct filter_scan {
	__u64 filter; // struct seccomp_filter to walk after this one
	__u64 insns;
	__u32 len;
	__u32 i;
	__u32 clean;
	__u32 pad;
};

// An instruction: code in bits 0-7, registers 8-15, offset 16-31, immediate 32-63. An unreadable one
// reads as an exit, which forged_exit then refuses.
static __always_inline __u64 filter_insn(struct filter_scan *s, __u32 i)
{
	__u64 insn = 0;
	if (i >= s->len || bpf_probe_read_kernel(&insn, sizeof(insn), (void *)(s->insns + (__u64)i * sizeof(insn))))
		return INSN_EXIT;
	return insn;
}

#define INSN_OP(insn) ((__u32)(insn) & 0xffff) // code and registers
#define OP(code, regs) ((code) | (regs) << 8)
#define INSN_IMM(insn) ((__u32)((insn) >> 32))

// forged_exit: the exit at i may return SECCOMP_FORGED. The kernel converts BPF_RET|BPF_K to a move
// into r0 right before the exit (blinded: two constants xored in ax); anything else returns the
// accumulator, whose value can't be told.
static __always_inline int forged_exit(struct filter_scan *s, __u32 i)
{
	if (!i)
		return 1;
	__u64 set = filter_insn(s, i - 1);
	if (INSN_OP(set) == OP(INSN_MOV32_K, REGS(0, 0)))
		return INSN_IMM(set) == SECCOMP_FORGED;
	if (INSN_OP(set) == OP(INSN_XOR32_X, REGS(0, 0)) || INSN_OP(set) == OP(INSN_XOR64_X, REGS(0, 0)))
		return 0; // SECCOMP_RET_KILL_THREAD
	__u32 ax = INSN_OP(set) == OP(INSN_MOV32_X, REGS(0, REG_AX + 1)) ? REG_AX + 1 : REG_AX;
	if (INSN_OP(set) != OP(INSN_MOV32_X, REGS(0, ax)) || i < 3)
		return 1;
	__u64 key = filter_insn(s, i - 2), val = filter_insn(s, i - 3);
	if (INSN_OP(key) != OP(INSN_XOR32_K, REGS(ax, 0)) || INSN_OP(val) != OP(INSN_MOV32_K, REGS(ax, 0)))
		return 1;
	return (INSN_IMM(key) ^ INSN_IMM(val)) == SECCOMP_FORGED;
}

static long filter_step(__u32 n, struct filter_scan *s)
{
	if (s->i >= s->len) {
		struct seccomp_filter *f = (void *)s->filter;
		if (!f) {
			s->clean = 1;
			return 1;
		}
		struct bpf_prog *prog = BPF_CORE_READ(f, prog);
		if (BPF_CORE_READ(f, notif) || !prog)
			return 1;
		s->filter = (__u64)BPF_CORE_READ(f, prev);
		s->insns = (__u64)&prog->insnsi;
		s->len = BPF_CORE_READ(prog, len);
		s->i = 0;
		return !s->len;
	}
	__u32 i = s->i++;
	__u64 insn = filter_insn(s, i);
	__u8 code = insn;
	if (code == INSN_EXIT)
		return forged_exit(s, i);
	// A jump straight to an exit skips the move before it: that exit returns the accumulator.
	if (((code & 7) == CLASS_JMP || (code & 7) == CLASS_JMP32) && code != INSN_CALL)
		return (__u8)filter_insn(s, i + 1 + (__s16)(insn >> 16)) == INSN_EXIT;
	return 0;
}

// forged_syscalls: a seccomp filter the current process was started under can answer its syscalls in the
// kernel's place: through a listener, which puts its own file behind an open, or by returning success.
// Its caller then decides what root's files say. A filter that only refuses or kills (containers,
// Flatpak) passes. At exec only: later filters are the program's own.
static __noinline int forged_syscalls(void)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	if (!bpf_core_type_exists(struct seccomp_filter))
		return 0;
	struct filter_scan s = {.filter = (__u64)BPF_CORE_READ(task, seccomp.filter)};
	if (!s.filter)
		return 0;
	bpf_loop(FILTER_STEPS, filter_step, &s, 0);
	return !s.clean;
}

// own_mounts: exe's app builds the container it runs in (Steam's pressure-vessel).
static __always_inline int own_mounts(struct inode_key *exe)
{
	__u64 *set = bpf_map_lookup_elem(&guard_bin_rules, exe);
	if (!set)
		return 0;
	__u32 id = *set;
	struct argv_set *as = bpf_map_lookup_elem(&trust_argv_sets, &id);
	return as && (as->flags & ARGV_OWN_MOUNTS);
}

// trust_suspect: the current thread group is code-suspect (trust_code_suspect). It runs code its
// caller chose as its exe, so it holds none of the exe's writer or updater rights: otherwise a
// marked Discord could plant a clean binary its catalog refresh admits as updater-made. Loading
// what the app's writers made stays allowed. A whitelisted process in foreign mounts that exec
// didn't mark (older than the daemon, or than its exe's admission) is marked here.
// Global helpers: verified once (1M-insn budget).
__noinline int trust_suspect(void)
{
	if (code_suspect())
		return 1;
	if (!foreign_mounts())
		return 0;
	struct inode_key k = {};
	if (!current_exe_key(&k))
		return 0;
	__u8 *f = bpf_map_lookup_elem(&guard_trusted_files, &k);
	if (!f || !(*f & TRUSTED_BINARY) || own_mounts(&k))
		return 0;
	mark_argv(WHY_MOUNTNS);
	return 1;
}

// trust_writer_bits: the reserved-name bits the current process may bind.
__noinline __u64 trust_writer_bits(void)
{
	if (trust_suspect())
		return 0;
	return current_writer_bits();
}

// glob_name_bits: the reserved patterns matching name (exact, then one probe per affix shape).
static __always_inline __u64 glob_name_bits(const unsigned char *name, __u32 n)
{
	struct glob_name_key k = {};
	__u64 bits = 0;
	__u64 *v;
	if (n < GLOB_NAME_MAX) {
		k.kind = GLOB_EXACT;
		k.len = n;
		bpf_probe_read_kernel(k.s, n & (GLOB_NAME_MAX - 1), name);
		v = bpf_map_lookup_elem(&guard_glob_names, &k);
		if (v)
			bits |= *v;
	}
	for (__u32 i = 0; i < GLOB_AFFIX_MAX; i++) {
		__u32 idx = i;
		struct glob_affix *a = bpf_map_lookup_elem(&guard_glob_affixes, &idx);
		if (!a || !a->kind)
			break;
		__u32 l = a->len;
		if (!l || l >= GLOB_NAME_MAX || l > n)
			continue;
		__builtin_memset(&k, 0, sizeof(k));
		k.kind = a->kind;
		k.len = l;
		const unsigned char *src = name;
		if (a->kind == GLOB_SUFFIX)
			src += n - l;
		bpf_probe_read_kernel(k.s, l & (GLOB_NAME_MAX - 1), src);
		v = bpf_map_lookup_elem(&guard_glob_names, &k);
		if (v)
			bits |= *v;
	}
	return bits;
}

// glob_root_bits: the reservations of dir and its ancestors, each keyed by its own inode_dev (see
// under_guarded_tree). 32 steps cover any glob: a match sits a fixed, shallow distance below its
// root.
static __always_inline __u64 glob_root_bits(struct dentry *dir)
{
	struct inode *inode = NULL;
	bpf_probe_read_kernel(&inode, sizeof(inode), &dir->d_inode);
	if (!inode)
		return 0;
	struct inode_key k = {};
	__u64 bits = 0;
	struct dentry *d = dir;
	for (int i = 0; i < 32; i++) {
		struct inode *di = NULL;
		bpf_probe_read_kernel(&di, sizeof(di), &d->d_inode);
		if (di) {
			bpf_probe_read_kernel(&k.ino, sizeof(k.ino), &di->i_ino);
			k.dev = inode_dev((__u64)di);
			__u64 *v = bpf_map_lookup_elem(&guard_glob_roots, &k);
			if (v)
				bits |= *v;
		}
		struct dentry *parent = dentry_parent(d);
		if (!parent || parent == d)
			break;
		d = parent;
	}
	return bits;
}

// glob_denied: binding dentry's name in dir would create a path a catalog glob can match, and the
// current exe is not a writer for it. Covers create/mkdir/symlink/link/rename-to and write-opens
// of a matched file the refresh has not whitelisted yet.
static __noinline int glob_denied(struct dentry *dir, struct dentry *dentry)
{
	if (!dir || !dentry)
		return 0;
	const unsigned char *name = NULL;
	__u32 n = 0;
	bpf_probe_read_kernel(&name, sizeof(name), &dentry->d_name.name);
	bpf_probe_read_kernel(&n, sizeof(n), &dentry->d_name.len);
	if (!name || !n)
		return 0;

	__u64 reserved = 0;
	if (n < GLOB_NAME_MAX) {
		struct inode *dino = NULL;
		bpf_probe_read_kernel(&dino, sizeof(dino), &dir->d_inode);
		struct glob_child_key ck = {};
		if (fill_inode_key(dino, &ck.parent)) {
			bpf_probe_read_kernel(ck.s, n & (GLOB_NAME_MAX - 1), name);
			__u64 *v = bpf_map_lookup_elem(&guard_glob_children, &ck);
			if (v)
				reserved |= *v;
		}
	}
	__u64 bits = glob_name_bits(name, n);
	if (bits)
		reserved |= glob_root_bits(dir) & bits;
	if (!reserved)
		return 0;
	return (reserved & ~trust_writer_bits()) != 0;
}

// glob_child_denied: dentry is a reserved child of dir (a fixed directory on the way to a glob root)
// and the current exe writes none of its bits. Roots are inode-keyed: a non-writer that renamed or
// removed one could have a writer recreate it unregistered, plant in it, and have the next reload
// register the plant (an anchored input, a lib dir the refresh adopts).
static __noinline int glob_child_denied(struct dentry *dir, struct dentry *dentry)
{
	if (!dir || !dentry)
		return 0;
	const unsigned char *name = NULL;
	__u32 n = 0;
	bpf_probe_read_kernel(&name, sizeof(name), &dentry->d_name.name);
	bpf_probe_read_kernel(&n, sizeof(n), &dentry->d_name.len);
	if (!name || !n || n >= GLOB_NAME_MAX)
		return 0;
	struct inode *dino = NULL;
	bpf_probe_read_kernel(&dino, sizeof(dino), &dir->d_inode);
	struct glob_child_key ck = {};
	if (!fill_inode_key(dino, &ck.parent))
		return 0;
	bpf_probe_read_kernel(ck.s, n & (GLOB_NAME_MAX - 1), name);
	__u64 *v = bpf_map_lookup_elem(&guard_glob_children, &ck);
	if (!v || !*v)
		return 0;
	return (*v & ~trust_writer_bits()) != 0;
}

// glob_move_denied: a directory moved under roots it was not already under carries its whole
// subtree past glob_denied's per-name check (plant outside, mv in).
static __noinline int glob_move_denied(struct dentry *from_dir, struct dentry *to_dir)
{
	if (!from_dir || !to_dir)
		return 0;
	__u64 fresh = glob_root_bits(to_dir);
	if (!fresh)
		return 0;
	fresh &= ~glob_root_bits(from_dir);
	if (!fresh)
		return 0;
	return (fresh & ~trust_writer_bits()) != 0;
}

// glob_lib_trusted: dentry's name is reserved below one of its ancestors for a bit the current exe
// writes, so only that app's own binaries could have bound or rewritten it (glob_denied). Limited to
// the app's writers so a pre-daemon plant under one app's root never loads into another app.
static __noinline int glob_lib_trusted(struct dentry *dentry)
{
	if (!dentry)
		return 0;
	const unsigned char *name = NULL;
	__u32 n = 0;
	bpf_probe_read_kernel(&name, sizeof(name), &dentry->d_name.name);
	bpf_probe_read_kernel(&n, sizeof(n), &dentry->d_name.len);
	if (!name || !n)
		return 0;
	__u64 bits = glob_name_bits(name, n);
	if (!bits)
		return 0;
	bits &= current_writer_bits();
	if (!bits)
		return 0;
	struct dentry *dir = dentry_parent(dentry);
	if (!dir || dir == dentry)
		return 0;
	return (glob_root_bits(dir) & bits) != 0;
}

// trust_input_misplaced: d's name is an anchored input of the current exe's app, and no ancestor
// root reserves it for that app: it emits and returns 1. The name is checked only where it is bound,
// so a directory on the way symlinked or mounted elsewhere (a FUSE mount root has no parent) reaches
// a caller's file. Global, so the verifier checks it once (1M-insn budget).
__noinline int trust_input_misplaced(__u64 d)
{
	struct dentry *dentry = (struct dentry *)d;
	if (!dentry)
		return 0;
	__u32 zero = 0;
	__u64 *anchored = bpf_map_lookup_elem(&guard_glob_anchored, &zero);
	if (!anchored)
		return 0;
	__u64 bits = *anchored;
	if (!bits)
		return 0;
	bits &= current_writer_bits(); // before the name probes: most opens are by no writer
	if (!bits)
		return 0;
	const unsigned char *name = NULL;
	__u32 n = 0;
	bpf_probe_read_kernel(&name, sizeof(name), &dentry->d_name.name);
	bpf_probe_read_kernel(&n, sizeof(n), &dentry->d_name.len);
	if (!name || !n)
		return 0;
	bits &= glob_name_bits(name, n);
	if (!bits)
		return 0;
	struct dentry *dir = dentry_parent(dentry);
	if (dir && dir != dentry && (glob_root_bits(dir) & bits))
		return 0;
	emit(dentry, TRUST_ANCHORED);
	return 1;
}

static __always_inline int deny_plant(struct dentry *dentry)
{
	emit(dentry, TRUST_PLANT);
	return -EPERM;
}

static __always_inline int mark_code_suspect(void)
{
	__u32 why = suspect_of((struct task_struct *)bpf_get_current_task());
	if (why && why != SUSPECT_UNJUDGED)
		return 0; // already marked; a launch mark keeps its reason
	return deny_if(mark_current(SUSPECT_PRELOAD));
}

#define ROOT_SECRET 1 // whitelist-mode: holds secrets
#define ROOT_CODE 2   // read-only lib_dir: world-readable code only its writers may change

// guarded_root_kind: ROOT_SECRET or ROOT_CODE for the innermost guarded root at or above dentry, 0
// outside every root. Nested roots are refused at config load. Per-ancestor key devices: see
// under_guarded_tree.
static __noinline int guarded_root_kind(struct dentry *dentry)
{
	if (!dentry)
		return 0;
	struct inode *inode = NULL;
	bpf_probe_read_kernel(&inode, sizeof(inode), &dentry->d_inode);
	if (!inode)
		return 0;
	struct inode_key k = {};
	struct dentry *d = dentry;
	for (int i = 0; i < 32; i++) {
		struct inode *di = NULL;
		bpf_probe_read_kernel(&di, sizeof(di), &d->d_inode);
		if (di) {
			bpf_probe_read_kernel(&k.ino, sizeof(k.ino), &di->i_ino);
			k.dev = inode_dev((__u64)di);
			__u64 *users = bpf_map_lookup_elem(&guard_trusted_dirs, &k);
			if (users)
				return (*users & TRUSTED_DIR_ANY) ? ROOT_SECRET : ROOT_CODE;
		}
		struct dentry *parent = NULL;
		bpf_probe_read_kernel(&parent, sizeof(parent), &d->d_parent);
		if (!parent || parent == d)
			break;
		d = parent;
	}
	return 0;
}

// trust_suspect_denied: a code-suspect process (trust_code_suspect) is refused a regular file below
// a secret root, and any change below an app's code tree: code it runs as a whitelisted binary
// would plant an extension or module there for the next clean start to run. A non-whitelisted exe's
// denial is the guard's to report; a runtime-only row is a temporary grant's (tempgrant.go). Global,
// so the verifier checks it once rather than at every call site (1M-insn budget); callers return
// -EPERM themselves, as an LSM must return a known errno.
__noinline int trust_suspect_denied(__u64 dir, int change)
{
	struct dentry *dentry = (struct dentry *)dir;
	if (!trust_suspect())
		return 0;
	__u32 why = suspect_of((struct task_struct *)bpf_get_current_task());
	if (!why)
		why = SUSPECT_ARGV; // trust_suspect's own mark, not recorded
	__u32 kind = why == SUSPECT_LAUNCH ? TRUST_LAUNCH : why == SUSPECT_ARGV ? TRUST_ARGV :
		     why == SUSPECT_BUNFIG ? TRUST_BUNFIG : why == SUSPECT_PROFILE ? TRUST_PROFILE :
		     why == SUSPECT_UNJUDGED ? TRUST_UNJUDGED : TRUST_SUSPECT;
	int root = guarded_root_kind(dentry);
	if (root != ROOT_SECRET && !(root == ROOT_CODE && change))
		return 0;
	if (current_exe_flags() & (TRUSTED_BINARY | TRUSTED_RUNTIMES))
		emit(dentry, kind);
	return 1;
}

static __always_inline int suspect_denied(struct dentry *dentry, int change)
{
	return deny_if(trust_suspect_denied((__u64)dentry, change));
}

// creds_overridden: the kernel acts with other creds on the task's behalf. overlayfs opens a file's
// backing file so, after file_open judged the overlay file at the path the caller sees; the
// backing file's dentry is in the upper or lower layer, outside every guarded root.
static __always_inline int creds_overridden(void)
{
	struct task_struct *t = (struct task_struct *)bpf_get_current_task();
	const struct cred *c = NULL, *rc = NULL;
	bpf_probe_read_kernel(&c, sizeof(c), &t->cred);
	bpf_probe_read_kernel(&rc, sizeof(rc), &t->real_cred);
	return c != rc;
}

// trust_profile_anchor: the current exe's rule set names dentry (in dir) a profile anchor and no
// secret root holds dir: the browser runs on a profile its caller made (a user.js turning file://
// isolation off, an extension), whose pages read whatever the exe may. It and every process it
// starts, across exec, are code-suspect for life (SUSPECT_PROFILE). A planted profile in another
// guarded tree is refused to the browser by that tree's guard. 1: the mark can't be recorded, the
// caller refuses the operation. Static: path_symlink passes its BTF ctx pointer, which a global
// function's scalar argument refuses; each hook calls it once.
static __noinline int trust_profile_anchor(struct dentry *dir, struct dentry *dentry)
{
	if (!dir || !dentry)
		return 0;
	struct inode_key ek = {};
	if (!current_exe_key(&ek))
		return 0;
	__u64 *set = bpf_map_lookup_elem(&guard_bin_rules, &ek);
	if (!set)
		return 0;
	__u32 id = *set;
	struct argv_set *as = bpf_map_lookup_elem(&trust_argv_sets, &id);
	if (!as || !(as->flags & ARGV_ANCHORED))
		return 0;
	if (suspect_of((struct task_struct *)bpf_get_current_task()) == SUSPECT_PROFILE)
		return 0;
	const unsigned char *name = NULL;
	__u32 n = 0;
	bpf_probe_read_kernel(&name, sizeof(name), &dentry->d_name.name);
	bpf_probe_read_kernel(&n, sizeof(n), &dentry->d_name.len);
	if (!name || !n || n >= ARGV_KEY)
		return 0;
	struct argv_key k = {.set = id, .kind = ARGV_PROFILE};
	if (bpf_probe_read_kernel_str(k.name, sizeof(k.name), name) < 0)
		return 0;
	if (!bpf_map_lookup_elem(&trust_argv, &k))
		return 0;
	if (guarded_root_kind(dir) == ROOT_SECRET)
		return 0;
	if (mark_current(SUSPECT_PROFILE))
		return 1;
	emit(dentry, TRUST_PROFILE_MARK);
	return 0;
}

// #2 library load allowlist: a whitelisted binary may map a library or executable code only from a trusted
// library (allow_lib), an auto-trusted system file (root-owned, root-only-writable dir), a guarded
// tree, its own JIT output or one of its app's reserved library names. An
// untrusted exec-map is the shape of an LD_PRELOAD/dlopen of attacker code: logged and denied. Any
// other process mapping such code is marked code-suspect instead (trust_code_suspect).
SEC("lsm/mmap_file")
int trust_mmap(unsigned long long *ctx)
{
	struct file *file = (struct file *)ctx[0];
	unsigned long prot = (unsigned long)ctx[2];
	if (!file)
		return 0;
	if (!(prot & PROT_EXEC) && !((unsigned long)ctx[3] & MAP_DENYWRITE))
		return 0;

	struct inode *inode;
	bpf_probe_read_kernel(&inode, sizeof(inode), &file->f_inode);
	// Never TRUSTED_BINARY: that flag is given by path, also to a file the ledger refused.
	if (mappable_flags(inode) & TRUSTED_LIB)
		return 0; // explicitly trusted
	struct inode *exe = current_exe_inode();
	if (inode == exe)
		return 0; // a process's own image is its identity, not injected code
	int exe_trusted = current_exe_flags() & TRUSTED_BINARY;

	struct dentry *dentry;
	bpf_probe_read_kernel(&dentry, sizeof(dentry), &file->f_path.dentry);
	if (mount_vouches_ownership(inode) && is_system_trusted(inode, dentry))
		return 0; // auto-trusted root-owned system library
	if (under_guarded_tree(inode, dentry))
		return 0; // inside a write-protected guarded tree this exe may load from
	if (jit_self_created(inode))
		return 0; // runtime-generated code: this process made it, nothing else wrote it
	if (glob_lib_trusted(dentry))
		return 0; // reserved name below its root: only this app's binaries could write it

	if (!exe_trusted)
		return mark_code_suspect();
	emit(dentry, TRUST_LIBLOAD);
	return -EPERM;
}

// --- #1: writer attribution for user-writable whitelisted binaries ---
// A protected target is a TRUSTED_BINARY/TRUSTED_LIB inode that is NOT an auto-trusted system file,
// i.e. at a user-writable path where same-user malware could replace it and have the daemon
// re-admit the replacement. Only its own resources' updaters may modify it.
// Root-owned system binaries are exempt (package manager upgrades; non-root can't touch them).
static __always_inline int protected_writable_target(struct inode *inode, struct dentry *dentry)
{
	if (!(protected_flags(inode) & (TRUSTED_BINARY | TRUSTED_LIB)))
		return 0;
	if (is_system_trusted(inode, dentry))
		return 0; // root-owned system binary: not our concern
	return 1;
}

// trust_updater_bits: the resources whose binaries the current process may update (see
// trust_suspect).
__noinline __u64 trust_updater_bits(void)
{
	struct inode_key ek = {};
	if (trust_suspect() || !current_exe_key(&ek))
		return 0;
	__u64 *v = bpf_map_lookup_elem(&guard_bin_updaters, &ek);
	return v ? *v : 0;
}

// caller_updates: the current exe is an updater of one of the resources whitelisting inode.
static __always_inline int caller_updates(struct inode *inode)
{
	struct inode_key tk = {};
	if (!fill_inode_key(inode, &tk))
		return 0;
	__u64 *owner = bpf_map_lookup_elem(&guard_bin_owner, &tk);
	return owner && (*owner & trust_updater_bits());
}

static __always_inline int deny_if_protected(struct inode *inode, struct dentry *dentry)
{
	if (!protected_writable_target(inode, dentry))
		return 0;
	if (caller_updates(inode))
		return 0; // the app's own updater may replace it
	emit(dentry, TRUST_WRITEBLOCK);
	return -EPERM;
}

// origin_record claims a just-created inode for the current exe when it is an updater. Any other
// creator (a code-suspect updater too) drops the row: it can only be a previous inode's whose number
// this one reuses.
static __always_inline void origin_record(struct inode *inode, __u32 f_mode)
{
	struct inode_key k = {};
	struct bin_origin o = {};
	if (!fill_inode_key(inode, &k))
		return;
	if (!trust_updater_bits() || !current_exe_key(&o.exe)) {
		bpf_map_delete_elem(&guard_bin_origin, &k);
		return;
	}
	__u64 *set = bpf_map_lookup_elem(&guard_bin_rules, &o.exe);
	o.rules = set ? *set + 1 : 0;
	bpf_map_update_elem(&guard_bin_origin, &k, &o, BPF_ANY);
	struct bin_origin *row = bpf_map_lookup_elem(&guard_bin_origin, &k);
	if (row && foreign_writer(inode, f_mode, &row->tainted))
		row->tainted = 1;
}

// origin_taint_foreign: any other exe, or a code-suspect process of the updater's, opening or
// truncating a recorded inode for writing makes its content no longer the updater's. Permanent.
static __always_inline void origin_taint_foreign(struct inode *inode)
{
	struct inode_key k = {};
	if (!fill_inode_key(inode, &k))
		return;
	struct bin_origin *o = bpf_map_lookup_elem(&guard_bin_origin, &k);
	if (!o)
		return;
	struct inode_key ek = {};
	if (!trust_suspect() && current_exe_key(&ek) && ek.dev == o->exe.dev && ek.ino == o->exe.ino)
		return;
	// Full barrier: this open then looks for the row protecting an admitted binary, whose writer reads
	// tainted again after it (TrustGuard.AllowReplacement).
	__sync_val_compare_and_swap(&o->tainted, 0, 1);
}

// Each judge_* body runs from its path_* hook and again from the inode_* one, the only one a change made
// through a stacked filesystem reaches (guard.bpf.c, judge_unlink).
static __always_inline int judge_unlink(struct dentry *dir, struct dentry *dentry)
{
	int r = suspect_denied(dir, 1);
	if (r)
		return r;
	struct inode *inode;
	bpf_probe_read_kernel(&inode, sizeof(inode), &dentry->d_inode);
	return deny_if_protected(inode, dentry);
}

SEC("lsm/path_unlink")
int trust_path_unlink(unsigned long long *ctx)
{
	struct dentry *dentry = (struct dentry *)ctx[1];
	return dentry ? judge_unlink(path_dentry((void *)ctx[0]), dentry) : 0;
}

static __always_inline int judge_rename(struct dentry *old_dir, struct dentry *old_dentry, struct dentry *new_dir,
					struct dentry *new_dentry, unsigned int flags)
{
	// Deny a non-app caller renaming a protected binary AWAY (old_dentry) or anything OVER one
	// (new_dentry victim).
	if (old_dentry) {
		struct inode *oi;
		bpf_probe_read_kernel(&oi, sizeof(oi), &old_dentry->d_inode);
		int r = deny_if_protected(oi, old_dentry);
		if (r)
			return r;
	}
	if (new_dentry) {
		struct inode *vi;
		bpf_probe_read_kernel(&vi, sizeof(vi), &new_dentry->d_inode);
		int r = deny_if_protected(vi, new_dentry);
		if (r)
			return r;
	}
	if (!old_dentry || !new_dentry)
		return 0;

	// #3: the new name, and a directory arriving under roots it wasn't under. RENAME_EXCHANGE also
	// moves new_dentry's inode to the old name, so it is checked both ways.
	int sr = suspect_denied(old_dir, 1);
	if (!sr)
		sr = suspect_denied(new_dir, 1);
	if (sr)
		return sr;
	if (glob_denied(new_dir, new_dentry))
		return deny_plant(new_dentry);
	if (dentry_is_dir(old_dentry) && glob_move_denied(old_dir, new_dir))
		return deny_plant(new_dentry);
	if (flags & RENAME_EXCHANGE) {
		if (glob_denied(old_dir, old_dentry))
			return deny_plant(old_dentry);
		if (dentry_is_dir(new_dentry) && glob_move_denied(new_dir, old_dir))
			return deny_plant(old_dentry);
	} else if (glob_child_denied(old_dir, old_dentry)) {
		return deny_plant(old_dentry);
	}
	return 0;
}

SEC("lsm/path_rename")
int trust_path_rename(unsigned long long *ctx)
{
	return judge_rename(path_dentry((void *)ctx[0]), (struct dentry *)ctx[1], path_dentry((void *)ctx[2]),
			    (struct dentry *)ctx[3], (unsigned int)ctx[4]);
}

static __always_inline int judge_rmdir(struct dentry *dir, struct dentry *dentry)
{
	// A reserved child removed, like one renamed away (glob_child_denied).
	if (glob_child_denied(dir, dentry))
		return deny_plant(dentry);
	return 0;
}

SEC("lsm/path_rmdir")
int trust_path_rmdir(unsigned long long *ctx)
{
	return judge_rmdir(path_dentry((void *)ctx[0]), (struct dentry *)ctx[1]);
}

SEC("lsm/inode_rmdir")
int trust_inode_rmdir(unsigned long long *ctx)
{
	struct dentry *dentry = (struct dentry *)ctx[1];
	return dentry ? judge_rmdir(dentry_parent(dentry), dentry) : 0;
}

SEC("lsm/file_open")
int trust_file_open(unsigned long long *ctx)
{
	struct file *file = (struct file *)ctx[0];
	if (!file)
		return 0;
	__u32 f_mode = 0;
	bpf_probe_read_kernel(&f_mode, sizeof(f_mode), &file->f_mode);
	struct inode *inode;
	bpf_probe_read_kernel(&inode, sizeof(inode), &file->f_inode);

	// Provenance bookkeeping first: a creating open is also a write-open, and the creator must not
	// taint its own new inode.
	__u32 f_flags = 0;
	bpf_probe_read_kernel(&f_flags, sizeof(f_flags), &file->f_flags);
	if ((f_flags & __O_TMPFILE) || ((f_flags & O_CREAT) && (f_flags & O_EXCL)))
		jit_claim(inode, f_mode);
	if ((f_flags & __O_TMPFILE) || (f_mode & FMODE_CREATED))
		origin_record(inode, f_mode); // no-op unless the creator is an updater
	if (f_mode & FMODE_WRITE) {
		if (jit_foreign_write(inode, SUSPECT_PRELOAD))
			return -EPERM;
		origin_taint_foreign(inode);
	}

	struct dentry *dentry;
	bpf_probe_read_kernel(&dentry, sizeof(dentry), &file->f_path.dentry);
	if (!dentry)
		return 0;
	if (!dentry_is_dir(dentry)) {
		int r = suspect_denied(dentry, (f_mode & FMODE_WRITE) != 0);
		if (r)
			return r;
		if (!creds_overridden()) {
			if (trust_profile_anchor(dentry_parent(dentry), dentry))
				return -EPERM;
			if (trust_input_misplaced((__u64)dentry))
				return -EPERM;
		}
	}

	if (!(f_mode & FMODE_WRITE))
		return 0; // only a write-open can modify the binary in place
	int r = deny_if_protected(inode, dentry);
	if (r)
		return r;
	// A match the refresh hasn't whitelisted yet (fresh Proton download) is not TRUSTED_BINARY.
	if (glob_denied(dentry_parent(dentry), dentry))
		return deny_plant(dentry);
	return 0;
}

static __always_inline int judge_new(struct dentry *dir, struct dentry *dentry)
{
	int r = suspect_denied(dir, 1);
	if (r)
		return r;
	if (glob_denied(dir, dentry))
		return deny_plant(dentry);
	return 0;
}

static __always_inline int inode_new(struct dentry *dentry)
{
	return dentry ? judge_new(dentry_parent(dentry), dentry) : 0;
}

SEC("lsm/path_mknod")
int trust_path_mknod(unsigned long long *ctx)
{
	// Also regular-file creation: open(O_CREAT) reaches it via may_o_create().
	return judge_new(path_dentry((void *)ctx[0]), (struct dentry *)ctx[1]);
}

SEC("lsm/inode_create")
int trust_inode_create(unsigned long long *ctx)
{
	return inode_new((struct dentry *)ctx[1]);
}

SEC("lsm/inode_mknod")
int trust_inode_mknod(unsigned long long *ctx)
{
	return inode_new((struct dentry *)ctx[1]);
}

SEC("lsm/inode_mkdir")
int trust_inode_mkdir(unsigned long long *ctx)
{
	return inode_new((struct dentry *)ctx[1]);
}

// No profile anchor: the program's own view of its profile is what path_symlink judged.
SEC("lsm/inode_symlink")
int trust_inode_symlink(unsigned long long *ctx)
{
	return inode_new((struct dentry *)ctx[1]);
}

SEC("lsm/path_mkdir")
int trust_path_mkdir(unsigned long long *ctx)
{
	return judge_new(path_dentry((void *)ctx[0]), (struct dentry *)ctx[1]);
}

// Chromium's profile lock (SingletonLock) is a symlink: this hook runs before the filesystem can
// refuse it, so a profile on one that has no symlinks is marked too.
SEC("lsm/path_symlink")
int trust_path_symlink(unsigned long long *ctx)
{
	struct dentry *dentry = (struct dentry *)ctx[1];
	struct dentry *dir = path_dentry((void *)ctx[0]);
	int r = suspect_denied(dir, 1);
	if (r)
		return r;
	if (trust_profile_anchor(dir, dentry))
		return -EPERM;
	if (glob_denied(dir, dentry))
		return deny_plant(dentry);
	return 0;
}

static __always_inline int judge_link(struct dentry *old_dentry, struct dentry *dir, struct dentry *new_dentry)
{
	int r = judge_new(dir, new_dentry);
	if (r)
		return r;
	// A second name for a not-yet-whitelisted match would let it be rewritten under that name.
	if (old_dentry && glob_denied(dentry_parent(old_dentry), old_dentry))
		return deny_plant(old_dentry);
	return 0;
}

SEC("lsm/path_link")
int trust_path_link(unsigned long long *ctx)
{
	return judge_link((struct dentry *)ctx[0], path_dentry((void *)ctx[1]), (struct dentry *)ctx[2]);
}

SEC("lsm/inode_link")
int trust_inode_link(unsigned long long *ctx)
{
	struct dentry *new_dentry = (struct dentry *)ctx[2];
	return new_dentry ? judge_link((struct dentry *)ctx[0], dentry_parent(new_dentry), new_dentry) : 0;
}

// memfd_create() allocates its file without security_file_open(), so a memfd's provenance is
// recorded where the kernel makes it: the first link in NVIDIA's JIT fallback chain (memfd,
// O_TMPFILE, mkstemp) and the only one an LSM hook can't see.
//
// Best-effort like every trust program: if the symbol is inlined/renamed the attach fails, memfd
// exec-maps stay denied, and the driver falls through to file-backed fallbacks that file_open does
// see.
SEC("fexit/memfd_alloc_file")
int trust_memfd_alloc(unsigned long long *ctx)
{
	// fexit context: the traced function's arguments, then its return value.
	struct file *file = (struct file *)ctx[2];
	if (!file || BPF_IS_ERR_PTR(file))
		return 0;
	struct inode *inode;
	bpf_probe_read_kernel(&inode, sizeof(inode), &file->f_inode);
	jit_claim(inode, 0);
	return 0;
}

SEC("lsm/path_truncate")
int trust_path_truncate(unsigned long long *ctx)
{
	struct dentry *dentry = path_dentry((void *)ctx[0]);
	if (!dentry)
		return 0;
	struct inode *inode;
	bpf_probe_read_kernel(&inode, sizeof(inode), &dentry->d_inode);
	int r = deny_if_protected(inode, dentry);
	if (r)
		return r;
	if (glob_denied(dentry_parent(dentry), dentry))
		return deny_plant(dentry);
	// Last: first it costs path_truncate 2x the verifier steps (1M-insn budget).
	if (trust_suspect_denied((__u64)dentry, 1))
		return -EPERM;
	origin_taint_foreign(inode);
	return 0;
}

// Code-suspect lifecycle (trust_code_suspect), and trust_env_dials'. Fork (proc_state.h): the child
// shares the mapped code and the env. A child whose dial can't be copied is marked instead.
SEC("lsm/task_alloc")
int trust_task_alloc(unsigned long long *ctx)
{
	return suspect_task_alloc((struct task_struct *)ctx[0], ctx[1]);
}

SEC("tp_btf/sched_process_fork")
int trust_sched_process_fork(unsigned long long *ctx)
{
	struct task_struct *parent = (struct task_struct *)ctx[0];
	struct task_struct *child = (struct task_struct *)ctx[1];
	if (parent && child && !is_kthread(parent))
		suspect_fork(parent, child);
	return 0;
}

static long note_file_sb(struct bpf_map *map, struct inode_key *k, __u8 *flags, __u64 *sbdev)
{
	exe_note_sb_gone(k, *sbdev);
	return 0;
}

// trust_sb_delete runs in generic_shutdown_super, before the filesystem releases its dev for reuse
// (kill_block_super's bdev put, kill_anon_super's free_anon_bdev), so a dying superblock's dev is
// unvouched before another superblock can take it, whatever the mountinfo re-sync's latency.
SEC("lsm/sb_delete")
int trust_sb_delete(unsigned long long *ctx)
{
	struct super_block *sb = (struct super_block *)ctx[0];
	if (!sb)
		return 0;
	dev_t d = 0;
	bpf_probe_read_kernel(&d, sizeof(d), &sb->s_dev);
	__u64 dev = d;
	// Tombstone before the delete: a sync that read mountinfo while this sb lived can only put the
	// dev back once the tombstone already marks it stale.
	__u32 k = DEV_SEQ_NOW;
	__u64 *seq = bpf_map_lookup_elem(&guard_dev_seq, &k);
	__u64 now = 0;
	if (seq) {
		__sync_fetch_and_add(seq, 1);
		now = *seq; // >= this death's number: a racing death only makes the tombstone stricter
	}
	if (!seq || bpf_map_update_elem(&guard_dead_devs, &dev, &now, BPF_ANY)) {
		k = DEV_SEQ_LOST;
		__u64 *lost = bpf_map_lookup_elem(&guard_dev_seq, &k);
		if (lost)
			__sync_fetch_and_add(lost, 1);
	}
	bpf_map_delete_elem(&guard_vouched_devs, &dev);
	bpf_for_each_map_elem(&guard_trusted_files, note_file_sb, &dev, 0); // exe_supersede.h
	return 0;
}

// launch_rule_at reads the name at buf[off] into s->key (up to '=' or NUL, an APP to NUL only; an
// OPT token also stops at a space, and at a digit right after its 4th byte, so -Xmx4g is "-Xmx";
// with words, a flag stops at its words-th '-' past the leading two) and looks it up. A flag or
// option name reads '_' as '-', as Node's parser does (--inspect_brk). A name too long for the key
// matches nothing. Sets s->vpos past an ENV name's '='.
static __noinline struct launch_rule *launch_rule_at(struct launch_scan *s, __u32 kind, __u32 off, __u32 words)
{
	int done = 0;
	__u32 dashes = 0;
	s->key.kind = kind;
	if (kind == LAUNCH_ENV)
		s->vpos = 0; // no '=': no value to judge
	for (int j = 0; j < LAUNCH_KEY; j++) {
		char c = 0;
		if (!done) {
			c = s->buf[(off + j) & (LAUNCH_BUF - 1)];
			if (c == '=' && kind == LAUNCH_ENV)
				s->vpos = off + j + 1;
			if (c == '_' && j >= 2 && (kind == LAUNCH_ARG || kind == LAUNCH_OPT))
				c = '-';
			if (c == '-' && j >= 2 && words)
				dashes++;
			// Chromium trims ASCII whitespace off an argument: '--headless ' is --headless.
			if (c == 0 || (c == '=' && kind != LAUNCH_APP) || (words && dashes == words) ||
			    (kind == LAUNCH_ARG && (c == ' ' || (c >= '\t' && c <= '\r'))) ||
			    (kind == LAUNCH_OPT && (c == ' ' || (j == 4 && c >= '0' && c <= '9')))) {
				done = 1;
				c = 0;
			}
		}
		s->key.name[j] = c;
	}
	if (!done)
		return NULL;
	return bpf_map_lookup_elem(&trust_launch, &s->key);
}

// launch_token judges buf's value one byte per step: at each token's start its name must be an OPT
// entry for this runtime; then the token is skipped to the next separator. Every isspace() byte
// separates, as in the JVM's option parser (Node splits on ' ' only: more tokens here, fail closed).
// 1 stops the walk.
static __always_inline long launch_token(struct launch_scan *s)
{
	__u32 off = s->tok;
	char c = s->buf[off & (LAUNCH_BUF - 1)];
	if (c == 0 || off >= LAUNCH_BUF) {
		s->tok = 0;
		return 0;
	}
	s->tok = off + 1;
	if (c == ' ' || (c >= '\t' && c <= '\r')) {
		s->intok = 0;
		return 0;
	}
	if (s->intok)
		return 0;
	s->intok = 1;
	struct launch_rule *r = launch_rule_at(s, LAUNCH_OPT, off, 0);
	if (!r || !(r->classes & s->classes)) {
		s->risky = 1;
		return 1;
	}
	return 0;
}

// argv_rule_at reads buf's word (a flag or an ENV name up to '=', an ENV_OK whole) into s->akey and
// looks it up. A word too long for the key matches nothing.
static __noinline __u64 *argv_rule_at(struct launch_scan *s, __u32 kind)
{
	int done = 0;
	int fold = kind == ARGV_WORD_FOLD;
	int cut = kind == ARGV_ENV || ((kind == ARGV_WORD || fold) && s->buf[0] == '-');
	s->akey.set = s->set;
	s->akey.kind = kind;
	// Unrolled: clang enters the rolled loop in its middle, a shape verifiers before 6.8 refuse.
#pragma clang loop unroll(full)
	for (int j = 0; j < ARGV_KEY; j++) {
		char c = 0;
		if (!done) {
			c = s->buf[j];
			if (c == 0 || (c == '=' && cut)) {
				done = 1;
				c = 0;
			}
			if (fold && c >= 'A' && c <= 'Z')
				c += 'a' - 'A';
		}
		s->akey.name[j] = c;
	}
	if (!done)
		return NULL;
	return bpf_map_lookup_elem(&trust_argv, &s->akey);
}

// argv_matched reports a matched rule: a deny marks the launch (argv_hit), a warn is only logged.
// The event's path is the word that completed it.
static __always_inline void argv_matched(struct launch_scan *s, int warn)
{
	if (!warn)
		s->argv_hit = 1;
	struct trust_event *e = bpf_ringbuf_reserve(&trust_rb, sizeof(*e), 0);
	if (!e)
		return;
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	e->kind = warn ? TRUST_ARGV_WARN : TRUST_ARGV_MATCH;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_probe_read_kernel_str(e->path, ARGV_KEY, s->akey.name);
	bpf_ringbuf_submit(e, 0);
}

// argv0_basename copies argv[0]'s basename (buf, n the read's return), the text after its last '/',
// into akey.name. 0 when it is empty or longer than any ARGV_ARGV0 name.
static __always_inline int argv0_basename(struct launch_scan *s, long n)
{
	long len = n - 1;
	long start = -1;
	for (int k = 1; k <= ARGV0_NAME; k++) {
		long idx = len - k;
		if (idx < 0) {
			start = 0;
			break;
		}
		if (s->buf[idx & (LAUNCH_BUF - 1)] == '/') {
			start = idx + 1;
			break;
		}
	}
	long blen = len - start;
	if (start < 0 || blen <= 0 || blen >= ARGV0_NAME)
		return 0;
	for (int k = 0; k < ARGV0_NAME; k++)
		s->akey.name[k] = k < blen ? s->buf[(start + k) & (LAUNCH_BUF - 1)] : 0;
	return 1;
}

// argv_argv0 judges argv[0] by its basename (claude runs its embedded ripgrep as `exec -a rg claude`,
// a symlink named rg, or /tmp/rg). An argv[0] the buffer cut off matches, reported as "argv0": its
// basename is in a piece never read here (fail closed).
static __noinline int argv_argv0(struct launch_scan *s, long n)
{
	s->akey.set = s->set;
	s->akey.kind = ARGV_ARGV0;
	__builtin_memset(s->akey.name, 0, ARGV_KEY);
	if (s->cont) {
		s->akey.name[0] = 'a';
		s->akey.name[1] = 'r';
		s->akey.name[2] = 'g';
		s->akey.name[3] = 'v';
		s->akey.name[4] = '0';
	} else if (!argv0_basename(s, n) || !bpf_map_lookup_elem(&trust_argv, &s->akey)) {
		return 0;
	}
	argv_matched(s, 0);
	return 1;
}

// argv_word advances every rule whose next word buf is. The exact lookup goes last: akey then holds
// the word as written, which a match reports.
static __noinline void argv_word(struct launch_scan *s)
{
	__u64 mask = 0;
	__u64 *m;
	if (s->fold) {
		m = argv_rule_at(s, ARGV_WORD_FOLD);
		if (m)
			mask = *m;
	}
	m = argv_rule_at(s, ARGV_WORD);
	if (m)
		mask |= *m;
	if (!mask)
		return;
	for (int i = 0; i < ARGV_RULES; i++) {
		__u32 len = (s->lens >> (i * 4)) & 0xf;
		__u32 p = s->prog[i];
		if (!len || p >= len || p >= ARGV_WORDS || !(mask & (1ULL << (i * ARGV_WORDS + p))))
			continue;
		s->prog[i] = p + 1;
		if (p + 1 == len)
			argv_matched(s, (s->warn >> i) & 1);
	}
}

static __always_inline int short_bit(char c)
{
	if (c >= 'A' && c <= 'Z')
		return c - 'A';
	if (c >= 'a' && c <= 'z')
		return 26 + c - 'a';
	if (c >= '0' && c <= '9')
		return 52 + c - '0';
	return -1;
}

// argv_short judges buf as a getopt cluster: a short_deny letter before any short_arg one (whose
// value the rest is) matches, once a short_with letter was seen too when the set has any. A
// short_line letter's value, the rest or the next word, is left to keyword_step (kwoff, line_next).
// Unanchored like the word rules: `ssh host ls -F` matches too. getopt reads a cluster to its end,
// so one longer than the scan's bound matches (fail closed).
static __noinline void argv_short(struct launch_scan *s)
{
	if (!(s->short_deny | s->short_line) || s->buf[0] != '-' || s->buf[1] == '-')
		return;
	for (int j = 1; j < 32; j++) {
		int b = short_bit(s->buf[j]);
		if (b < 0)
			break;
		__u64 bit = 1ULL << b;
		s->short_seen |= bit & (s->short_deny | s->short_with);
		if ((s->short_seen & s->short_deny) && (!s->short_with || (s->short_seen & s->short_with))) {
			argv_matched(s, 0);
			return;
		}
		if (s->short_arg & bit) {
			if (s->short_line & bit) {
				if (s->buf[j + 1])
					s->kwoff = j + 1;
				else
					s->line_next = 1;
			}
			return;
		}
		if (j == 31)
			argv_matched(s, 0);
	}
}

#define KW_END 0   // NUL
#define KW_SEP 1   // whitespace, '='
#define KW_QUOTE 2 // '"'
// kw_class[c]: KW_* for a byte that ends or skips a keyword, else the byte ASCII-lowercased. A
// table, not comparisons: each compared class is one more path per callback pass (~90k insns).
static const __u8 kw_class[256] = {
	0, 1, 1, 3, 4, 5, 6, 7, 8, 1, 1, 1, 1, 1, 14, 15,
	16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
	1, 33, 2, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
	48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 1, 62, 63,
	64, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111,
	112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 91, 92, 93, 94, 95,
	96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111,
	112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127,
	128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143,
	144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 157, 158, 159,
	160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175,
	176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191,
	192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207,
	208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223,
	224, 225, 226, 227, 228, 229, 230, 231, 232, 233, 234, 235, 236, 237, 238, 239,
	240, 241, 242, 243, 244, 245, 246, 247, 248, 249, 250, 251, 252, 253, 254, 255,
};

// keyword_step judges a config line (`ssh -o 'UserKnownHostsFile x'`) one byte per launch_step, as
// readconf's strdelim reads its keyword: whitespace, '=' and quotes before it skipped, ended by
// whitespace, '=' or the quote closing one opened before it (`"UserKnownHostsFile"/tmp/x`); ASCII
// case folded. A quote inside an unquoted keyword (`User"KnownHostsFile"`, which ssh joins), and a
// line the buffer cut before its keyword ended, match (fail closed). One byte a step: a loop over
// the line is over the verifier's budget. 1 stops the walk.
static __noinline long keyword_step(struct launch_scan *s)
{
	__u32 at = s->kw - 1;
	__u8 c = kw_class[(__u8)s->buf[at & (LAUNCH_BUF - 1)]];
	__u32 n = s->kwlen;
	int lookup = 0;
	s->kw = at + 2;
	if (c == KW_END && s->cont) {
		// the line goes on past the buffer, and its keyword may: match
	} else if (!n && c <= KW_QUOTE) {
		if (c == KW_QUOTE)
			s->kwquote = !s->kwquote;
		else if (c == KW_END)
			s->kw = 0;
		return 0;
	} else if (c > KW_QUOTE) {
		if (n >= ARGV_KEY - 1) {
			s->kw = 0; // longer than any keyword
			return 0;
		}
		s->akey.name[n & (ARGV_KEY - 1)] = c;
		s->kwlen = n + 1;
		return 0;
	} else {
		// KW_END or KW_SEP, or the quote closing one opened before the keyword: look it up. A quote
		// opened inside an unquoted keyword (`User"KnownHostsFile"`, which ssh joins) matches.
		lookup = c != KW_QUOTE || s->kwquote;
	}
	s->kw = 0;
	int warn = 0;
	if (lookup) {
		__u64 *m = bpf_map_lookup_elem(&trust_argv, &s->akey);
		if (!m)
			return 0;
		warn = *m == ARGV_WARN;
	}
	argv_matched(s, warn);
	if (!s->argv_hit)
		return 0;
	s->done = 1;
	return 1;
}

// env_dial records buf's value, an ARGV_DIAL variable's (akey.name: its name), in trust_env_dials.
// 0, and the launch is marked, when it doesn't fit, the variable repeats or the map is full.
// No byte loops: this runs in launch_step, which the verifier re-walks per bpf_loop iteration.
static __noinline int env_dial(struct launch_scan *s)
{
	if (s->cont)
		return 0;
	// The name's length with its NUL: the value's offset in buf, past the '='.
	long off = bpf_probe_read_kernel_str(s->dial.p, AGENT_PATH_MAX, s->akey.name);
	if (off <= 1 || off >= AGENT_PATH_MAX || s->buf[(off - 1) & (AGENT_PATH_MAX - 1)] != '=')
		return 0;
	off &= AGENT_PATH_MAX - 1;
	__builtin_memset(s->dial.p, 0, AGENT_PATH_MAX);
	long n = bpf_probe_read_kernel_str(s->dial.p, AGENT_PATH_MAX, &s->buf[off]);
	// n == AGENT_PATH_MAX: 63 bytes fit only if the 64th is the string's NUL.
	if (n <= 0 || (n == AGENT_PATH_MAX && s->buf[(off + AGENT_PATH_MAX - 1) & (LAUNCH_BUF - 1)]))
		return 0;
	struct proc_key k;
	current_key(&k);
	return bpf_map_update_elem(&trust_env_dials, &k, &s->dial, BPF_NOEXIST) == 0;
}

// argv_env judges an env string. ENV_OK is looked up first so the key a match reports is the NAME
// alone: a value may be a secret.
static __noinline void argv_env(struct launch_scan *s)
{
	if (argv_rule_at(s, ARGV_ENV_OK))
		return;
	__u64 *m = argv_rule_at(s, ARGV_ENV);
	if (!m)
		return;
	__u64 rule = *m;
	if (rule == ARGV_DIAL && env_dial(s))
		return;
	argv_matched(s, rule == ARGV_WARN);
}

// launch_step reads the next argv/env string (or judges a token of the last one). Strings longer
// than the buffer are read in pieces; only a piece starting a string is judged, and a value to
// tokenize must fit whole. Any read failure is risky (fail closed).
static long launch_step(__u64 i, void *ctx)
{
	__u32 z = 0;
	struct launch_scan *s = bpf_map_lookup_elem(&trust_launch_scan, &z);
	if (!s)
		return 1;
	if (s->tok)
		return launch_token(s);
	if (s->kw)
		return keyword_step(s);
	if (s->pos >= s->env_end) {
		s->done = 1;
		return 1;
	}
	long n = bpf_probe_read_user_str(s->buf, LAUNCH_BUF, (void *)s->pos);
	if (n <= 0) {
		s->risky = 1;
		return 1;
	}
	int argv = s->pos < s->arg_end;
	int piece = s->cont;
	s->cont = n == LAUNCH_BUF;
	s->pos += s->cont ? LAUNCH_BUF - 1 : n;
	if (piece)
		return 0;
	if (argv && s->first) {
		s->first = 0;
		if (s->argv0 && argv_argv0(s, n)) {
			s->done = 1;
			return 1;
		}
		return 0;
	}
	if (s->rules) {
		__u32 next = s->line_next;
		s->line_next = 0;
		s->kwoff = 0;
		if (argv) {
			argv_word(s); // fills akey with the word: argv_short's match reports it
			argv_short(s);
		} else {
			argv_env(s);
		}
		if (s->argv_hit) {
			s->done = 1;
			return 1;
		}
		if (argv && (next || s->kwoff)) {
			s->kw = (next ? 0 : s->kwoff) + 1;
			s->kwlen = 0;
			s->kwquote = 0;
			s->akey.set = s->set;
			s->akey.kind = ARGV_KEYWORD;
			__builtin_memset(s->akey.name, 0, ARGV_KEY);
		}
	}
	if (!s->classes)
		return 0;
	// Chromium trims ASCII whitespace off every argument before parsing it (base/command_line.cc):
	// " --load-extension=x" is a live switch no rule's name matches.
	char c0 = s->buf[0];
	if (argv && (s->classes & (TRUSTED_NODE | TRUSTED_CHROMIUM)) && (c0 == ' ' || (c0 >= '\t' && c0 <= '\r'))) {
		s->risky = 1;
		return 1;
	}
	struct launch_rule *r;
	if (argv && (s->classes & TRUSTED_ELECTRON) && !s->app && s->buf[0] != '-') {
		s->app = 1;
		r = launch_rule_at(s, LAUNCH_APP, 0, 0);
		if (s->cont || !r || !(r->classes & TRUSTED_ELECTRON)) {
			s->risky = 1;
			return 1;
		}
		return 0;
	}
	if (argv) {
		r = launch_rule_at(s, LAUNCH_ARG, 0, 0);
		if (r && r->mode == LAUNCH_ALLOW)
			return 0;
		if (!r || !(r->classes & s->classes))
			r = launch_rule_at(s, LAUNCH_ARG, 0, 1);
		if (!r || !(r->classes & s->classes))
			r = launch_rule_at(s, LAUNCH_ARG, 0, 2);
	} else {
		r = launch_rule_at(s, LAUNCH_ENV, 0, 0);
	}
	if (!r || !(r->classes & s->classes))
		return 0;
	if (r->mode != LAUNCH_TOKENS || s->cont) {
		s->risky = 1;
		return 1;
	}
	if (!s->vpos)
		return 0;
	s->tok = s->vpos;
	s->intok = 0;
	return 0;
}

// unadmitted_image: task runs a program the daemon will let read secrets, but no guard admits it yet: a file
// its updater made, or a trusted one whose rows are being written.
static __noinline int unadmitted_image(struct task_struct *task)
{
	struct inode_key k = {};
	if (!fill_inode_key(task_exe_inode(task), &k) || bpf_map_lookup_elem(&guard_exe_union, &k))
		return 0;
	__u8 *f = bpf_map_lookup_elem(&guard_trusted_files, &k);
	if (f && (*f & TRUSTED_BINARY))
		return 1;
	struct bin_origin *o = bpf_map_lookup_elem(&guard_bin_origin, &k);
	return o && !o->tainted;
}

#define PTRACE_MODE_ATTACH 0x02

// trust_ptrace_access: whoever attaches to a process, or opens its memory, before its image is admitted may
// have put code in it and be gone by then. Allowed, but the process reads no secret until it is restarted. Once
// the image has its guard_exe_union row, guard_ptrace_access_check judges the attach.
SEC("lsm/ptrace_access_check")
int trust_ptrace_access(unsigned long long *ctx)
{
	struct task_struct *child = (struct task_struct *)ctx[0];
	if (!child || !((__u32)ctx[1] & PTRACE_MODE_ATTACH) || !unadmitted_image(child))
		return 0;
	struct proc_key k;
	proc_key_of(child, &k);
	return deny_if(suspect_set(&k, SUSPECT_PRELOAD));
}

static __always_inline void launch_clean(void)
{
	struct proc_key k;
	current_key(&k);
	suspect_judged(&k);
}

// trust_exec_launch judges a whitelisted Node/Electron, Chromium, JVM or Bun runtime's launch: an env var or argv
// flag that makes it run code its caller chose (trust_launch) marks the process code-suspect
// (SUSPECT_LAUNCH), so it never reads a secret nor changes an app's code tree. sched_process_exec
// fires after the new stack holds argv/env and before any user code runs, so nothing in the image
// can rewrite them first (unlike /proc/<pid>/environ). bprm_committed_creds marked the process
// SUSPECT_UNJUDGED just before; only a clean verdict here clears that. An unmarkable process is
// killed: the hook cannot refuse the exec.
// The launch is never judged again: an updater-made exe not admitted yet (updater_origin) is
// judged by every runtime's rules, as its classes are unknown, bar the generic-Electron app check
// (any other exe's positional argv, `steam steam://...`, would mark it), and by its creator's argv/env
// rules; should its own differ, TrustGuard.AllowReplacement refuses the process. A whitelisted binary with
// argv/env rules (guard_bin_rules) is scanned too, and a matched deny rule marks it SUSPECT_ARGV.
// A TRUSTED_BUNFIG image is marked SUSPECT_BUNFIG unscanned, and a whitelisted one whose caller
// decides what root's paths hold (foreign_mounts, foreign_root, forged_syscalls) SUSPECT_ARGV.
SEC("tp_btf/sched_process_exec")
int trust_exec_launch(unsigned long long *ctx)
{
	struct task_struct *p = (struct task_struct *)ctx[0];
	struct inode_key k = {};
	__u8 flags = 0;
	__u64 rules = 0; // as bin_origin's
	if (current_exe_key(&k)) {
		__u8 *f = bpf_map_lookup_elem(&guard_trusted_files, &k);
		flags = f ? *f : 0;
		__u64 *set = flags & TRUSTED_BINARY ? bpf_map_lookup_elem(&guard_bin_rules, &k) : NULL;
		rules = set ? *set + 1 : 0;
	}
	if (suspect_of((struct task_struct *)bpf_get_current_task()) == SUSPECT_PROFILE)
		return 0; // already marked for life
	if (flags & TRUSTED_BUNFIG) {
		// Its preload is any ./bunfig.toml the open reaches (a symlink, a bind mount): no name check
		// can tell, so the image never reads a secret. Its launch is moot.
		if (mark_current(SUSPECT_BUNFIG))
			bpf_send_signal(9); // SIGKILL
		return 0;
	}
	__u32 classes = flags & TRUSTED_RUNTIMES;
	struct bin_origin *o = classes || (flags & TRUSTED_BINARY) ? NULL : updater_origin();
	int unadmitted = o != NULL;
	if (o)
		rules = o->rules;
	if ((flags & TRUSTED_BINARY) || unadmitted) {
		__u32 why = 0;
		// Unadmitted, whether its app builds containers isn't known: left to trust_suspect.
		if (foreign_mounts())
			why = unadmitted || own_mounts(&k) ? 0 : WHY_MOUNTNS;
		else if (foreign_root())
			why = WHY_CHROOT;
		if (!why && forged_syscalls())
			why = WHY_SECCOMP;
		if (why) {
			if (mark_argv(why))
				bpf_send_signal(9); // SIGKILL
			return 0;
		}
	}
	if (unadmitted)
		classes = TRUSTED_RUNTIMES;
	if (!p)
		return 0;
	if (!classes && !rules) {
		launch_clean();
		return 0;
	}
	__u32 z = 0;
	struct launch_scan *s = bpf_map_lookup_elem(&trust_launch_scan, &z);
	if (!s)
		return 0;
	s->rules = 0;
	s->fold = 0;
	s->argv0 = 0;
	s->argv_hit = 0;
	s->short_seen = 0;
	s->kw = 0;
	s->kwoff = 0;
	s->line_next = 0;
	__builtin_memset(s->prog, 0, sizeof(s->prog));
	if (rules) {
		__u32 id = rules - 1;
		struct argv_set *as = bpf_map_lookup_elem(&trust_argv_sets, &id);
		if (as) {
			if ((as->flags & ARGV_ROOT_ONLY) && (bpf_get_current_uid_gid() & 0xFFFFFFFF)) {
				if (mark_argv(WHY_UID))
					bpf_send_signal(9); // SIGKILL
				return 0;
			}
			s->rules = 1;
			s->fold = !!(as->flags & ARGV_FOLDED);
			s->argv0 = !!(as->flags & ARGV_HAS_ARGV0);
			s->set = id;
			s->lens = as->lens;
			s->warn = as->warn;
			s->short_deny = as->short_deny;
			s->short_arg = as->short_arg;
			s->short_with = as->short_with;
			s->short_line = as->short_line;
		}
	}
	struct mm_struct *mm = BPF_CORE_READ(p, mm);
	if (!mm)
		return 0;
	s->pos = BPF_CORE_READ(mm, arg_start);
	s->arg_end = BPF_CORE_READ(mm, arg_end);
	s->env_end = BPF_CORE_READ(mm, env_end);
	s->classes = classes;
	s->tok = 0;
	s->intok = 0;
	s->vpos = 0;
	s->cont = 0;
	s->first = 1;
	s->app = unadmitted;
	s->risky = 0;
	s->done = 0;
	long ret = bpf_loop(LAUNCH_STEPS, launch_step, NULL, 0);
	s = bpf_map_lookup_elem(&trust_launch_scan, &z);
	int clean = s && ret >= 0 && s->done && !s->risky;
	if (clean && !s->argv_hit) {
		launch_clean();
		return 0;
	}
	if (mark_current(clean ? SUSPECT_ARGV : SUSPECT_LAUNCH))
		bpf_send_signal(9); // SIGKILL
	return 0;
}

// Exec replaces every mapping; runs before the new image's segments and libraries are mapped, so
// those are judged afresh by trust_mmap. A SUSPECT_PROFILE mark stays: Firefox execs its fork
// server, which forks every content process, after it reads the profile's prefs.
// A launch trust_exec_launch has to judge starts out SUSPECT_UNJUDGED: the kernel skips a tracepoint
// program still running on that CPU, and since 7.0 an exec can be preempted inside it, so any other exec
// there would go unjudged. LSM programs are never skipped.
// One that starts under a tracer before its image is admitted belongs to the tracer (trust_ptrace_access);
// after, guard_bprm_check_security refuses the exec.
SEC("lsm/bprm_committed_creds")
int trust_bprm_committed(unsigned long long *ctx)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct proc_key pk;
	proc_key_of(task, &pk);
	suspect_settle(task);
	bpf_map_delete_elem(&trust_env_dials, &pk);
	if (suspect_of(task) == SUSPECT_PROFILE)
		return 0;
	struct inode_key k = {};
	__u8 *f = current_exe_key(&k) ? bpf_map_lookup_elem(&guard_trusted_files, &k) : NULL;
	if ((f && (*f & ~TRUSTED_LIB)) || updater_origin()) {
		__u64 v = BPF_CORE_READ(task, ptrace) && unadmitted_image(task) ? SUSPECT_PRELOAD : SUSPECT_UNJUDGED;
		if (bpf_map_update_elem(&trust_code_suspect, &pk, &v, BPF_ANY))
			bpf_send_signal(9); // SIGKILL
		return 0;
	}
	__u64 *why = bpf_map_lookup_elem(&trust_code_suspect, &pk);
	if (why)
		*why = 0; // not deleted: a late suspect_settle elsewhere must find it judged
	return 0;
}

SEC("lsm/task_free")
int trust_task_free(unsigned long long *ctx)
{
	struct task_struct *task = (struct task_struct *)ctx[0];
	if (task)
		suspect_free(task);
	return 0;
}

// Superseded keys (exe_supersede.h) for every trusted file, libraries included: guard.bpf.c covers
// only whitelisted binaries.
static __always_inline int trust_supersede(struct inode *inode)
{
	struct inode_key k = {};
	if (!exe_last_link_key(inode, &k) || !bpf_map_lookup_elem(&guard_trusted_files, &k))
		return 0;
	return deny_if(exe_note_supersede(&k, 0));
}

SEC("lsm/inode_unlink")
int trust_inode_unlink(unsigned long long *ctx)
{
	struct dentry *dentry = (struct dentry *)ctx[1];
	if (!dentry)
		return 0;
	int r = judge_unlink(dentry_parent(dentry), dentry);
	if (r)
		return r;
	struct inode *inode = NULL;
	bpf_probe_read_kernel(&inode, sizeof(inode), &dentry->d_inode);
	return trust_supersede(inode);
}

// No flags here: see guard_inode_rename.
SEC("lsm/inode_rename")
int trust_inode_rename(unsigned long long *ctx)
{
	struct dentry *old_dentry = (struct dentry *)ctx[1];
	struct dentry *new_dentry = (struct dentry *)ctx[3];
	if (!old_dentry || !new_dentry)
		return 0;
	int r = judge_rename(dentry_parent(old_dentry), old_dentry, dentry_parent(new_dentry), new_dentry, 0);
	if (r)
		return r;
	struct inode *victim = NULL;
	bpf_probe_read_kernel(&victim, sizeof(victim), &new_dentry->d_inode);
	return trust_supersede(victim);
}

SEC("lsm/inode_free_security")
int trust_inode_free(unsigned long long *ctx)
{
	struct inode *inode = (struct inode *)ctx_ptr(ctx, 0);
	struct inode_key k = {};
	if (!inode || !inode_gone(inode) || !fill_inode_key(inode, &k))
		return 0;
	// A reused number must not inherit provenance: mknod(S_IFREG) creates without FMODE_CREATED.
	bpf_map_delete_elem(&guard_bin_origin, &k);
	bpf_map_delete_elem(&jit_origins, &k);
	exe_note_freed(&k, bpf_map_lookup_elem(&guard_trusted_files, &k) != NULL);
	return 0;
}

// For userspace marking a process that already runs (trust_prior.go).
SEC("iter/task")
int trust_procs(struct bpf_iter__task *ctx)
{
	return procs_iter(ctx);
}

SEC("syscall")
int trust_mark(struct suspect_req *arg)
{
	return suspect_request(arg);
}
