// The worker's jail. The constructor runs before the Go runtime, while the process has a single
// thread: Landlock, seccomp and no_new_privs are per-thread, and Go can't apply them to every
// thread of a cgo binary (AllThreadsSyscall is ENOTSUP). It acts only on the worker's argv[0].
//
// The parent (sandbox.go) already made the namespaces. Order matters: mounts need root, the uid
// drop clears PDEATHSIG, Landlock and seccomp need no_new_privs, seccomp refuses all of the above.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "jail.h"

#define ARGV0_PREFIX "app-listener-worker:"
#define FAILED_JAIL 113
#define LAST_FD 4 // stdio, requests, replies
#define NOBODY 65534

const char *al_jail_role = "";

struct role {
	const char *name;
	rlim_t data, cpu;
	int nice;
	// net: downloads (catalogfetch). It keeps the host's network and files, as uid nobody: resolving
	// a name and checking a certificate read /etc. No mounts, Landlock or seccomp step.
	int net;
};

static const struct role roles[] = {
	{"score", 1ULL << 30, 300, 0, 0},
	{"train", 3ULL << 30, 3600, 19, 0},
	{"fetch", 1ULL << 29, 60, 0, 1},
};

#ifdef AL_JAIL_CI
// listed reports whether the environment's comma-separated list var names step (test builds only).
static int listed(const char *var, const char *step)
{
	const char *v = getenv(var);
	size_t n = strlen(step);

	while (v && *v) {
		if (strncmp(v, step, n) == 0 && (v[n] == ',' || v[n] == 0))
			return 1;
		v = strchr(v, ',');
		if (v)
			v++;
	}
	return 0;
}
#else
#define listed(var, step) 0
#endif

static void run(const char *step, int (*fn)(const struct role *), const struct role *r)
{
	char msg[96];
	int n, failed;

	if (listed("AL_JAIL_SKIP", step))
		return;
	errno = 0;
	failed = fn(r) != 0 || listed("AL_JAIL_FAIL", step);
	if (!failed)
		return;
	n = snprintf(msg, sizeof(msg), "jail: %s: errno %d\n", step, errno);
	if (n > 0 && write(2, msg, (size_t)n) < 0)
		_exit(FAILED_JAIL);
	_exit(FAILED_JAIL);
}

// namespaces: pid 1 means the parent made them. Run by hand as root, mounts() would otherwise
// pivot the host's own root.
static int namespaces(const struct role *r)
{
	(void)r;
	return getpid() != 1;
}

static int pdeathsig(const struct role *r)
{
	(void)r;
	return prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
}

// priority: out of memory, the kernel must pick the worker before the daemon enforcing the guards
// (whose unit must survive that: checkOOMPolicy).
// /proc is still the host's here, and needs no privilege to raise the score.
static int priority(const struct role *r)
{
	int fd = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);

	if (fd < 0 || write(fd, "1000", 4) != 4 || close(fd))
		return -1;
	return setpriority(PRIO_PROCESS, 0, r->nice);
}

static int limit(int what, rlim_t v)
{
	struct rlimit l = {.rlim_cur = v, .rlim_max = v};

	return setrlimit(what, &l);
}

// DATA is the memory cap (private writable pages; the Go heap's PROT_NONE reservations don't
// count). AS bounds shared mappings, which DATA misses.
static int rlimits(const struct role *r)
{
	return limit(RLIMIT_DATA, r->data) || limit(RLIMIT_AS, r->data * 8) || limit(RLIMIT_CPU, r->cpu) ||
	       limit(RLIMIT_NOFILE, 32) || limit(RLIMIT_FSIZE, 0) || limit(RLIMIT_CORE, 0) ||
	       limit(RLIMIT_MEMLOCK, 0) || limit(RLIMIT_MSGQUEUE, 0);
}

static int fds(const struct role *r)
{
	(void)r;
	return (int)syscall(SYS_close_range, LAST_FD + 1, ~0U, 0);
}

// mounts leaves an empty read-only root. /proc is only a mount point known to exist.
static int mounts(const struct role *r)
{
	const unsigned long flags = MS_NOSUID | MS_NODEV | MS_NOEXEC;

	(void)r;
	return mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) ||
	       mount("app-listener-worker", "/proc", "tmpfs", flags, "size=4k,nr_inodes=1,mode=0555") ||
	       chdir("/proc") || syscall(SYS_pivot_root, ".", ".") || umount2(".", MNT_DETACH) || chdir("/") ||
	       mount(NULL, "/", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY | flags, NULL);
}

static int identity(const struct role *r)
{
	uid_t u, eu, su;
	gid_t g, eg, sg;

	if (setgroups(0, NULL) || setresgid(NOBODY, NOBODY, NOBODY) || setresuid(NOBODY, NOBODY, NOBODY))
		return -1;
	if (getresuid(&u, &eu, &su) || getresgid(&g, &eg, &sg))
		return -1;
	if (u != NOBODY || eu != NOBODY || su != NOBODY || g != NOBODY || eg != NOBODY || sg != NOBODY)
		return -1;
	return pdeathsig(r);
}

// capabilities empties every set (the uid change leaves the inheritable one) and checks root is gone.
static int capabilities(const struct role *r)
{
	struct __user_cap_header_struct h = {.version = _LINUX_CAPABILITY_VERSION_3};
	struct __user_cap_data_struct d[2];

	(void)r;
	memset(d, 0, sizeof(d));
	if (syscall(SYS_capset, &h, d) || syscall(SYS_capget, &h, d))
		return -1;
	if (d[0].effective | d[0].permitted | d[0].inheritable | d[1].effective | d[1].permitted | d[1].inheritable)
		return -1;
	return setresuid(0, 0, 0) == 0 || setresgid(0, 0, 0) == 0;
}

static int no_new_privs(const struct role *r)
{
	(void)r;
	return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
}

// The Landlock ABI by hand: build hosts' headers may predate it.
#ifndef SYS_landlock_create_ruleset
#define SYS_landlock_create_ruleset 444
#define SYS_landlock_restrict_self 446
#endif

struct landlock_attr {
	uint64_t fs, net, scoped;
};

// landlock handles every right this kernel's ABI knows and adds no rule: all of them are refused.
static int landlock(const struct role *r)
{
	static const uint64_t fs_since[] = {0x1fff, 0x3fff, 0x7fff, 0x7fff, 0xffff}; // ABI 1..5
	struct landlock_attr a = {0};
	long abi = syscall(SYS_landlock_create_ruleset, NULL, 0, 1UL /* VERSION */);
	int fd;

	(void)r;
	if (abi < 1)
		return -1;
	a.fs = fs_since[abi > 5 ? 4 : abi - 1];
	if (abi >= 4)
		a.net = 0x3; // bind, connect TCP
	if (abi >= 6)
		a.scoped = 0x3; // abstract unix sockets, signals
	fd = (int)syscall(SYS_landlock_create_ruleset, &a, sizeof(a), 0UL);
	if (fd < 0 || syscall(SYS_landlock_restrict_self, fd, 0UL))
		return -1;
	return close(fd);
}

#if defined(__x86_64__)
#define ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define ARCH AUDIT_ARCH_AARCH64
#else
#error "no seccomp filter for this architecture"
#endif

#define ERR(e) BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (e))
#define ALLOW BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
#define KILL BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS)
#define LOAD(field) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, field))
#define CALL(name) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##name, 0, 1), ALLOW
// Low halves of the arguments: every flag tested below fits (both arches are little-endian).
#define CALL_WITHOUT(name, arg, bit) \
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##name, 0, 4), LOAD(args[arg]), \
	BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, bit, 0, 1), ERR(EPERM), ALLOW
#define CALL_WITH(name, arg, bit) \
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##name, 0, 4), LOAD(args[arg]), \
	BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, bit, 1, 0), ERR(EPERM), ALLOW

#ifndef SYS_clone3
#define SYS_clone3 435
#endif

// seccomp allows memory, threads, signals, clocks and I/O on the descriptors already open: what
// the Go runtime and glibc's threads need. Nothing here takes a path, an address or a pid outside
// the worker's own namespace.
static int seccomp(const struct role *r)
{
	static struct sock_filter f[] = {
		LOAD(arch),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ARCH, 1, 0),
		KILL,
		LOAD(nr),
#if defined(__x86_64__)
		// x32 calls carry this bit and would skip the comparisons below.
		BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000, 0, 1),
		KILL,
#endif
		CALL(futex), CALL(read), CALL(write), CALL(writev), CALL(nanosleep), CALL(clock_nanosleep),
		CALL(clock_gettime), CALL(clock_getres), CALL(gettimeofday), CALL(sched_yield),
		CALL(sched_getaffinity), CALL(madvise), CALL(munmap), CALL(mremap), CALL(brk), CALL(mincore),
		CALL(rt_sigaction), CALL(rt_sigprocmask), CALL(rt_sigreturn), CALL(sigaltstack),
		CALL(restart_syscall), CALL(tgkill), CALL(getpid), CALL(gettid), CALL(getuid), CALL(geteuid),
		CALL(getgid), CALL(getegid), CALL(getrandom), CALL(close), CALL(fcntl), CALL(fstat),
		CALL(epoll_create1), CALL(epoll_ctl), CALL(epoll_pwait), CALL(eventfd2),
#if defined(__x86_64__)
		CALL(epoll_wait), CALL(arch_prctl),
#endif
		CALL(set_robust_list), CALL(set_tid_address), CALL(rseq), CALL(exit), CALL(exit_group),
		CALL_WITHOUT(mmap, 2, PROT_EXEC),
		CALL_WITHOUT(mprotect, 2, PROT_EXEC),
		CALL_WITH(clone, 0, CLONE_THREAD),
		// Its flags are behind a pointer the filter can't read; glibc then uses clone.
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone3, 0, 1), ERR(ENOSYS),
		ERR(EPERM),
	};
	struct sock_fprog p = {.len = sizeof(f) / sizeof(f[0]), .filter = f};

	(void)r;
	return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0UL, &p);
}

// glibc passes main's arguments to constructors.
__attribute__((constructor)) static void al_jail(int argc, char **argv)
{
	const size_t n = sizeof(ARGV0_PREFIX) - 1;
	const struct role *r = NULL;

	if (argc < 1 || !argv || !argv[0] || strncmp(argv[0], ARGV0_PREFIX, n) != 0)
		return;
	for (size_t i = 0; i < sizeof(roles) / sizeof(roles[0]); i++)
		if (strcmp(argv[0] + n, roles[i].name) == 0)
			r = &roles[i];
	if (!r)
		_exit(FAILED_JAIL);
	run("namespaces", namespaces, r);
	run("pdeathsig", pdeathsig, r);
	run("priority", priority, r);
	run("rlimits", rlimits, r);
	run("fds", fds, r);
	if (!r->net)
		run("mounts", mounts, r);
	run("identity", identity, r);
	run("capabilities", capabilities, r);
	run("no_new_privs", no_new_privs, r);
	if (!r->net) {
		run("landlock", landlock, r);
		run("seccomp", seccomp, r);
	}
	al_jail_role = r->name;
}
