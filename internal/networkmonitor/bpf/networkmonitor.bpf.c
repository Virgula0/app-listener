#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "inode_dev.h"

#define MAX_COMM_LEN 16
#define AF_INET      2
#define AF_INET6     10
#define IPPROTO_TCP  6
#define IPPROTO_UDP  17
#define IPPROTO_ICMP 1
#define S_IFMT       0170000
#define S_IFSOCK     0140000
#define DNS_PORT     53
#define DNS_PORT_TLS 853

enum event_type {
	NET_CONNECT,
	NET_ACCEPT,
	NET_SEND,
	NET_RECV,
	NET_CLOSE,
	NET_DNS,
	NET_BIND,
	NET_LISTEN,
};

struct net_event {
	__u32 pid;
	__u32 uid;
	__u32 gid;
	__u32 type;
	__u32 proto;
	__u32 size;
	__u32 fd;
	__u32 af;
	__u32 saddr[4];
	__u32 daddr[4];
	__u16 sport;
	__u16 dport;
	char comm[MAX_COMM_LEN];
	__u32 tid;
	__u64 netns;
	__u64 cgroup_id;
	// Appended for forensics: the acting exe's key (dev as inode_dev, multicall tag kept), its
	// process's start_boottime and the event's CLOCK_BOOTTIME.
	__u64 exe_dev;
	__u64 exe_ino;
	__u64 start_time;
	__u64 ktime;
};

struct inode_key {
	__u64 dev;
	__u64 ino;
};

// Per-applet identity for uutils multicall binaries (see mc_tag.h): a watched applet's key carries
// its attested applet, so a sibling applet renamed to its comm is not reported as it. No task_free
// here (LSM programs would make the monitor need BPF-LSM): leaked stamps are LRU-evicted instead.
#define MC_STAMPS_MAP_TYPE BPF_MAP_TYPE_LRU_HASH
#include "mc_tag.h"

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, struct inode_key);
	__type(value, __u8);
} watch_exe_inodes SEC(".maps");

// tainted_tgids is the guard's guard_tainted_pids when the loader passes it (forensics), else an
// unused empty map. The guard taints a process in the kernel before its read of guarded content
// returns, so that process is reported from its first call, before userspace watches its exe.
// Lookup only: it is the guard's enforcement state.
struct taint_key { // struct proc_key (proc_state.h)
	__u64 start;
	__u32 tgid;
	__u32 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct taint_key);
	__type(value, __u64); // the guard's res_id or taint set: unused here
} tainted_tgids SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} rb SEC(".maps");

// ringbuf_drops counts events lost to a full rb (NetworkMonitor.Drops).
volatile __u64 ringbuf_drops;

static __always_inline void count_drop(void)
{
	__sync_fetch_and_add(&ringbuf_drops, 1);
}

// A DNS query sent to port 53 is copied, up to DNS_MSG_MAX bytes from its header on, after the
// event (struct dns_event): userspace decodes the question's name. Display only: the bytes are the
// sender's, never a policy input. 853 (DNS over TLS) carries no plaintext name.
#define DNS_MSG_MAX 256

struct dns_event {
	struct net_event ev;
	__u32 msg_len; // bytes of msg copied; 0 when the read failed
	__u32 pad;
	__u8 msg[DNS_MSG_MAX];
};

// sized_sends, by address family (0 IPv4, 1 IPv6): the fexit twin is attached and reports the sends with
// the bytes the socket took, so the kprobe leaves all but the DNS queries to it.
volatile __u32 sized_sends[2];

// Before 6.4 iov_iter names its iovec array iov, not __iov.
struct iov_iter___old {
	const struct iovec *iov;
} __attribute__((preserve_access_index));

char LICENSE[] SEC("license") = "GPL";

static __always_inline __u64 get_netns(void)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	if (!task) return 0;

	struct nsproxy *np;
	if (bpf_probe_read_kernel(&np, sizeof(np), &task->nsproxy) || !np)
		return 0;

	struct net *net_ns;
	if (bpf_probe_read_kernel(&net_ns, sizeof(net_ns), &np->net_ns) || !net_ns)
		return 0;

	unsigned int inum;
	if (bpf_probe_read_kernel(&inum, sizeof(inum), &net_ns->ns.inum))
		return 0;

	return inum;
}

// watched_exe fills ik with the caller's exe key and reports whether it is watched, or the caller
// is tainted. Keyed on the inode only: comm is attacker-chosen (a rename or a hardlink sets it),
// so it never filters.
static __always_inline int watched_exe(struct inode_key *ik)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct mm_struct *mm = NULL;
	struct file *exe = NULL;
	struct inode *inode = NULL;

	if (!task || bpf_probe_read_kernel(&mm, sizeof(mm), &task->mm) || !mm)
		return 0;
	if (bpf_probe_read_kernel(&exe, sizeof(exe), &mm->exe_file) || !exe)
		return 0;
	if (bpf_probe_read_kernel(&inode, sizeof(inode), &exe->f_inode) || !inode)
		return 0;
	bpf_probe_read_kernel(&ik->ino, sizeof(ik->ino), &inode->i_ino);
	ik->dev = inode_dev((__u64)inode);
	ik->dev |= mc_tag_bits(task, ik);
	if (bpf_map_lookup_elem(&watch_exe_inodes, ik))
		return 1;
	struct taint_key k = {.start = mc_leader_start(task), .tgid = bpf_get_current_pid_tgid() >> 32};
	return bpf_map_lookup_elem(&tainted_tgids, &k) != NULL;
}

// fill_task sets the fields every event carries. start_time is the thread-group leader's: events
// are keyed by tgid, and any thread of the process may make the call.
static __always_inline void fill_task(struct net_event *e, const struct inode_key *ik)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct task_struct *leader = NULL;
	__u64 id = bpf_get_current_pid_tgid();
	__u64 ug = bpf_get_current_uid_gid();

	e->pid = id >> 32;
	e->tid = id & 0xFFFFFFFF;
	e->uid = ug & 0xFFFFFFFF;
	e->gid = ug >> 32;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	e->netns = get_netns();
	e->cgroup_id = bpf_get_current_cgroup_id();
	e->exe_dev = ik->dev;
	e->exe_ino = ik->ino;
	if (task)
		bpf_probe_read_kernel(&leader, sizeof(leader), &task->group_leader);
	if (leader)
		bpf_probe_read_kernel(&e->start_time, sizeof(e->start_time), &leader->start_boottime);
	e->ktime = bpf_ktime_get_boot_ns();
}

// sock_of_fd is the caller's fd's struct sock, NULL when fd is no socket.
static __always_inline struct sock *sock_of_fd(int fd)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	if (!task)
		return NULL;

	struct files_struct *files;
	bpf_probe_read_kernel(&files, sizeof(files), &task->files);
	if (!files)
		return NULL;

	struct fdtable *fdt;
	bpf_probe_read_kernel(&fdt, sizeof(fdt), &files->fdt);
	if (!fdt)
		return NULL;

	int max_fds;
	bpf_probe_read_kernel(&max_fds, sizeof(max_fds), &fdt->max_fds);
	if (fd < 0 || fd >= max_fds)
		return NULL;

	struct file **fd_array;
	bpf_probe_read_kernel(&fd_array, sizeof(fd_array), &fdt->fd);
	if (!fd_array)
		return NULL;

	struct file *file;
	bpf_probe_read_kernel(&file, sizeof(file), &fd_array[fd]);
	if (!file)
		return NULL;

	struct inode *inode;
	bpf_probe_read_kernel(&inode, sizeof(inode), &file->f_inode);
	if (!inode)
		return NULL;

	umode_t mode;
	bpf_probe_read_kernel(&mode, sizeof(mode), &inode->i_mode);
	if ((mode & S_IFMT) != S_IFSOCK)
		return NULL;

	struct socket *sock;
	bpf_probe_read_kernel(&sock, sizeof(sock), &file->private_data);
	if (!sock)
		return NULL;

	struct sock *sk = NULL;
	bpf_probe_read_kernel(&sk, sizeof(sk), &sock->sk);
	return sk;
}

static __always_inline int sock_proto(struct sock *sk)
{
	unsigned short sk_protocol = 0;
	if (sk)
		bpf_probe_read_kernel(&sk_protocol, sizeof(sk_protocol), &sk->sk_protocol);
	return sk_protocol;
}

static __always_inline int is_inet(struct sock *sk)
{
	__u16 family = 0;
	if (sk)
		bpf_probe_read_kernel(&family, sizeof(family), &sk->__sk_common.skc_family);
	return family == AF_INET || family == AF_INET6;
}

static __always_inline int get_socket_proto(int fd)
{
	return sock_proto(sock_of_fd(fd));
}

// read_peer fills a send that names no address with its connected socket's peer; zero when it has none.
static __always_inline void read_peer(struct sock *sk, __u32 *af, __u32 *ip, __u16 *port)
{
	__u16 family = 0;
	if (!sk)
		return;
	bpf_probe_read_kernel(&family, sizeof(family), &sk->__sk_common.skc_family);
	bpf_probe_read_kernel(port, sizeof(*port), &sk->__sk_common.skc_dport);
	if (family == AF_INET) {
		bpf_probe_read_kernel(&ip[0], sizeof(ip[0]), &sk->__sk_common.skc_daddr);
	} else if (family == AF_INET6 && bpf_core_field_exists(sk->__sk_common.skc_v6_daddr)) {
		bpf_probe_read_kernel(ip, 16, &sk->__sk_common.skc_v6_daddr);
	} else {
		*port = 0;
		return;
	}
	if (*port)
		*af = family;
}

static __always_inline void read_inet_addr(const struct sockaddr *addr, int addrlen,
					   __u32 *af, __u32 *ip, __u16 *port)
{
	*af = 0;
	*port = 0;
	ip[0] = ip[1] = ip[2] = ip[3] = 0;

	if (!addr || addrlen < 2)
		return;

	__u16 family;
	bpf_probe_read_user(&family, sizeof(family), &addr->sa_family);
	*af = family;

	if (family == AF_INET && addrlen >= sizeof(struct sockaddr_in)) {
		struct sockaddr_in sin;
		bpf_probe_read_user(&sin, sizeof(sin), addr);
		*port = sin.sin_port;
		ip[0] = sin.sin_addr.s_addr;
	} else if (family == AF_INET6 && addrlen >= sizeof(struct sockaddr_in6)) {
		struct sockaddr_in6 sin6;
		bpf_probe_read_user(&sin6, sizeof(sin6), addr);
		*port = sin6.sin6_port;
		ip[0] = sin6.sin6_addr.in6_u.u6_addr32[0];
		ip[1] = sin6.sin6_addr.in6_u.u6_addr32[1];
		ip[2] = sin6.sin6_addr.in6_u.u6_addr32[2];
		ip[3] = sin6.sin6_addr.in6_u.u6_addr32[3];
	}
}

static __always_inline long emit_event(struct net_event *e)
{
	struct net_event *out;
	out = bpf_ringbuf_reserve(&rb, sizeof(*out), 0);
	if (!out) {
		count_drop();
		return 0;
	}

	__builtin_memcpy(out, e, sizeof(*out));
	bpf_ringbuf_submit(out, 0);
	return 1;
}

static __always_inline int is_dns_port(__u16 port)
{
	return port == __builtin_bswap16(DNS_PORT) || port == __builtin_bswap16(DNS_PORT_TLS);
}

// emit_send emits a SEND, or DNS when the peer's port is a resolver's, with a port-53 query's
// first len bytes of buf. Over TCP a 2-byte length prefix is skipped when it matches the call's
// length (a client may send the prefix and the message in separate calls).
static __always_inline long emit_send(struct net_event *e, const __u8 *buf, __u64 len)
{
	if (!is_dns_port(e->dport))
		return emit_event(e);
	e->type = NET_DNS;
	if (!buf || e->dport != __builtin_bswap16(DNS_PORT))
		return emit_event(e);
	__u16 prefix = 0;
	if (e->proto == IPPROTO_TCP && len > 2 && !bpf_probe_read_user(&prefix, sizeof(prefix), buf) &&
	    __builtin_bswap16(prefix) == len - 2) {
		buf += 2;
		len -= 2;
	}
	struct dns_event *out = bpf_ringbuf_reserve(&rb, sizeof(*out), 0);
	if (!out) {
		count_drop();
		return 0;
	}
	__builtin_memcpy(&out->ev, e, sizeof(*e));
	__u32 n = len < DNS_MSG_MAX ? len : DNS_MSG_MAX;
	out->msg_len = 0;
	out->pad = 0;
	if (n && !bpf_probe_read_user(out->msg, n, buf))
		out->msg_len = n;
	bpf_ringbuf_submit(out, 0);
	return 1;
}

// first_seg is the user memory a send starts with (write, send and sendmsg's first iovec); 0/NULL when
// it comes from elsewhere (splice's pages).
static __always_inline void first_seg(struct msghdr *msg, const __u8 **base, __u64 *len)
{
	struct iov_iter *it = &msg->msg_iter;
	__u8 type = BPF_CORE_READ(it, iter_type);
	__u64 off = BPF_CORE_READ(it, iov_offset);
	*base = NULL;
	*len = 0;
	if (bpf_core_enum_value_exists(enum iter_type, ITER_UBUF) &&
	    type == bpf_core_enum_value(enum iter_type, ITER_UBUF)) {
		*base = (const __u8 *)BPF_CORE_READ(it, ubuf) + off;
		*len = BPF_CORE_READ(it, count);
		return;
	}
	if (type != bpf_core_enum_value(enum iter_type, ITER_IOVEC))
		return;
	const struct iovec *iov;
	struct iovec v = {};
	struct iov_iter___old *old = (void *)it;
	if (bpf_core_field_exists(old->iov))
		iov = BPF_CORE_READ(old, iov);
	else
		iov = BPF_CORE_READ(it, __iov);
	if (bpf_probe_read_kernel(&v, sizeof(v), iov) || v.iov_len < off)
		return;
	*base = (const __u8 *)v.iov_base + off;
	*len = v.iov_len - off;
}

// read_name is the address a send names (the kernel's copy of it); none: e keeps no peer.
static __always_inline void read_name(struct net_event *e, struct msghdr *msg)
{
	struct sockaddr_in6 a = {};
	void *name = BPF_CORE_READ(msg, msg_name);
	int len = BPF_CORE_READ(msg, msg_namelen);
	if (!name || len < (int)sizeof(struct sockaddr_in) ||
	    bpf_probe_read_kernel(&a, sizeof(struct sockaddr_in), name))
		return;
	if (a.sin6_family == AF_INET) {
		struct sockaddr_in *in = (struct sockaddr_in *)&a;
		e->daddr[0] = in->sin_addr.s_addr;
	} else if (a.sin6_family == AF_INET6 && len >= (int)offsetof(struct sockaddr_in6, sin6_scope_id) &&
		   !bpf_probe_read_kernel(&a, offsetof(struct sockaddr_in6, sin6_scope_id), name)) {
		__builtin_memcpy(e->daddr, &a.sin6_addr, sizeof(e->daddr));
	} else {
		return;
	}
	e->af = a.sin6_family;
	e->dport = a.sin6_port;
}

// report_send reports a send at inet_sendmsg or inet6_sendmsg, which every way of sending over IP goes
// through: send*(2), write(2), splice(2), io_uring. at_entry: from the kprobe, whose size is what was
// asked and where the query's bytes are still ahead of msg_iter; else from the fexit.
static __always_inline int report_send(struct socket *sock, struct msghdr *msg, __u64 size, int at_entry, int sized)
{
	struct inode_key ik = {};
	if (!watched_exe(&ik))
		return 0;

	struct sock *sk = BPF_CORE_READ(sock, sk);
	struct net_event e = {};
	read_name(&e, msg);
	if (!e.af)
		read_peer(sk, &e.af, e.daddr, &e.dport);
	int dns = is_dns_port(e.dport);
	if (at_entry ? !dns && sized : dns)
		return 0;

	fill_task(&e, &ik);
	e.type = NET_SEND;
	e.size = size > 0xFFFFFFFF ? 0xFFFFFFFF : (__u32)size;
	e.proto = sock_proto(sk);
	const __u8 *base = NULL;
	__u64 len = 0;
	if (dns)
		first_seg(msg, &base, &len);
	emit_send(&e, base, len);
	return 0;
}

SEC("kprobe/inet_sendmsg")
int BPF_KPROBE(trace_inet_sendmsg, struct socket *sock, struct msghdr *msg, size_t size)
{
	return report_send(sock, msg, size, 1, sized_sends[0]);
}

SEC("kprobe/inet6_sendmsg")
int BPF_KPROBE(trace_inet6_sendmsg, struct socket *sock, struct msghdr *msg, size_t size)
{
	return report_send(sock, msg, size, 1, sized_sends[1]);
}

// A failed send (EAGAIN, EPIPE) sent nothing: its retry is the event.
static __always_inline int report_sent(unsigned long long *ctx)
{
	int ret = (int)ctx[3];
	return ret > 0 ? report_send((struct socket *)ctx[0], (struct msghdr *)ctx[1], ret, 0, 1) : 0;
}

SEC("fexit/inet_sendmsg")
int fexit_inet_sendmsg(unsigned long long *ctx)
{
	return report_sent(ctx);
}

SEC("fexit/inet6_sendmsg")
int fexit_inet6_sendmsg(unsigned long long *ctx)
{
	return report_sent(ctx);
}

SEC("tracepoint/syscalls/sys_enter_connect")
int trace_connect(struct trace_event_raw_sys_enter *ctx)
{
	struct inode_key ik = {};
	if (!watched_exe(&ik))
		return 0;

	int fd = ctx->args[0];
	struct sockaddr *addr = (struct sockaddr *)ctx->args[1];
	int addrlen = (int)ctx->args[2];

	struct net_event e = {};
	fill_task(&e, &ik);
	e.type = NET_CONNECT;
	e.fd = fd;
	e.size = 0;
	e.proto = get_socket_proto(fd);

	read_inet_addr(addr, addrlen, &e.af, e.daddr, &e.dport);

	if (e.dport == __builtin_bswap16(DNS_PORT) ||
	    e.dport == __builtin_bswap16(DNS_PORT_TLS))
		e.type = NET_DNS;

	emit_event(&e);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_bind")
int trace_bind(struct trace_event_raw_sys_enter *ctx)
{
	struct inode_key ik = {};
	if (!watched_exe(&ik))
		return 0;

	int fd = ctx->args[0];
	struct sockaddr *addr = (struct sockaddr *)ctx->args[1];
	int addrlen = (int)ctx->args[2];

	struct net_event e = {};
	fill_task(&e, &ik);
	e.type = NET_BIND;
	e.fd = fd;
	e.size = 0;
	e.proto = get_socket_proto(fd);

	read_inet_addr(addr, addrlen, &e.af, e.saddr, &e.sport);

	emit_event(&e);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_listen")
int trace_listen(struct trace_event_raw_sys_enter *ctx)
{
	struct inode_key ik = {};
	if (!watched_exe(&ik))
		return 0;

	int fd = ctx->args[0];
	int backlog = (int)ctx->args[1];

	struct net_event e = {};
	fill_task(&e, &ik);
	e.type = NET_LISTEN;
	e.fd = fd;
	e.size = backlog;
	e.proto = get_socket_proto(fd);

	emit_event(&e);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_accept")
int trace_accept(struct trace_event_raw_sys_enter *ctx)
{
	struct inode_key ik = {};
	if (!watched_exe(&ik))
		return 0;

	int fd = ctx->args[0];

	struct net_event e = {};
	fill_task(&e, &ik);
	e.type = NET_ACCEPT;
	e.fd = fd;
	e.size = 0;
	e.proto = get_socket_proto(fd);

	emit_event(&e);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_accept4")
int trace_accept4(struct trace_event_raw_sys_enter *ctx)
{
	struct inode_key ik = {};
	if (!watched_exe(&ik))
		return 0;

	int fd = ctx->args[0];

	struct net_event e = {};
	fill_task(&e, &ik);
	e.type = NET_ACCEPT;
	e.fd = fd;
	e.size = 0;
	e.proto = get_socket_proto(fd);

	emit_event(&e);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_recvfrom")
int trace_recvfrom(struct trace_event_raw_sys_enter *ctx)
{
	struct inode_key ik = {};
	if (!watched_exe(&ik))
		return 0;

	int fd = ctx->args[0];
	unsigned long len = ctx->args[2];
	struct sock *sk = sock_of_fd(fd);
	if (!is_inet(sk)) // a desktop program's unix sockets would be most of the events
		return 0;

	struct net_event e = {};
	fill_task(&e, &ik);
	e.type = NET_RECV;
	e.fd = fd;
	e.size = (__u32)len;
	e.proto = sock_proto(sk);

	emit_event(&e);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_recvmsg")
int trace_recvmsg(struct trace_event_raw_sys_enter *ctx)
{
	struct inode_key ik = {};
	if (!watched_exe(&ik))
		return 0;

	int fd = ctx->args[0];
	struct sock *sk = sock_of_fd(fd);
	if (!is_inet(sk))
		return 0;

	struct net_event e = {};
	fill_task(&e, &ik);
	e.type = NET_RECV;
	e.fd = fd;
	e.proto = sock_proto(sk);

	emit_event(&e);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_close")
int trace_close(struct trace_event_raw_sys_enter *ctx)
{
	struct inode_key ik = {};
	if (!watched_exe(&ik))
		return 0;

	int fd = ctx->args[0];
	int proto = get_socket_proto(fd);
	if (proto == 0)
		return 0;

	struct net_event e = {};
	fill_task(&e, &ik);
	e.type = NET_CLOSE;
	e.fd = fd;
	e.proto = proto;

	emit_event(&e);
	return 0;
}

SEC("kretprobe/inet_csk_accept")
int BPF_KRETPROBE(trace_inet_csk_accept)
{
	struct inode_key ik = {};
	if (!watched_exe(&ik))
		return 0;

	struct sock *newsk = (struct sock *)PT_REGS_RC(ctx);
	if (!newsk)
		return 0;

	struct net_event e = {};
	fill_task(&e, &ik);
	e.type = NET_ACCEPT;
	e.proto = IPPROTO_TCP;

	unsigned short dport;
	__u32 saddr, daddr;

	bpf_probe_read_kernel(&dport, sizeof(dport), &newsk->__sk_common.skc_dport);
	bpf_probe_read_kernel(&saddr, sizeof(saddr), &newsk->__sk_common.skc_rcv_saddr);
	bpf_probe_read_kernel(&daddr, sizeof(daddr), &newsk->__sk_common.skc_daddr);

	struct inet_sock *inet = (struct inet_sock *)newsk;
	unsigned short sport;
	bpf_probe_read_kernel(&sport, sizeof(sport), &inet->inet_sport);

	e.af = AF_INET;
	e.sport = sport;
	e.dport = dport;
	e.saddr[0] = saddr;
	e.daddr[0] = daddr;

	emit_event(&e);
	return 0;
}

// Multicall applet attestation (mc_tag.h); attached only when a watched binary is a uutils applet.
SEC("tp_btf/sched_process_exec")
int netm_exec_applet(unsigned long long *ctx)
{
	mc_attest(ctx);
	return 0;
}

SEC("tp_btf/sched_process_fork")
int netm_sched_fork(unsigned long long *ctx)
{
	struct task_struct *parent = (struct task_struct *)ctx[0];
	struct task_struct *child = (struct task_struct *)ctx[1];
	if (parent && child)
		mc_stamp_fork(parent, child);
	return 0;
}
