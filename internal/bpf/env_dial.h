// env_dial.h: the socket an env rule's variable named at exec, shared by guard.bpf.c and
// guard_trust.bpf.c (userspace hands both objects the same map).
//
// A whitelisted client started with ssh's SSH_AUTH_SOCK naming no allowed socket (an ARGV_DIAL rule,
// guard_trust.bpf.c argv_env) is not marked: the trust object records the value here, and the guard
// judges that process's connect to that path as an agent dial (note_agent_dial): it must reach a
// socket inside a guarded tree, whose server end only an agent may use. So ssh keeps its keys and
// hands none to a listener its caller picked. Keyed by process: copied on fork, cleared on exec and on
// leader exit, all by the trust object.
#ifndef ENV_DIAL_H
#define ENV_DIAL_H

struct proc_key; // proc_state.h

// NUL-padded sun_path, also guard_agent_paths' key. 8-aligned: compared a word at a time.
#define AGENT_PATH_MAX 64
struct agent_path {
	char p[AGENT_PATH_MAX];
} __attribute__((aligned(8)));

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct proc_key);
	__type(value, struct agent_path);
} trust_env_dials SEC(".maps");

#endif
