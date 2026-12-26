# network monitor: see what a program talks to

Traces the network operations (TCP, UDP, DNS) of the listed binaries only. Use it to see where a
tool phones home, or which hosts an app needs before you restrict it with
[network guard](network-guard.md).

```bash
sudo app-listener network monitor /usr/bin/curl /usr/bin/wget
sudo app-listener network monitor /usr/bin/curl -e CONNECT,DNS
```

## Flags

| Flag | Default | Description |
|------|---------|-------------|
| `<binary>` | required | Binaries to watch (positional, repeatable) |
| `-e, --events <list>` | all | `CONNECT,ACCEPT,SEND,RECV,CLOSE,DNS` |
| `--headless` | `false` | No TUI; log `NETEVENT\|` lines to stderr |
| `--serve[=host:port]` | off | Mirror the TUI to a browser |

## Events

| Event | Meaning | Hook |
|-------|---------|------|
| `CONNECT` | Outbound connect | `sys_enter_connect` |
| `ACCEPT` | Inbound accepted (TCP) | `kretprobe/inet_csk_accept`, `sys_enter_accept[4]` |
| `SEND` | Data sent over TCP or UDP, IPv4 or IPv6, whichever call the program used (`write`, `writev`, `send`, `sendmsg`, `sendmmsg`, `sendfile`, `splice`, io_uring). The size is what the socket took, and a send that fails is not shown. The address is the one the send names, else the socket's peer. `sendmmsg` shows each message | `fexit/inet_sendmsg`, `fexit/inet6_sendmsg` |
| `RECV` | Data received with `recvfrom` or `recvmsg` (a `read` on a socket is not shown). The size is the one asked for | `sys_enter_recvfrom`, `recvmsg` |
| `CLOSE` | Socket close | `sys_enter_close` |
| `DNS` | Query to port 53 or 853, including any send on a socket connected to one. A port 53 query also carries its name (`NETEVENT\|` field 15, escaped, display only; the TUI shows it after the destination) | `sys_enter_connect` / `kprobe/inet_sendmsg`, `inet6_sendmsg` |

Limits of `SEND`:

- Unix sockets are not shown.
- Where the kernel can't attach the `fexit` probes, `kprobe`s on the same functions report the size the
  program asked for, and also a send that then fails.
- Before Linux 6.5, `sendfile` and `splice` to a socket take another path and are not shown.

## Multicall binaries

A uutils applet is watched as that applet only. A multicall binary that can't be told apart is
watched by its file, with a warning. See [Binary trust](binary-trust.md#multicall-binaries).
