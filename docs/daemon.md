# daemon: permanent protection with encryption at rest

The daemon is what `sudo app-listener install` sets up. It runs the [guard](guard.md) whitelist
engine over any number of directories, from one config file, and adds an fscrypt encryption
lifecycle:

- while the daemon runs, each protected directory is unlocked but readable only by the programs
  its section whitelists;
- while it doesn't (shut down, booting, uninstalled without decrypting), the directory is
  encrypted.

The rule it never breaks: **a protected directory is never readable without a live guard
attached.** Directories are unlocked only after their guard is in place, and locked again on
shutdown *while the guards still deny*.

```bash
sudo app-listener daemon genkey   # create the fscrypt master key
sudo app-listener daemon            # run with /etc/app-listener/daemon.conf
```

You rarely run it by hand: `install` deploys it as the `app-listener-daemon` systemd service.

## Commands and flags

| Command | Description |
|---|---|
| `daemon` | Run the daemon (the systemd service's `ExecStart`) |
| `daemon check [--verifier-only]` | Check BPF-LSM is active and load every guard eBPF program into this kernel's verifier, attaching nothing; exit non-zero on any rejection. `--verifier-only` skips the BPF-LSM activation check (CI hosts that build BPF-LSM in without enabling it): a pass then says the programs verify, not that the host enforces |
| `daemon lockdown` | Force-lock every encryption root in the config and exit. The systemd unit runs it as `ExecStopPost`, after every exit (clean stop, crash, SIGKILL, startup timeout) |
| `daemon genkey` | Generate `/etc/app-listener/fscrypt.key` and exit (regenerating asks for confirmation) |
| `daemon login <uid>` | Ask the running daemon to make and guard that user's [runtime sections](#runtime-sections-at-login); exit 0 with no daemon running, non-zero when it refused or timed out (75 s) |
| `daemon logout <uid>` | Ask the running daemon to drop that user's runtime sections once their directory is gone; never fails |
| `daemon logs [--blocked] [--grep TEXT] [-n N] [-f]` | Print the unit's journal, one `date time LEVEL message` line each (the logrus level and message read out of each line). `--blocked` keeps only denials (`DAEMON DENIED`, `DENIED-REPEAT` and the ephemeral guards' `DENIED op=` warnings), `--grep` only lines containing the text (case ignored), `-n` reads that many of the newest lines before filtering (default 200, 0 = all), `-f` keeps printing new ones. Needs root or the `systemd-journal` group, as `journalctl` does |
| `daemon logs clear` | Delete the whole system journal (`journalctl --rotate`, then `--vacuum-time=1s`), after a confirmation. journald can't delete one unit's lines: every service's logs go, the daemon's denial records included, and it can't be undone. Root only |

`--config <path>` applies to `daemon`, `check`, `lockdown` and `genkey`. Config resolution order: this flag, then
`/etc/app-listener/daemon.conf`, then `daemon-samples/daemon.conf`.

Flags of `daemon` itself:

| Flag | Default | Description |
|------|---------|-------------|
| `--headless` | `false` | Log `DAEMON ...` lines to stderr (journald when run as a systemd service) |
| `--blocked-only` | `false` | Print only denied attempts (presentation only) |
| `--no-log-metadata-blocks` | `false` | Don't log denied metadata-only process inspections; see [below](#quiet-metadata-denials) |
| `--pprof <addr>` | none | Serve `net/http/pprof` on a loopback address for profiling |
| `--serve[=host:port]` | off | Mirror the TUI to a browser |

The flags `daemon --check`, `--verifier-only`, `--lockdown` and `--genkey` are aliases of the
subcommands and stay listed in `--help`: installed systemd units, `scripts/install.sh` and
`check-compatibility.sh` run binaries of other versions with them.

What each config section does, and its syntax, is in the [daemon.conf reference](config-reference.md).

## Lifecycle

### Startup order

Attach the guards, then unlock the vaults, then populate the protected inodes, then resolve
binaries that didn't exist yet, then re-sync. Nothing is ever unlocked before its guard is
attached.

A vault holding a file with a hard link outside it is never unlocked: a link can be made while the
daemon is stopped (fscrypt allows linking a locked file into an unencrypted directory). The start (or
the reload that unlocks it) fails and names the files; remove their outside names
(`find / -xdev -samefile <file>`) and start again.

A program can also keep such a link open and remove it, which leaves nothing to find. So the guard
records every file of a locked vault before it unlocks it, and denies those files whatever name or open
descriptor is used. If it can't record them all, the vault stays locked and the start or reload fails,
for example when the vaults hold more files than [`max_inodes`](config-reference.md#max_inodes): raise it.

The file's name inside the locked vault can be removed too, so that nothing in the vault tells of it. When the
daemon stops, it therefore saves in `binaries.db` which files each vault holds (inode numbers, no names),
once the vault is locked and while its guard still denies. After a crash the next start does it, before it
replaces the guards the crashed daemon left behind. If a vault can't be listed, the guards are not given up: a stop
leaves them in force and logs a `CRITICAL` line, and a start is refused until the cause it names is gone. A file missing from a vault before the next unlock is
denied to programs that aren't whitelisted, wherever it is now, and the log says how many were taken out. A
file a whitelisted app moves out while the daemon runs is not affected. A file you take out of a vault yourself
while the daemon is stopped is denied like any other: copy it instead, or move it with a whitelisted app.

In a tree that is not encrypted, or is already unlocked when its section is added, the outside name
stays, but it is judged like the file inside: a program that isn't whitelisted is denied through
either name. It stays so after the app deletes the file inside or saves a new one over it, which
leaves the old content under the outside name alone, and over a restart of the daemon, which keeps
the list of such files in `binaries.db`. A program that opened the outside name before it was removed is
denied too. A directory the app moves out of the tree stays guarded for up to 30 seconds. Programs that look at a file before removing it (`rm`) are
denied as well; `unlink <name>` removes the outside name.

### Boot ordering

The unit is `Type=notify` and ordered
`Before=systemd-user-sessions.service cron.service crond.service cronie.service atd.service`. Logins,
lingering user managers, cron and `at` jobs wait until every guard is attached (`READY=1`), so no
user code runs while the whitelisted paths are unguarded. This is ordering only: a failed daemon
start does not lock users out.

### Services that live in a vault

A system service whose files are in an encrypted folder can't read them until the daemon has unlocked
it, and the daemon can't lock the folder again while the service keeps a file open. For the services
the catalog names (NordVPN's `nordvpnd` and its boot kill switch), the daemon therefore has systemd
order the two. While the section is encrypted it keeps these files up to date, at its start and on
every reload:

| File in `/etc/systemd/system` | Effect |
|---|---|
| `nordvpnd.service.d/app-listener.conf` | Starts after the daemon; systemd stops it before the daemon, on `stop`, `restart` and `update` |
| `nordvpnd-killswitch.service.d/app-listener.conf` | Starts after the daemon |
| `app-listener-daemon.service.wants/nordvpnd.service` | Starts again with the daemon. Only while the service is enabled: `systemctl disable nordvpnd` removes it |

The kill switch runs before the network comes up, so at boot the network waits for the unlock too.
Without this the kill switch would fail and leave the boot unprotected. It is an ordering only: if
the daemon fails to start, the service and the network still start. Removing the section, or
`uninstall`, removes the files.

`install`, `install catalog diff` and `delete`, `config record` and `uninstall` stop such a service
while they encrypt or decrypt its folder, then start it again.

For a service of your own in a section you wrote, add the same drop-in with
`sudo systemctl edit <service>`:

```ini
[Unit]
After=app-listener-daemon.service
PartOf=app-listener-daemon.service
```

### Runtime sections at login

A [runtime section](config-reference.md#runtime) guards a directory in `/run/user/<uid>`,
which systemd mounts at the user's first login (`user-runtime-dir@<uid>.service`) and removes at
the last logout. The installer adds a drop-in,
`/etc/systemd/system/user-runtime-dir@.service.d/app-listener.conf`, that runs
`app-listener daemon login <uid>` right after the mount and `daemon logout <uid>` after the
unmount. Both talk to the daemon over `/run/app-listener-daemon.login` (root only, and only this
binary).

At login the daemon:

1. makes `/run/user/<uid>` root's for the next steps (its group and mode stay), so none of the
   user's processes can add, rename or remove anything in it;
2. moves each runtime directory it didn't make itself into a new root-only
   `.app-listener-moved-<random>` beside it: the mount is fresh at login, so such a directory was
   made by one of the user's processes before the daemon, and may hold its listeners (also when a
   reload guarded it as found);
3. creates each missing runtime directory as root, mode 0700, so the user can't enter it yet, with
   a root-owned `.app-listener/` inside that keeps it non-empty: no whitelisted program with
   `DELETE` can then remove the guarded directory and let it be recreated unguarded;
4. reloads, so a guard anchors on that directory;
5. checks that the guard holds the very directory it made, then hands it to the user (`chown`),
   and `/run/user/<uid>` back too.

Only then does `user@<uid>.service` start the user's processes. If any step fails, the login
fails. If no daemon is running, the login goes ahead with nothing guarded there. The drop-in is
ordered after the daemon unit, so a login during the daemon's start waits for it. A directory the
daemon made and still guards is kept (`user-runtime-dir@` restarted over a live mount), unless the
daemon restarted since: it remembers what it made in memory only. `/run/user/<uid>` must be a
tmpfs, not a filesystem the user mounted over it.

A directory present when the daemon itself starts (the user logged in while no daemon
ran, see [Shutdown and crashes](#shutdown-and-crashes) for a stop) is guarded as found, and may hold sockets bound before the guard. The daemon plants its
sentinel in it then (and at every reload), so an agent removing its own socket can't leave it
empty.

At logout the directory is gone with its mount, and the daemon reloads to drop the resource. It
drops one only once its mount is gone: a filesystem the user mounts over `/run/user/<uid>` (FUSE,
through the setuid `fusermount3`) hides the directory, and every reload is refused until it is
unmounted, as is a daemon start that can't look inside. Like
any reload, a login or logout that adds or drops a runtime section ends a live `edit-protected`
session.

### The Secret Service gate

With a [`[secret_service]` block](config-reference.md#secret_service) the daemon:

- installs a session bus policy (`/etc/dbus-1/session.d/app-listener-secrets.conf`) under which
  only root may own `org.freedesktop.secrets` or monitor the bus, and the Secret Service interfaces
  are reachable only through that name;
- installs a drop-in (`/etc/systemd/user/gnome-keyring-daemon.service.d/app-listener.conf`) that
  points gnome-keyring at a relay socket, `/run/app-listener/secret-relay/<uid>.bus`, guarded so
  only the provider may connect;
- at each login, before the user's processes start, registers `/run/user/<uid>` with the guard and
  opens that user's relay. It reaches the user's bus as root for the keyring, through the socket
  named `/run/user/<uid>/bus` (never a symlink), and the guard lets only a root-placed
  `dbus-broker` or `dbus-daemon` that loaded no untrusted code write on those connections: a
  listener the user puts at that name can't answer the relay, so it can't forge a caller.

Every method call to the keyring passes the gate first. Calls it doesn't know are refused; reading,
writing or deleting an item a [secret scope](config-reference.md#secret-name) covers needs
a caller that scope's whitelist admits. The caller is the process the bus reports for the
connection, checked by inode like any guard decision, and refused if it ran another program since it
connected to the bus, if another process ever sent on one of its bus connections (an inherited or
passed socket: the bus would credit that process's calls to it), or if it started before the daemon
opened that user's relay (its connections may predate the guard, which then never saw them). Each decision is logged like a guard event, under the scope's anchor.

Both files are written to match the configuration at every start and reload, kept when the daemon
stops (the keyring then can't reach the bus, so the Secret Service is off rather than unguarded) and
removed by `uninstall`. Users logged in when they are first installed must log in again.

### Reload (`systemctl reload`)

```bash
sudo systemctl reload app-listener-daemon
```

SIGHUP recomputes every binary's inode identity atomically: new guards attach before old ones
detach. A malformed config keeps the previous one running.

### Shutdown and crashes

`need_encryption: true` resources must already carry an fscrypt policy (the install wizard sets
it up). On shutdown, keys are removed in two passes while the guards still deny access, and the
hooks detach only after every vault is keyless.

A vault an app still has files open in (Discord running during a stop) can't lose its key, so the
stop waits for that app, however long it takes: the guards stay attached and deny everyone else
meanwhile. The daemon logs who it waits for, every few seconds:

```
daemon: /home/alice/.config/discord is still unlocked: waiting for Discord (pid 1234, /home/alice/.config/discord/app-1.0.175/Discord) to close its files there ...
```

`lsof` and `fuser` can't tell you: the guard hides a protected app's open files from root. The
same list is in `/run/app-listener-daemon.lockdown` (root-only, removed when the lockdown ends),
which `install`, `install catalog refresh` and the GUI's Daemon page relay while they wait for the
stop. A catalog service that lives in the vault is [stopped first](#services-that-live-in-a-vault). Close the app and the stop finishes.

The daemon itself never counts: it lets go of what it holds inside a vault (the confined
`chrome_crashpad_handler` Discord keeps in its own profile) before locking it, still guarded. A
holder named `the app-listener daemon itself` is a bug to report; killing the daemon is safe (see
below).

A vault is locked as the directory (or file) that was unlocked, not by its path: whoever owns a directory
above it can rename that one and put another in its place. `daemon lockdown` and the next start find it too,
from the inode numbers the daemon notes in `binaries.db` before it unlocks a vault.

A hard `SIGKILL` can't be caught, but the guards' LSM links are pinned under `/sys/fs/bpf`, so the
trees stay enforced until `ExecStopPost` (`daemon lockdown`) locks the vaults. The same goes for a
crash. The pins outlive the lockdown: they last until the next start replaces them or the host
reboots, and until then the folders can't be moved, replaced or decrypted. If the daemon can't start
again, see [The daemon crashes at every start](troubleshooting.md#the-daemon-crashes-at-every-start).

The pins let only the binary that made them read the daemon's own files. If that binary is updated after
the crash, the new one (at a start or a lockdown) is let in once the daemon that made the pins no longer
exists, which the kernel records beside them. While that daemon still runs, a second copy gets no access.
Pins left by a version without this record can't be taken over: the start is refused and says so; reboot, or
start the version that crashed.

A vault is unlocked only if its path still names the file or directory its guard was attached to. If
something else was put there in between, the vault stays locked and the start is refused.

A single-file vault (such as Steam's login files) is decrypted in place. If another process may still have the
locked file open or mapped from before the guard was attached, the daemon first puts a copy of the locked file, with
the same owner, mode and extended attributes, in its place and decrypts that one: the older mapping keeps
showing the encrypted content. The file's inode number changes then.

A clean stop (`systemctl stop` or `restart`, `update`, the GUI's Daemon page) keeps the
[runtime sections](#runtime-sections-at-login) guarded: their pins stay, while every other tree's guard
detaches as before. Otherwise a program could, while the daemon is down, remove an agent's socket
and listen at its name, or leave a symlink to a listener of its own, and the next start would guard
that as found. The next start first lets its own binary read those sections (an `update` changes
its inode), and retires the old pins only once its own guards hold the sections. If it can't (the
old pins deny it anyway), it logs a `CRITICAL` line and retires them first, as before. Until then
they keep the stopped daemon's policy: a whitelisted program replaced in the meantime is refused
there. `uninstall` retires them; otherwise they last until the next start or reboot.

A wrong or old master key fails immediately with "invalid wrapping key". The daemon never silently
generates a new one.

## Self-protection

The daemon guards its own files in `/etc/app-listener` (config, fscrypt key, edit-protected
password hash, binary ledger): only the app-listener binary can read or write them while it runs. It also guards the forensics store directory
(see [Forensics collection](#forensics-collection)).

The password hash lives in the binary ledger (`binaries.db`), so the ledger and its journal are
sealed like the key: no other process, root included, can read them. If the fscrypt key or the
ledger can't be sealed, the daemon refuses to start (exit status 78) before unlocking anything. The `/etc/app-listener` directory guard alone is best effort: if it
fails to attach, the daemon logs a `CRITICAL` line and keeps running.

## Forensics collection

The daemon can record what touches the protected trees into a dataset, for later analysis
(issue #139). It is detection only: collection never writes a guard map row, never changes a
verdict, and never stops the daemon. Datasets are started, resumed, stopped, listed and removed over
the live control socket, after `AUTH`, like every other forensics operation (see
[the control socket](edit-protected.md#the-password-and-the-control-socket)). A forensics request does not take the grant-session
slot, so it works beside a `SELECT` or `FORWARD` session.

While a dataset collects, one segment is open and the daemon records:

- every guard event of every resource and of its own self guards (allows and denials, gates and
  suspect launches), through the same event tap `FORWARD` streams from;
- the file monitor's kprobes and its process lineage (exec, fork, exit) over the resource paths,
  plus any process unlinking its own executable, or renaming a file over it, wherever that file
  is. Outside the resources it also records what a process that touched one does to other files:
  its writes, deletes, renames, links, new directories and nodes, and attribute changes (not its
  reads or stats), and the same for the children it forks afterwards. That is the trail of a
  secret copied, packed or dropped elsewhere, such as `grep key ~/.ssh/id_ed25519 > /tmp/x`. A
  process counts from its first event on a resource the monitor or the guard reports; a child's
  writes in the moment before the daemon reads its fork can be missed. File events carry the kernel's inode key and the kernel function that reported them, so a
  file deleted right after the event keeps its identity;
- network activity of the executables that touched a resource or were denied anywhere, and of what
  their children exec. The network probes attach once per segment and watch these executables by
  the kernel's inode key, added as each is seen: an executable no path names (a `memfd` exec, or
  one deleted after it started) is watched too. A process that read a protected
  file is recorded from its first connect (the guard's own table names it, see below). One that was
  only denied, or a child, is recorded from the moment the daemon reads that event, so a connect
  issued within that delay can be missed. At most 4096
  executables per segment (the size the daemon gives the network monitor's table; none is dropped
  to make room, since one re-added later could miss its first connect). A DNS query sent to port 53 is recorded with its
  name (see [forensics](forensics.md#limitations)).

The daemon's own reads and writes are not recorded: the kernel probes skip them before they reach
the ring buffer, matched by the daemon's pid in its own pid namespace, so a daemon run in a
container skips its own events and no host process's. Its guard and network events are dropped by
the pid the kernel reports for it, which the file monitor learns from those skipped events (or the
plain pid when the daemon runs in the init pid namespace). A probe engine that won't attach marks the
segment degraded (`monitor`, `network`), and so does each probe missing from an engine that did
(`network: sys_enter_connect`, `monitor: vfs_open`, or `monitor: vfs_read: no byte counts` when a
read probe attached without its byte-count twin), and an executable the network probes can't watch
(`network: watch set full` past 4096, `network: exe unnamed` for a process without one). The network
probes also report every process the guard has tainted (it read a protected file), looked up in the
guard's own table as the kernel writes it, so a reader's first connect is recorded even when it
comes before the daemon has watched that reader's executable; without a running guard the segment
is marked `network: guard taint`. A process
that touches a resource and was started before the segment has no lineage record naming its
executable; the daemon then reads `/proc/<pid>/exe`, but only when its `/proc` shows the kernel's
pids (not in a container with its own `/proc`). The rest
keeps collecting:

```
forensics: monitor probes unavailable for segment 3 (...): collection continues without them, enforcement is unaffected
forensics: network: sys_enter_connect probe unavailable for segment 3: collection continues without it, enforcement is unaffected
```

Repeats are stored as one row: identical events of one process (the same op, file or endpoint,
outcome, hook and reason) within five seconds become a row that keeps the first event's time and
carries their count and summed bytes. A process may have several such rows open at once (its sends
and receives each merge), but a write ends its open read rows, so reads after a write are never
counted before it. A denied event never shares a row with an allowed one, and an event of unknown
size never with sized ones. Rows are written up to five seconds late meanwhile, and a guard row up
to a second later still, while the file monitor may yet report the same access.

Two kinds of events are left out by design, and counted in the daemon log when the segment is
sealed (`not stored: ...`):

- the guard's copy of an allowed access the file monitor also recorded (same process, op and path,
  while the monitor was recording it). Denials, gates and suspect marks are always kept, and so is
  any access the monitor did not see. A guard row standing for several repeats is left out only
  when the monitor recorded each of them: one repeat in a pause of the monitor's keeps the row;
- the lineage (fork, exec, exit) of processes that did nothing recorded, and none of whose
  descendants did, such as a shell loop spawning `awk` and `sleep`. A process's lineage is kept,
  with its ancestors', as soon as it or a descendant produces any other event, and the children of
  a process that touched a resource or was denied are always kept.

Events lost are counted per segment, never lost silently: those the collector can't keep up with,
and those the kernel probes drop when their ring buffer is full. Rows are stored apart from the
collector's queue, several batches per transaction, so a slow disk or the minute's analysis does
not stop the queue from draining; up to 256 batches wait meanwhile. When the segment is sealed the
daemon logs where events were lost (the file monitor's, lineage or network ring buffer, the guard
event tap, the collector queue, a full store backlog, or rows the store refused) and what the file
monitor's reader did: the events it read, those that concern the collection, how many of the
daemon's own the kernel skipped, and its time processing and waiting on the collector. A reader that
is busy or waiting is not draining its ring, which is what fills it. The collector's writer logs its
own time and how full its queue got (8192 records): a queue near full is a writer falling behind:

```
forensics: segment 3: dropped before storage: 2600000 file monitor ring buffer, 41 guard event tap
forensics: segment 3: file monitor read 1200000 events (41000 passed; the kernel skipped 3100 of the daemon's own); its reader was busy 4m10s and blocked on the collector 1.2s
forensics: segment 3: collector writer busy 2.4s, its queue peaked at 310 of 8192
```

Stopping a dataset seals its segment (hash chain plus an HMAC keyed by the fscrypt master key);
`resume` opens a new segment and never rewrites a sealed one. Each segment is a baseline or a
detection one, and the phase is part of what its HMAC covers, so detection events can't be
relabelled as baseline (which would make them "known"). A phase switch (`baseline stop`,
`baseline restart`, or the baseline cap) seals the segment and opens the next while the probes stay
attached. Retention and the size cap prune only detection segments: they delete the events and
keep the sealed hash in the chain, with its own HMAC marking it pruned. A segment a crash or `SIGKILL` left
open is sealed and marked `interrupted` before the next start or resume. A clean daemon stop seals
the open segment while every guard still enforces. Unless collection was stopped with
`forensics dataset stop`, restarting the daemon automatically resumes the dataset that was active
before exit, in the phase it was in (sealing any crash-left segment first).

The deterministic rules run every minute over the open segment and once more when it is sealed.
A "new endpoint" is judged against the baseline segments only, and only for activity in detection
(see [forensics](forensics.md#baseline-and-detection)). The same tick ends a baseline that reached
its cap (7 days of baseline collection by default, or half the dataset's size cap, 16 GiB by
default) and switches the dataset to detection. Each new finding is logged once:

```
DAEMON FINDING  id=12  severity=high  dataset=...  detectors=...  lineage=bash>curl  tags=...  fact=...
```

A finding or episode report also states the episode's [features](forensics.md#features). For
them the daemon reads its guards' whitelist, confinement and supersede tables (only reads them), and
opens each executable's path `O_PATH` (no content) to check it still names the same inode.

The store is `/var/lib/app-listener/forensics/forensics.db` (0600, in a 0700 directory). Like the
ledger it discloses protected paths, so the daemon guards the directory with an empty whitelist
before it opens or creates the database: no other process, root included, can read, write or create
anything there while the daemon runs. If that guard can't attach, forensics stays disabled and the
daemon keeps running. The size cap counts a dataset's share of this file on disk. A database from
an older build is upgraded once when the daemon opens it, in one transaction: on a big database
that adds some time to that start.

### The model workers

[Anomaly models](forensics.md#models) parse data that attackers influence, so the daemon never runs
them itself. It starts its own binary again as a jailed worker and talks to it over two pipes:
`app-listener-worker:train` in `ps` for one `model review` or `model train`, and
`app-listener-worker:score` for one batch of episodes: every minute that has new ones while a model
is [loaded](forensics.md#scoring-new-activity), once at `model load`, and once at the end of a training to
check that the new model works.

A worker has:

- its own network, mount, pid, ipc, uts and cgroup namespaces, and an empty read-only root;
- uid and gid 65534, no groups, no capabilities, `no_new_privs`, and an empty environment;
- a Landlock ruleset that refuses every file access, and a seccomp filter that allows only
  memory, threads, clocks and I/O on its open pipes: no open, socket, exec, fork or ptrace;
- 1 GiB of memory and 5 minutes of CPU time to score, 3 GiB and 1 hour (over all its threads, at
  nice 19) to train;
- the highest OOM score: when the machine runs out of memory, the kernel ends the worker, not the
  daemon.

By default systemd stops a whole service when the kernel ends one of its processes for memory, which
would stop the daemon and its guards too. `install` and `update` therefore add a drop-in,
`/etc/systemd/system/app-listener-daemon.service.d/app-listener.conf`, that sets
`OOMPolicy=continue`. If the policy in effect is another one, no worker starts and the command says
so: `sudo app-listener install binary` adds the drop-in. This is needed once after updating from a
version that didn't have it.

It receives numbers, hashed ids and (to score) the model, never paths, domains or keys. If any part
of the jail can't be set up, the worker exits before it reads anything. The daemon checks that every
answer describes the episodes it sent, and kills the worker otherwise. A training that fails stores
nothing.

An episode that can't be scored (the worker crashed, timed out or answered nonsense) becomes a low
severity finding. If no worker can start or load the model, the episodes wait and are tried again.
The daemon logs either change once:

```
forensics: model scoring degraded: scoring: EOF ...
forensics: model scoring recovered
```

Degraded scoring affects nothing else: the guards, the collection and the deterministic rules go on.

## Core dumps

A core dump holds the whole memory of the process that crashed, and the kernel writes it past every
file and ptrace check: any program running as you could `kill -SEGV` a whitelisted app and read its
token from the core. The guard refuses the dump of every process whose executable a whitelist names
(on a tree that isn't a read-only `lib_dir`) and of every process that read protected content.

- It works whatever `kernel.core_pattern` says: a core file, a pipe to `systemd-coredump`, a socket.
  No file, pipe or socket is opened.
- The process still dies of its signal; its exit status reports no core. Each refusal is logged as
  `op=COREDUMP`, naming the process in `path=pid=<pid> comm=<name>`.
- A dump that `ulimit -c 0` would have skipped may still log a refusal.
- The hook is required: a kernel where it can't attach refuses to start the daemon. Like every
  hook, it stays after a SIGKILL and goes with a clean stop.
- The daemon makes itself non-dumpable before it loads its key or password hash.

## Perf events

`perf_event_open` can copy a program's stack into a buffer its opener reads, past every file and
ptrace check, and an event stays attached when the program execs. With `kernel.perf_event_paranoid` at
2, the kernel's default, any program running as you may open one on your processes. So the guard:

- judges opening an event on a protected process as an attach to its memory: only a program its
  resource whitelists may;
- refuses to start a whitelisted program in a process an event was opened on (`perf record claude`,
  or `claude` from a shell under `perf record`);
- refuses events on a whole CPU that sample user stacks or registers (`perf record -a --call-graph
  dwarf`). Counting, and sampling with frame pointers, keep working.

Each refusal is logged as `op=PERF`. Programs with no protected content can be profiled as before.

## Tracing

A program that traces another (`strace`, `gdb`) reads its memory with no further check once attached.
So the guard refuses to start a whitelisted program under any tracer, a whitelisted one included, and
refuses to let a whitelisted program that is tracing a process start another program. Both are logged
as `op=TRACED_EXEC`. To debug a whitelisted app, stop the daemon or run a copy of the app that no
whitelist names.

## Quiet metadata denials

Some desktop components routinely look at other processes: a compositor or audio server reading
`/proc/<pid>` of Steam, for example. When the target holds protected content, those reads are
denied and logged as `op=PTRACE mode=READ`.

- Without `--no-log-metadata-blocks`, they are logged once per caller/target pair and summarized
  per minute.
- With it (the systemd unit's default) they are still denied, just not logged.
- Memory and file denials are always logged.
- Probes the kernel itself doesn't audit (`ps`/`pgrep` reading `/proc/<pid>/stat`) are never
  logged.

A refusal for a process holding several resources' content reads `resource=multiple`, or the
comma-separated paths of its taint set. To diagnose an app that breaks with nothing in the log,
reinstall with `install --allow-metadata-output` (see [Troubleshooting](troubleshooting.md)).

## Filesystem-wide gates

Two protections are coarse by nature and apply to the whole device or filesystem, so only the
daemon's own binaries pass:

- **Raw block device.** The block device behind a guarded filesystem is blocked, so `debugfs`,
  `dd` or `fsck` can't read the on-disk image around the VFS.
- **btrfs copy ioctls.** On btrfs, snapshot (`SNAP_CREATE`/`_V2`), `SEND` and `TREE_SEARCH` are
  denied on the whole filesystem that hosts a guarded root. A snapshot is a new subvolume with the
  source's inode numbers, so no per-inode rule would match the copy.

Side effect, intended: while the daemon runs, raw-imaging backups and btrfs snapshot tools
(`snapper`, `timeshift`, `btrbk`, `snap-pac`, `btrfs subvolume snapshot/send/list`) stop working on
any disk or btrfs filesystem that hosts a guarded resource. These denials are logged as
`resource=raw-block-device` or `resource=btrfs-ioctl`.

## Process inspectors and taint

A process that read a protected file is *tainted*: no program outside its resource's whitelist may
read its memory or its `/proc/<pid>` metadata. Otherwise any process could read the secret back
out of the app that loaded it. Programs that must inspect every process (screen-sharing portals)
are listed under [`[inspectors]`](config-reference.md#inspectors).

## App maintainers (Steam runtime updates)

Steam's launcher, `~/.local/share/Steam/steam.sh`, unpacks and pins its runtimes inside
`ubuntu12_32` and `steamrt64` with `tar`, `mkdir` and `ln`. Those are read-only `lib_dir`s, and
general tools are not their writers (whitelisting them would let any process plant a library
there), so the launch after a runtime update fails. The daemon runs Valve's own `steam.sh` for it,
unmodified, and keeps only what it can validate. Nothing about what the script does is built into
app-listener: a new Steam version needs no new app-listener.

**When.** At start and reload, within about 15 seconds of an entry being created, removed or
renamed directly in one of Steam's lib_dirs (Steam wrote an update), and every 30 minutes (the pins
follow host library upgrades). Never while a Steam binary runs. A failed run is retried after 30
minutes, or sooner once the lib_dirs change again.

**Which script.** Only the `steam.sh` the binary ledger confirms, like a whitelisted binary:
recorded when Steam's updater writes it while the daemon runs, or by `install`, or confirmed with
[`trust`](binary-trust.md#trust). It is a reserved name, so only Steam's binaries can write it
while the daemon runs. A `steam.sh` changed while the daemon was stopped is not run:

```
daemon: .../steam.sh was not run: it is not confirmed in the binary ledger; confirm it with `sudo app-listener trust` if Steam updated it
```

**How it runs.** The script runs as the Steam user in private mount, pid, IPC and network
namespaces, with a clean environment and no new privileges. It sees an empty private home holding
only the Steam directory, plus private `/tmp` and `/run/user/<uid>`: it reaches none of the user's
other files or sockets, and whatever it writes outside the Steam directory is discarded. The
`steam.sh` it runs is a root-owned copy of the file the ledger checked, refused unless its sha256
still matches, bound over its path whatever the path names by then.
Steam's own binaries (`steam`, `steamwebhelper`, ...) are replaced with `true` inside the sandbox,
so the script does its maintenance and then "starts" nothing. Everything it writes lands in an
overlay whose writable layer is root-only, under `/var/lib/app-listener/maintain`. That directory
must not be on overlayfs itself (a container's root, a live system): the kernel refuses an overlay's
writable layer there, and every run fails until it is moved to a real filesystem or a tmpfs.

**What is kept.** Only changes below Steam's lib_dirs that are on the same filesystem as
`steam.sh`, and only when every one passes:

- directories and deletions are kept;
- a symlink is kept only if it leads, through every hop as the tree will be after the commit, into
  one of Steam's lib_dirs, or to a name only root decides, outside every user home and not under
  `/proc`: a root-owned file no one else may write, a directory only root can fill all the way
  down (at most 4096 entries; `/etc/ssl/certs` passes, `/tmp` or a home does not), on a
  filesystem mounted at least once without `nosuid` and not FUSE (a user's udisks2 image presents
  any owner its author wrote), or a missing name in a directory only root can write that is not
  one root later creates for a user (a new home beside `/home/*`, `/run/user/<uid>`). Nothing at
  or below `/media`, `/run/media` or `/mnt` passes, existing or not: a user's own filesystem may
  be mounted there. A `..` may only lead a target
  (`../lib/libfoo.so`). Same-uid malware can write the overlay while `steam.sh` runs (through
  `/proc/<pid>/cwd`), so a symlink out to the user's files would hand Steam's whitelisted
  binaries content no lib_dir vouches for;
- a regular file is kept only if its exact content is already in that lib_dir, as a file or as a
  member of a tar archive there (plain, gzip, bzip2, xz or zstd; `xz` and `zstd` run as `nobody`),
  or it is a path record of at most 4 KiB: lines that are empty or an absolute path of letters,
  digits and `/._+@~:,-` only (what `setup.sh` records about the pins), written without exec bits;
- setuid, setgid and sticky bits are dropped; devices, FIFOs and sockets refuse the run;
- nothing may replace a whitelisted binary of any resource, or a directory above one.

Otherwise nothing is committed. Files are written from what was validated, never re-read from
the overlay afterwards, and owned by the Steam user. Writes happen only while the daemon holds a
write grant on that lib_dir and a reserved-name writer row for its own binary as root (the runtime
holds files named like Steam's binaries, such as `game-bin/steam`). The grant is refused while an
`edit-protected` session is active. `steam.sh` re-creates its pins on every run, so what the
lib_dirs already hold (the same content, link target, mode and owner) is not counted and not
written again: a run that changes nothing commits nothing and logs nothing. Otherwise the log reads:

```
daemon: committed N change(s) .../steam.sh made to its lib_dirs; start Steam again if it failed to start
```

The first launch after a runtime update still fails, because `steam.sh` runs again right away and
its own writes are refused. Start Steam again once that line appears.

## Related

- [daemon.conf reference](config-reference.md): what each config section does, and its syntax.
- [Binary trust](binary-trust.md): binary updates, the ledger, `trust`, launch scan.
- [Self-updating apps and the catalog](catalog.md): catalog refresh.
- [edit-protected](edit-protected.md): editing protected files while the daemon runs, and the
  live control socket.
- [Troubleshooting](troubleshooting.md).
