# Desktop GUI

The `app-listener-gui` release asset (or a `make build GUI=1` build) is the desktop window, a
separate binary from the headless `app-listener`. It covers the interactive modes in one place; the
daemon has no GUI and stays a systemd service. Installing from the window also installs this
desktop build as `/usr/local/sbin/app-listener-gui` (see [Install](#install)).

```bash
sudo app-listener-gui
```

- It only opens the window: everything a flag would set is a control in it. It takes no
  subcommand, only `--dump-log FILE`, `--version` and `--help`. The command-line modes are the
  `app-listener` binary's, and the daemon never runs this build.
- It needs root, like every mode it drives (each one loads eBPF programs).
- X11 or Wayland. Under `sudo` or `pkexec` it reuses the invoking user's display session
  (`DISPLAY`, `WAYLAND_DISPLAY`, `XAUTHORITY`), taken only from that user's own processes and
  files.
- `make build` (no `GUI=1`) builds the headless `app-listener`, which has no window.
- On a tiling window manager (Hyprland, sway, i3) the window opens floating, sized to fit its
  content and the output (1280x820 when it fits, at most 90% of the output) and centered. The
  WINDOW card on Home turns this off; unchecking it tiles the window again. The WM is reached
  over its own IPC socket (`HYPRLAND_INSTANCE_SIGNATURE`, `SWAYSOCK`, `I3SOCK`, or i3's socket
  under `XDG_RUNTIME_DIR`), taken like the display variables and only if the invoking user owns it.
- Pages and dialogs shrink to the window: a page smaller than its content scrolls, and a dialog
  never grows past the window.

## Home

The landing page checks the host and links the workspaces:

| Check | Meaning |
|---|---|
| Privileges | Running as root. |
| eBPF | The kernel loads BPF programs: monitors can run. |
| BPF LSM | `bpf` is in the active LSM list: guards can deny. Without it, guards are disabled and monitors still work. |
| Daemon | Whether the protection daemon is running. |

The sun/moon button at the bottom of the sidebar switches between the dark and light themes, and
the button next to the logo collapses the sidebar to its icons. Both choices are remembered. The
USAGE lines at the bottom of the sidebar show the whole process's CPU (share of one core),
resident memory and events per second across workspaces, refreshed every second.

### Tables

Every event and process table has a search field (Ctrl+F focuses the one on screen) and an
**Export** button that writes the rows as currently filtered to a CSV or JSON file. The file is
written without following symlinks in its path and is owned by the user who ran `sudo`. Clicking
a cell selects its whole row.

### File and folder pickers

Every Browse, File... and Folder... button opens the same picker, starting in the home of the user
who ran `sudo`. Its search field has the focus when it opens (Ctrl+F returns to it) and filters the
folder shown as you type; several words must all appear in the name. **Subfolders** searches the
whole tree below the folder instead (symlinks are not followed, `/proc`, `/sys` and `/dev` are
skipped, and the search stops at 1000 matches). Up/Down move through the results, Enter opens the
highlighted folder or picks the highlighted file, Escape cancels. Clicking a folder opens it; a
folder picker picks the folder shown. The path field above takes a typed absolute path.

## Workspaces

| Workspace | Covers |
|---|---|
| Files | `monitor` and `guard`, on several folders or files side by side. |
| Network | `network monitor` and `network guard`. |
| Protected | `edit-protected`: edit, temporary access, daemon config, password. |
| Trust | `trust`, `trust list` and `trust add`: confirm the binaries the daemon refused. |
| Forensics | `forensics analyze`, `findings ls`, `verdict`, `suggest`, `report finding` / `report dataset` and `model`: investigate the daemon's findings, train and load models. Datasets are started and removed from the command line. |
| Update | `update`, from the stable or the pre-release channel, and `update catalog`. |
| Install | `install`: the wizard and its subcommands. |
| Daemon | Start or stop `app-listener-daemon`, with the unit's state and journal, and `daemon logs`: the journal, filtered, copied, exported or cleared. A stop waits while an app keeps files open in an encrypted folder: the run log names that app ([details](daemon.md#shutdown-and-crashes)). |

## Files

The Files workspace runs `monitor` and `guard` together on each folder or file you add. Targets
are listed on the left (the button beside Add collapses the list to a narrow rail); each has its
own monitor, its own guard and its own policy.

**Add** asks for what `monitor` takes on the command line:

| Control | CLI equivalent |
|---|---|
| Path (typed, or picked with Folder... / File...) | `-w` |
| Include subfolders | `-r` |
| Max depth (0 = every level) | `-d` |
| Show events | `-e` |

Targets may not overlap: the same path, or one inside another, is refused. The monitor starts
right away and the guard starts off.

A target has three tabs:

- **Activity**: every monitor event and guard verdict on the target, newest first, with absolute
  paths. Filter by text or verdict, pause the stream, or clear it. Selecting an
  event offers to whitelist or blacklist the executable that produced it.
- **Processes**: one row per executable that touched the target, keyed by its inode, with event
  and denial counts and its place in the policy.
- **Guard**: the policy. Pick Off, Whitelist (`-w`) or Blacklist (`-b`), add executables by
  full path (typed, or picked with Browse...), then Apply. Nothing is enforced until Apply.

Whitelisting or blacklisting a process resolves `/proc/<pid>/exe` and admits that file only if
it is still the same inode the process ran; if the path now names another file, the action is
refused. The dialog shows the path, inode and SHA-256 before anything changes.

How Apply changes a running guard:

| From | To | Effect |
|---|---|---|
| Off | Whitelist or Blacklist | A new guard starts. |
| Whitelist | Whitelist | Updated in place: removed executables lose access before new ones gain it. |
| Blacklist | Blacklist | Updated in place: new executables are denied before removed ones are released. |
| Blacklist | Whitelist or Off | The new guard (if any) starts before the old one stops. |
| Whitelist | Blacklist or Off | The whitelist stops first, so the path is briefly unprotected. The dialog warns before applying. |

Before a whitelist is applied, every listed executable is hashed again; one whose content changed
since it was added is refused ("changed since it was added: remove it and add it again") and the
running guard stays as it was. A blacklist is not checked: it blocks whatever file the path names
when Apply runs. An executable listed under two paths (a symlink or a hard link to the same file)
stays allowed or blocked until both are removed.

If a new guard fails to start, the target is left unguarded and the error is shown under its
header. Events caused by the GUI itself are not listed. Removing a target, or closing the window,
stops its guard and then its monitor.

## Network

The Network workspace runs `network monitor` and `network guard` together. Unlike Files, it has
one monitor and one guard: the network guard applies to the whole host.

| Tab | Covers |
|---|---|
| Watched | The programs `network monitor` traces (its positional binaries, added by typed full path or Browse...) and the events shown (`-e`). Changes apply at once. |
| Activity | Monitor events and guard verdicts in one table (event, process, protocol, local and remote address, size; a DNS query also shows its name after the remote address). Selecting an event offers to watch, whitelist or blacklist its executable. |
| Processes | One row per executable seen on the network, keyed by its inode, with whether it is watched and its place in the guard policy. |
| Guard | The `network guard` policy, applied with Apply. |

Guard controls and their CLI equivalents:

| Control | CLI equivalent |
|---|---|
| Mode Whitelist / Blacklist (Off: no guard) | `-w` / `-b` |
| Keep network daemons online (whitelist only) | `--auto-infra` |
| Block local sockets too (whitelist only) | `--unsafe` |
| Rate-limit events (on by default) | `--no-throttle` when off |
| Report events | `-e` |

Before Apply, every listed executable is hashed again; one whose content changed since it was
added is refused until it is removed and added again. The binaries `--auto-infra` admits are shown
under the list, marked as added automatically.

Apply always starts the new guard before stopping the old one. While both run, an operation needs
both to allow it, so a policy change never lets through what either policy blocks. The new guard
keeps the old one's code-suspect marks (see [network-guard](network-guard.md#code-integrity--w)),
and judges already running whitelisted programs from `/proc` as a fresh `network guard` start does:
restart them for the full guarantee. If the new guard fails to start, the old one keeps running and
the error is shown above the tabs.

With **Block local sockets too**, the GUI's own executable is added to the whitelist (shown as
"this window"), since blocking AF_UNIX would otherwise cut the window off its display server. If
the window still stops responding, Ctrl+C in the terminal that started it stops the guard with it.

Closing the window stops the guard, then the monitor.

## Protected

The Protected workspace is `edit-protected`. The window never touches a protected file or the
daemon's control socket itself: each action runs the installed headless binary
(`/usr/local/sbin/app-listener edit-protected --backend`) and drives it over a private pipe. That
process is the one the daemon admits: it authenticates, holds the grant, and reads and writes the
files; the window only shows them. Before the password is sent, the window checks that the binary
is root-placed, that it is the binary the running daemon executes (after an `update` without a
daemon restart they differ, and the page says to restart it), and that the started process runs
that same file. The backend gets a fixed environment, not the window's. It never runs the GUI build,
which is never given access to a guarded directory either (**Temporary access** refuses to admit it).

The page shows the edit mode (live or offline, chosen like the terminal), whether the daemon runs,
and the password's state.

| Action | CLI equivalent |
|---|---|
| Edit protected files | `edit-protected` |
| Temporary access | `edit-protected forward -w/-b [-e]` |
| Daemon configuration | `edit-protected config` |
| Record access | `edit-protected config record <path>` |
| Change the password (asks the current one; it can't be removed) | `edit-protected password` |
| Live session idle timeout | `--idle-timeout` (5 minutes to 4 hours) |

Every live action asks for the password first; only then does the daemon list the guarded
directories. A wrong password can be retried (the daemon's lockout applies).

**Edit protected files** opens one directory in a tree and an editor, live (the daemon grants write
access to it for the session) or offline (the daemon must be stopped; the directory is unlocked
with the master key and locked again when the session ends). When only the offline flow applies
and a daemon runs (no password, or its control socket is missing), the card says to stop it and
**Start** stays disabled; so does **Set password** for an install with no password yet.
**Temporary access**, **Daemon configuration** and **Record access** need the live daemon: their
**Start** stays disabled, saying so, until it runs with a password (see [Daemon](#daemon)). Ctrl+S saves. Binaries, symlinks and
files over 2 MiB are refused; **New file**, **New folder**, **Permissions**, **Owner** (a login
user) and **Delete** work as in the terminal editor (**Permissions** applies only a valid mode;
**Owner** to another user leaves setuid and setgid cleared, and the status says so). Typing and using the session's controls is
activity for the idle timeout. If the daemon ends the session (idle timeout, reload), the page
says so and nothing more is written. **End session** narrows the grant (or locks the directory) and
shows the post-edit audit.

**Temporary access** takes the binaries (absolute paths), admit or deny, and the event types; then
the password, then the directories. Admitting a binary that isn't root-placed asks first, as the
terminal does. The active grant shows the granted binaries' accesses until **Stop and revoke**, the
idle timeout, or a reload.

**Daemon configuration** fetches `daemon.conf` into an editor; **Review and apply** (or Ctrl+S)
shows the diff and, once confirmed, the daemon writes and reloads it. If the file changed
meanwhile, nothing is written and the next review diffs against the current file. A configuration
that fails to reload is not kept.

**Record access** takes the new directories and files to guard (typed, or picked with **Folder...**
and **File...**), then the password; the paths are sent only after it is accepted. The page then
shows the elapsed time and the latest accesses until **Stop**. The review lists the programs that
touched the paths (root-placed ones checked), the libraries they need allowed (unchecked), whether
to restrict each program to the operations it was seen doing, and the paths to encrypt (a path
that can't be encrypted says why). **Review** shows the `daemon.conf` diff; once confirmed, the
paths are encrypted, the daemon reloads, and each plaintext backup is offered for deletion. A path
`daemon.conf` already guards is extended instead: the recording page and the review warn about it
and show its current whitelist (**ALREADY IN DAEMON.CONF**), programs it already whitelists are listed
under **ALREADY WHITELISTED** and can't be checked, and encryption isn't offered for it. The rules are
the terminal's; see [edit-protected.md](edit-protected.md#recording-a-new-path-config-record).

One session runs at a time, and none while an installer or updater run is in progress or a guard
runs in this window (it would deny the backend's reads and writes). Closing the window during a
session asks first, then ends it: the grant is revoked, an offline directory is locked again. If
the window dies, the backend sees its pipe close and does the same.

The window shows the files it edits: on X11 any program in your session can read the window or
type into it. Prefer a Wayland session when editing secrets.

## Trust

The Trust page is `app-listener trust`. The binary ledger (`/etc/app-listener/binaries.db`) is
readable only by the daemon's own binary, so the page runs the installed headless binary
(`edit-protected --backend`, checked as on the [Protected](#protected) page) to read and write it;
the window only shows the rows. The sidebar shows a dot on **Trust** while the daemon refuses any
binary; the window checks at start, when the page opens, and after a run or an edit-protected
workflow (which may reload the daemon).

| Action | CLI equivalent |
|---|---|
| The list of refused binaries | `trust list` |
| **Trust selected** (**Select all** checks every row) | `trust` (`--yes`) |
| **Reload a running daemon afterwards** unchecked | `--no-reload` |
| **Trust a line by hand** | `trust add PATH...` |

Each refused binary shows its whitelist line, the path it resolves to, the resource, when it was
refused, the refused content's sha256, and the file's owner, mode and modification time. A file
that can't be read, or changed again since the daemon refused it, can't be checked: the row says
why, and the next reload judges it afresh. **Trust selected** lists the binaries and asks first.
A binary is recorded only while the daemon's refusal still names the content shown and the file
still holds it; anything else is listed as not recorded, with the reason.

**Trust a line by hand** takes absolute paths (typed, or picked with **Browse...**), for a line you
added to `daemon.conf` yourself. While the daemon runs it asks for the edit-protected password
first, since hashing a path you name reads it with the daemon's binary; with the daemon stopped it
doesn't. It then shows each file's sha256, owner, mode and modification time and asks to trust
them; a file whose content changed since is not recorded. A daemon running without its control
socket refuses it: stop the daemon, or use `sudo app-listener trust add`.

## Forensics

The Forensics page is `app-listener forensics analyze` (see [Forensics](forensics.md)). Findings
name protected paths, so the daemon shows them only after the edit-protected password: the page
needs the daemon running with a password and asks for it when you press **Open findings**. Like
the [Protected](#protected) page it runs the installed headless binary
(`edit-protected --backend`), which authenticates and relays each request over the daemon's
control socket; the window never opens the socket or `forensics.db` itself. The
password is asked once per session, which stays open until **End session**, the window closes, or
**10 minutes** pass without use. Requests, tabs, filters and moving around the graph are use, and so is a
running review or training; scrolling a list or a text is not seen, so in the last minute a bar offers
**Keep it open**. A session that closed this way asks for the password again. Starting, stopping
and removing datasets stays on the command line (`forensics dataset`).

The session has two tabs, **Findings** and [**Models**](#models). The page shows one thing at a time
over its full width: a tab, the finding you open, a pivot, or the training of a model. A spinner names what is loading.

| Action | CLI equivalent |
|---|---|
| The findings list and its filters: dataset, severity, source, verdict, order, and under **More filters** the executable and resource | `forensics findings ls --severity S --dataset DATASET --source S --verdict V` |
| **Group repeats**: one row per rule and program. Open a group for its findings, **All groups** goes back, **Ungroup** lists every finding again | `forensics findings ls --group` |
| Opening a finding: its **Overview**, **Graph** and **Timeline** tabs, with **Previous** and **Next** for its neighbors in the list | `forensics analyze --finding N` |
| **Benign**, **Malicious**, **Ignore exe**, **Unmark** ([what each does](forensics.md#verdicts)) | `forensics verdict N benign\|malicious\|ignore-exe\|unmarked` |
| **Review rule** ([suggested rules](forensics.md#suggested-rules)): opens the change in [Daemon configuration](#protected), ready to review, which asks for the password again | `forensics suggest N`, `forensics suggest apply N` |
| **Export** (HTML, CSV, JSON, YAML), with the episode's [features](forensics.md#features) | `forensics report finding N --format F -o FILE` |
| **Export dataset** beside the tabs: the dataset filtered on, else the first listed finding's (editable, a name or an id) | `forensics report dataset DATASET --format F -o FILE` |

Filters apply as you change them; the two text fields apply on Enter. The executable filter takes the
executable's `dev:ino` (as the findings show it), never a path: a path names whatever file is there
now, the inode names the binary that ran. The severity filter is a minimum. The dataset filter offers
the datasets of the findings the filters have selected so far. The list loads more as you scroll, and
the line under it says how many there are in all. At most 1000 groups are listed. The order applies to
all the findings the filters select; groups have their own, the most severe first, then the largest.

- **Overview**: the observed facts, why the finding is unusual (with the history window a "never
  seen" claim rests on), the labelled inferences and any suggested rule. **Evidence** lists the
  records a line rests on. A suggested rule is only a proposal: **Review rule** shows the change to
  `daemon.conf`, and nothing changes until you save it there.
- **Graph**: the process tree, left to right. Under each process, in time order, is what it touched
  and the processes it started. A box says what happened to one target (`OPEN, READ x17 (at least
  142.3 KiB)`), with a separate red box for what was denied; a target several processes touched has a
  box under each, and selecting one highlights the others. A red process has a denial under it. The
  thick borders are what the finding rests on: the graph opens there, and **Next cited** goes through
  them. Drag or use the wheel to move, Ctrl+wheel, **-**, **+** and **Fit** to zoom, the caret to fold a
  process. **Search the graph** marks the matches and Enter goes to the next. A process stays in view
  while you scroll through what it did. Its name is its executable's file name.
- **Timeline**: every event of the episode in time order, with a search and an outcome filter.
- **The side panel** shows the selected box or event in full: path, outcome, size, times, hook or
  reason, and its raw events. **Pivot** collects every record of that process, file, resource,
  endpoint or domain across the finding's dataset, on a page with its own graph and timeline.
  **Show in graph** goes from an event to its box, and **Copy** copies the path. The panel moves below
  on a narrow window.

A size reads `-`, or is left out, when it was not reported, and `at least` when it was reported for
only some of the events. **Ignore exe** asks first: it suppresses later findings whose acting
executable has the same `dev:ino`. An export is rendered by the daemon and written like a table
export (no symlinks followed, owned by the user who ran `sudo`). Paths and process names come from
the monitored programs and are shown as plain text, control characters as `?`.

### Models

The **Models** tab is `forensics model` (see [Models](forensics.md#models)). At the top is the loaded
model: whether it is scoring, and how many findings it raised in the last 7 days next to how many
were expected.

| Action | CLI equivalent |
|---|---|
| The list, and a selected model's details | `forensics model ls` |
| **Load**, **Unload** | `forensics model load\|unload MODEL` |
| **Remove** (asks first; not for the loaded model) | `forensics model rm MODEL` |
| **Train a model**, then a dataset and **Review** | `forensics model review DATASET` |
| **Train** below the review, with the ticked episodes left out and **Learn attacks from** as chosen | `forensics model train HASH --name N --exclude EPISODE --attacks SOURCE` |
| **Load it** on the result | `forensics model load MODEL` |

A training learns from the very snapshot its review showed, even if the dataset sealed another one
since. A review or training runs in the daemon on a connection of its own, so findings stay usable: a
strip at the top of every screen shows its stage, and **Stop** ends it. One runs at a time. If it ends
while you are on another screen, the strip offers **Open**. Ending the session or closing the window
stops it, and both ask first.

## Update

The Update workspace runs `update` in the window with every prompt as a dialog. The page shows the
installed version (and the desktop build's), whether the daemon runs, and the newest release of the
selected **Channel** (looked up on GitHub when the page opens, on a channel change and on **Check**),
with whether `update` would install it. A newer release also shows an **A new version is available**
banner at the top of the page, with an **Update now** button.

The window checks for a newer release by itself too: when it opens, every 6 hours, and after each
run. The installed version's own channel is checked (`pre-*` builds track pre-releases, anything
else stable). A newer release puts a dot on the **Update** entry of the sidebar. A failed lookup
(offline, or a network whitelist running in this window) leaves the dot as it was.

| Channel | CLI equivalent |
|---|---|
| Latest stable release (default for an installed `vX.Y.Z`) | `update` |
| Latest pre-release (default for an installed `pre-*` build) | `update --channel pre-release` |

There is no local-file source and no `--yes`. **Update** runs the same steps as the terminal: the
release's headless asset is downloaded and verified (Ed25519 signature, checksum, GitHub digest,
ELF architecture, `--version`, no `gui` build tag); the changelog since the installed version opens
in a dialog and you confirm; a changed daemon unit shows its diff and asks; then the daemon is
stopped, its folders verified locked, the binary replaced atomically and the daemon started again.
Nothing changes before that last step.

The release's desktop build is downloaded and verified with the headless one (same checks, but it
must carry the `gui` tag) and then replaces `/usr/local/sbin/app-listener-gui`, or is installed
there when missing. **Also install or update the desktop build** (on by default) controls this;
unchecked, only the daemon is updated and that file is left as is. An open window keeps running
its old version until you restart it; the window's own executable is never copied. A release
without a desktop build for this architecture updates the daemon only and logs a warning. When the
daemon is already the newest, **Update** only brings the desktop build to the daemon's version
(with the option checked; nothing to do when it already is).

**App catalog** is [`update catalog`](catalog.md#updating-the-catalog). It shows the catalog in use, what
the daemon does with new ones, the last check, and a release that waits for your yes (which also puts the
dot on **Update**).

| Button | CLI equivalent |
|---|---|
| **Check** | `update catalog`: lists what the new release allows on this host, then **Use it** |
| **Go back** (enabled while a downloaded catalog is in use) | `update catalog rollback` |

The catalogs are in the sealed `binaries.db`, so the window runs the installed binary for all of it, as
the [Trust](#trust) page does. A running daemon is reloaded, not restarted. No review starts during an
open edit-protected session, which the reload would end.

The run view, the close confirmation and the guard rule are the Install workspace's (below): no
update starts while a guard runs in this window, nor while an installer run is in progress.

## Install

The Install workspace runs `install` with every prompt as a dialog. The page shows the installed
binary (and whether it is identical to the build staged below), whether the daemon runs, and the
installed desktop build (and whether it is on the daemon's version).

### The release

The daemon never runs the GUI build. The installer deploys a release's headless build instead, and
installs the same release's desktop build next to it, so the host gets both:

| Path | Build | Run it |
|---|---|---|
| `/usr/local/sbin/app-listener` (`/usr/local/bin` symlink) | headless, the daemon | `sudo app-listener <mode>` |
| `/usr/local/sbin/app-listener-gui` (`/usr/local/bin` symlink) | desktop | `sudo app-listener-gui` |

Both are staged first in a root-only (`0700`) temporary folder that is deleted when the window
closes. **Source** picks the release they are downloaded from; only signed releases are offered,
never a local file:

| Source | Release |
|---|---|
| This version's release (release windows only, the default there) | The headless asset of this window's own tag. |
| Latest stable release | The newest `vX.Y.Z` release, as `update` picks it. |
| Latest pre-release | The newest `pre-YYYYMMDD-HHMMSS-<sha>` build of main, as `update --channel pre-release` picks it. |

Every download runs the checks `update` runs on each build: Ed25519 signature, signed asset name,
checksum, GitHub digest, ELF architecture and `--version`. The headless build must be an
app-listener binary without the `gui` tag or a fyne dependency, the desktop build one with them
(read from the Go build info); the installer checks both again itself right before deploying, and
there is no fallback to copying the window's own executable. The page then shows the staged tag
and each build's SHA-256 and path. The release builds its desktop asset best-effort: a release
without one stages the headless build alone, the page says so, and the wizard installs only the
daemon. To deploy a build of your own, use `install binary` from a terminal.

When the staged build is another version than the window (always the case for a development
window), the page says so: the window's installer writes `daemon.conf`, and before the service is
enabled the deployed build checks that config with `daemon check`; the install stops if it can't
load it.

### Actions

| Action | CLI equivalent | Needs the staged build |
|---|---|---|
| Install wizard | `install` | yes |
| Refresh catalog whitelists | `install catalog refresh` | no |
| Protect new catalog folders | `install catalog diff` | no |
| Stop protecting folders | `install catalog delete` | no |
| Restore backups | `install backups restore` | no |
| Delete backups | `install backups delete` | no |
| Install facultatives | `install facultatives` | no |

**Also install the desktop build (app-listener-gui)** (on by default) installs the staged
release's desktop build once the wizard completes. Unchecked, the wizard installs only the daemon.
It is disabled when the staged release has no desktop build.

**Log denied metadata inspections** is `--allow-metadata-output`. There is no `--yes`: every
confirmation is asked. Restore and Delete backups list the backups found, then ask once more naming
each one; Restore is refused while the daemon runs, Delete is not.

A card whose action the installer would refuse says why and keeps **Start** disabled: Restore,
Protect new catalog folders and Stop protecting folders while any daemon runs (stop it first on the
[Daemon](#daemon) page, which locks its folders again; the two catalog actions then ask at the end
whether to start it); the wizard and the refresh stop a systemd daemon themselves (the refresh starts
it again), so only a daemon running outside systemd disables them. The window has no live refresh:
`install catalog refresh --live` reads the unlocked vaults and rewrites `/etc/app-listener`, which
only the running daemon's own binary may, so run it from a terminal. After a daemon crash the guards
still up refuse this window too: Stop protecting folders then says to run `install catalog delete`
[from a terminal](troubleshooting.md#the-daemon-crashes-at-every-start). The install
wizard is also disabled once an installation has completed (`/etc/app-listener/install-complete`,
see [installation](installation.md#the-install-wizard)): uninstall first to run it again. No action
here stops the daemon for you.

The wizard needs the installed binary to be identical to the staged build, as the terminal
wizard needs it to be the one running: if they differ, update it first (the Update workspace, or
`install binary` from a terminal). The GUI has no binary-only action. Once the wizard
completes, it installs the staged desktop build at `/usr/local/sbin/app-listener-gui`, replacing
any one there (when the option above is checked); a canceled or failed wizard installs none.

Starting an action switches to its run view: the steps reached so far, a progress bar for long
copies (migration, backups, the download), and the log. A canceled prompt stops the run where it
is; steps already completed stay applied, as in the terminal. Closing the window during a run asks
first. While a folder is being encrypted or decrypted the question says what quitting leaves: a
partial `<folder>.app_listener.decrypt` copy (delete it before running the uninstaller again) and the
folder's key still loaded, or the original at `<folder>.app_listener.backup` (Restore backups puts it
back).

No action starts while a guard runs in this window (a Files target or the network guard): the
installer moves and encrypts protected folders, restarts the daemon and downloads from GitHub,
and none of those guards admit it. Turn them off first.

### Uninstall

The **Uninstall** card at the bottom of the page runs `uninstall` with every prompt as a dialog, on
the same run view (and under the same rules) as the actions above:

| Option | CLI equivalent |
|---|---|
| Keep the desktop build (app-listener-gui), off by default | `--keep-gui` |
| Also delete the fscrypt master key, off by default | `--delete-key` |
| Also delete the forensics data, off by default (left off, it is asked at the end) | `--forensics-too` |

Like the terminal, it is refused while the daemon runs (under systemd or not): the button is
disabled until you stop it on the [Daemon](#daemon) page (or `sudo systemctl stop
app-listener-daemon`), which locks its folders again. Uninstall never stops the daemon itself. **Uninstall** first shows a summary to confirm,
then each encrypted folder is asked about (decrypt permanently, or keep encrypted; the plaintext
copy is swapped in before the encrypted original is deleted), and the per-user ssh-agent setup, the
forensics data, the backup cleanup and the `.app_listener.ciphertext` leftovers ask as in the terminal. The facultatives
(ssh-agent unit, Bun redirect, Claude Code's managed settings, the browsers' `file://` block) and the
daemon's state files go with the install, as in the terminal. Removing the desktop build
deletes `/usr/local/sbin/app-listener-gui`; the open window keeps running until you close it.

The **Remove facultatives** card below it runs `uninstall facultatives`: it lists the optional
setup the installer added and removes only the ones you pick. It works with the daemon
running (see [facultatives](installation.md#facultatives)).

## Daemon

The Daemon page, under Install in the sidebar, starts and stops the installed unit
(`app-listener-daemon`) through systemd. It shows whether the unit is installed, its state
(systemd's `ActiveState` and `SubState`, re-read every two seconds while the page is open) and
whether it starts at boot. The page never enables or disables the unit: the installer enables it.

**Start** starts the unit and returns once the daemon is ready: every guard attached
before any encrypted folder is unlocked. **Stop** asks first, naming any
[service that stops with the daemon](daemon.md#services-that-live-in-a-vault), then stops the unit (the guards
stay attached until every folder is locked again), then checks that every encrypted folder of the
installed config is locked, as the installer does. Both switch to a run view: the progress bar
follows the unit's `SubState` (it never advances on time alone), and the log shows the unit's
journal while the operation runs.

Both buttons are disabled, saying why, while the unit is not installed, a daemon runs outside
systemd, the unit is already starting or stopping, an installer or updater run is in progress, an
edit-protected session is open, or a guard runs in this window (the daemon's unlock and lockdown
aren't admitted by it). Only the one that applies to the current state is enabled. Once it
finishes, the Install and Protected pages re-read the daemon, so the actions that need it running
(or stopped) are enabled or disabled again:

| Needs the daemon | Actions |
|---|---|
| running | Protected: live edits, Temporary access, Daemon configuration, Record access. Install: a live catalog refresh. |
| stopped | Install: Protect new catalog folders, Stop protecting folders, Restore backups, Uninstall; Protected: offline edits. |

In the terminal the same actions refuse with an error naming the state they need.

### Logs

The **Logs** tab (next to **Control**) is `daemon logs -f`: the newest 5000 lines of the unit's
journal, then every new one, one row each with its time, level and message (denials in bold red).
It starts reading the first time the tab is opened and keeps the newest 5000 lines.

| Control | CLI equivalent |
|---|---|
| Filter field (Ctrl+F) | `--grep TEXT` (case ignored; the level matches too) |
| Blocked only | `--blocked` |
| Pause / Resume | none: new lines are still kept while paused, and shown on Resume |
| Copy | the shown lines, as `daemon logs` prints them, to the clipboard |
| Export | the shown lines as a Text (`.log`), CSV or JSON file in a folder you pick, owned by you |
| Clear | `daemon logs clear` |

Selecting a row shows the whole line under the table, with **Copy line**. **Clear** needs root and
asks first: journald can't delete one service's lines, so it deletes the whole system journal
(`journalctl --rotate`, then `--vacuum-time=1s`), every service's logs included, along with the
daemon's records of what it denied. It can't be undone. The tab then reads the journal again from
empty.
