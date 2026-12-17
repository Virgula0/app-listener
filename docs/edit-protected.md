# edit-protected

Once a directory is protected, your shell and your editor can't open it either. `edit-protected`
is the supported way to change a protected file, to give another program temporary access, or to
change the daemon's own config.

```bash
sudo app-listener edit-protected                     # live if the daemon runs, else offline
sudo app-listener edit-protected forward -w <bin>    # temporary access for another binary
sudo app-listener edit-protected config              # edit the running daemon.conf; saving reloads it
sudo app-listener edit-protected config record PATH  # learn who uses PATH, then guard it
sudo app-listener edit-protected put FILE -r DIR     # write one file, no editor (scripts)
sudo app-listener edit-protected password            # change the password
```

| Command | Flags | Mode |
|---|---|---|
| `edit-protected` | `-r, --resource DIR` (skip the picker), `--idle-timeout` (default `30m`) | live or offline |
| `edit-protected forward` | `-w BIN` or `-b BIN` (repeatable, one of them required), `-e EVENTS`, `-r, --resource DIR` (repeatable), `-y, --yes`, `--idle-timeout` | live |
| `edit-protected config` | `--from FILE` (replace without the editor) | live |
| `edit-protected config record PATH...` | | live |
| `edit-protected put FILE` | `-r, --resource DIR` (required), `--from FILE` (default: stdin), `--idle-timeout` | live |
| `edit-protected password` | | either |

The live-only commands fail with the daemon stopped (or without a password configured): there is
no control socket to talk to.

It opens the directory in a two-pane editor, the file tree on the left. `Ctrl+S` saves
atomically. Binaries, symlinks and files over 2 MiB are refused.

`Alt+←` and `Alt+→` move between the tree and the editor; the focused pane's title is
underlined. The open file stays in the editor while you browse the tree, and `Esc` closes it.
`Ctrl+B` hides the tree and shows it again (`Alt+←` shows it too). Opening another file over unsaved changes asks first.
A click selects a tree row and a second click opens it; a click in the editor places the cursor.
In the tree, `m` changes the selected entry's mode and `c` its owner (a login user). The mode
prompt starts with the current mode (setuid, setgid and sticky included): typing replaces it, and
an invalid mode keeps the prompt open with the error. The kernel clears setuid and setgid on every chown. A
chown to the entry's current owner puts them back, so a chmod done before it is kept. A chown to
another user leaves them cleared and says so: a file one user wrote must not run as another. Chmod
again after the chown if you mean it.

The desktop window's Protected workspace offers the same actions; see [gui.md](gui.md#protected).
It drives this binary through `edit-protected --backend`, a flag that speaks JSON lines on
stdin/stdout. That mode is the window's channel, not for direct use: it refuses a terminal and any
other flag, and asks the daemon for nothing the commands above can't. The window's Trust page
drives it too, for `trust` ([gui.md](gui.md#trust)).

## Offline and live mode

The mode is chosen automatically.

- **Offline**: when the daemon is stopped. Re-scans the catalog, unlocks one vault with the master
  key, lets you edit, and locks it again on exit. A vault never stays open.
- **Live**: when the daemon is running with the edit-protected password chosen during
  `sudo app-listener install`. Nothing is stopped and the fscrypt vaults are never touched:
  1. you enter the password, **first**;
  2. only then does the daemon return the list of guarded directories to pick from;
  3. it briefly grants write access to the one you pick;
  4. you edit, and the grant is dropped.

An unauthenticated caller learns **nothing** about which directories are protected. Grants are
one at a time and are revoked on disconnect, on a SIGHUP reload, or after `--idle-timeout`
(default `30m`, up to `24h`; e.g. `10m`, `45s`) without activity. Every editor keypress resets
that timer. 5 wrong passwords lock every password check for a minute (see below).

### The password and the control socket

The password is **separate from the fscrypt master key**: it only authenticates `edit-protected`.
The installer requires one. Its PBKDF2 hash is stored in the `edit_auth` table of
`/etc/app-listener/binaries.db` (`0600` root). The running daemon seals that database and its
journal like `fscrypt.key`: only the app-listener binary can read or write them. An
`edit-auth.hash` file left by an older release is imported on the daemon's next start (only when
the database has no password yet) and removed. It is removed even when it can't be imported (a
malformed record, an unreadable database), since nothing seals it: the daemon then logs a
CRITICAL error, and with no password left you set one with the daemon stopped
(`edit-protected password`).

With a password configured, the daemon opens `/run/app-listener-daemon.control` (`0600`). It
accepts only root peers whose executable is the app-listener binary itself.

`edit-protected password` changes the password; it can't be removed. It asks the current password first:
with the daemon running, the daemon checks it (`AUTH`) and stores the new one itself; with the
daemon stopped, it is checked locally. Every check, the daemon's and the local one, draws on the
same budget kept in the database: 5 wrong passwords lock all of them for a minute, and restarting
the daemon doesn't reset it. A forgotten password is replaced by reinstalling: `uninstall` keeping
the folders encrypted and the master key, then `install` (the wizard refuses while a completed
installation is recorded). An install older than the mandatory password has none: `edit-protected password`
sets the first one with the daemon stopped (it refuses while the daemon runs).

### Non-interactive writes

```bash
echo "new contents" | sudo APP_LISTENER_EDIT_PASSWORD=... \
  app-listener edit-protected put config --resource /home/alice/.ssh
```

`put FILE` writes `FILE` (absolute, or relative to `--resource`) inside `--resource`, from `--from`
or stdin, authenticating with `$APP_LISTENER_EDIT_PASSWORD`. `--resource` is required: the
guarded directories are disclosed only after authentication, so the command can't work it out.

## Temporary access for other programs: `forward`

Live mode only. Opens no editor: it gives *other* binaries temporary access to the guarded
directories you pick, with `guard`'s `-w`/`-b`/`-e` syntax.

```bash
# let graphify (a uv-managed python script) create its skill under a guarded ~/.claude
sudo app-listener edit-protected forward \
  -w ~/.local/share/uv/python/cpython-3.12.14-linux-x86_64-gnu/bin/python3.12 \
  -e OPEN,READ,STAT,MKDIR,WRITE
```

- `-w` admits binaries the resource doesn't whitelist; `-b` denies whitelisted ones; `-e` limits
  the rule to those events (default: all). `-w` and `-b` are mutually exclusive.
- The password is asked first, then a multi-select picks the directories (or pass `--resource`
  once per directory).
- While the grant is active, the terminal shows the granted binaries' accesses to those
  directories, allowed and denied, in the same view as `guard`. Without a terminal they're printed
  as `GUARD|` lines.
- The access lasts until you quit (`q` or `Ctrl+C`). It is also revoked when the client dies, on
  a daemon reload, when a granted binary's content changes on disk, or after `--idle-timeout`
  with neither a granted binary touching the directories nor a keypress.

Before admitting a binary, know that:

- A `-w` grant covers **every user** running that binary, like a `daemon.conf` whitelist line.
- Admitting an **interpreter** (python, node, bash) admits every script it runs. A script's
  process is its interpreter, so the script itself is not what the guard sees.
- A granted **Node/Electron, Chromium, JVM or Bun runtime** is judged at launch like a whitelisted
  one ([launch scan](binary-trust.md#launch-scan)): started with env or flags that load its caller's
  code (`ELECTRON_RUN_AS_NODE`, `NODE_OPTIONS=--require`, `--inspect`, `--remote-debugging-port`,
  `JAVA_TOOL_OPTIONS=-javaagent`, `BUN_BE_BUN`, ...), it is refused the directories (`TRUST DENIED op=LAUNCH`). This covers an app that embeds a
  runtime (VS Code, Discord); it doesn't cover `node script.js` or a JVM given a class path, which
  run the script they're given.
- A binary that isn't root-placed (anything under a home directory) can be rewritten in place by
  its owner. You're asked to confirm it (`--yes` skips the question and is required without a
  terminal), and the daemon revokes the grant if its content changes.
- Revocation re-checks already-open files on their next read or write, but memory a process
  already mapped stays mapped.
- Identity is the binary's inode, resolved by the daemon. `-w` leaves a binary already
  whitelisted on a resource untouched, and `-b` leaves one that isn't untouched. The daemon's own
  binary, inspectors and tamper-demoted binaries are refused.
- If the daemon is killed mid-grant, its pinned guards keep enforcing *with* the temporary
  allows. `daemon lockdown` (`ExecStopPost`) and the next start strip them using
  `/etc/app-listener/temp-grants.json`, which is written before any allow.

## Editing the daemon config

```bash
sudo app-listener edit-protected config
sudo APP_LISTENER_EDIT_PASSWORD=... app-listener edit-protected config --from new.conf
```

Live mode only, same password. Opens the running daemon's `daemon.conf` in the editor. `Ctrl+S`
shows the diff and asks for confirmation; then the daemon writes the file and reloads, exactly
like `systemctl reload`.

- If the reload fails (no `[watch]` section, more guard slots needed than are free, ...), the
  daemon keeps running the previous configuration, puts the previous `daemon.conf` back and tells
  you why. Edit again or discard.
- If the file changed while you were editing, nothing is overwritten.
- Refused while a grant session is active.
- Binaries added this way are vetted like any reload: one that isn't root-placed still needs
  [`trust`](binary-trust.md#trust).

### Recording a new path: `config record`

```bash
sudo app-listener edit-protected config record ~/work/secrets ~/.config/tool/token
```

Guarding a new directory or file needs its whitelist: the programs that legitimately use it.
`config record` learns it, like AppArmor's complain mode. Live mode only, same password, and the paths
are checked only after the password is accepted.

1. **Record.** Every access to the paths is recorded (nothing is denied) until you press `Ctrl+C`,
   `q`, `Enter` or `Esc`, or after 2 hours. The screen shows the elapsed time and the latest
   accesses. Use the paths now the way you normally do: run the tools, start the apps.
2. **Review.** Each program that touched the paths is listed with its operations, the paths, the
   users it ran as and its notes. Root-placed programs are preselected; a program you placed
   yourself, a general tool (a shell, an interpreter, `cat`), or a shell prompt or hook that runs
   in whatever directory you are in (`starship`, `direnv`, `zoxide`, `atuin`, `fzf`, ...) is listed
   but not preselected.
   Then the libraries those programs loaded from places the trust guard doesn't already accept;
   none is preselected (each becomes an `allow_lib` line). Then whether to restrict each program
   to the operations it was seen doing, and, per path, whether to encrypt it first.
3. **Apply.** The diff of `daemon.conf` is shown and confirmed; then the paths to encrypt are
   migrated (each is moved to `<path>.app_listener.backup` and copied back encrypted, ending
   locked), the approved programs are recorded, and the daemon writes and reloads the config. If
   any step fails, the encrypted paths are restored from their backups and `daemon.conf` is not
   changed. Last, each backup is offered for deletion: it is a plaintext copy, outside every
   guarded tree.

How the recording stays safe:

- **Anything that touched the paths is listed, malware included.** Approve only programs you ran
  on purpose while recording.
- A program is identified by the inode of its executable, as the kernel reports it, never by its
  name or command line. A program whose file was replaced or deleted while it ran, or that runs
  from a world-writable place (`/tmp`, `/dev/shm`, ...), is listed as not whitelistable, and so is
  the dynamic loader (`ld.so <program>` runs any program as the loader). A uutils multicall is
  keyed per applet.
- A program you placed yourself is recorded in the [binary ledger](binary-trust.md) with the
  content seen while recording, so the reload admits exactly that file. A program the ledger
  already knows keeps its verdict: if its content changed since, it still needs `trust`.
- Refused paths: system trees (`/usr`, `/proc`, `/etc/app-listener`, ...), whole roots such as
  `/home` or a user's whole home, symbolic links, files with more than one hard link, migration
  copies, and anything inside or around a path the daemon already guards or another recorded path
  (recording exactly a guarded path extends it, see below).
- Encryption needs the filesystem prepared (the commands are shown otherwise; the installer can
  run them); a path that can't be encrypted can still be recorded without encryption.

#### Extending a path `daemon.conf` already guards

Recording exactly a guarded path (the path of a `[watch]` section, or a `watch:` path of a group)
extends its section instead of adding one. Before the recording starts you are warned, and shown the
lines the section already whitelists (the terminal asks to confirm; the GUI shows it on the recording
page and again in the review). Then:

- Every existing line stays as written; only the approved programs the section doesn't list yet are
  added, after its last whitelist line. A program already whitelisted for every path it touched is
  listed as such and can't be selected. One whose line restricts its events but that was seen doing
  more gets a note: widen that line with `edit-protected config`.
- The guard keeps running while you record, so a program the section doesn't whitelist is denied
  and seen only up to its first refused operation (usually the open). Restricting it to the events
  it was seen doing would miss what it never got to do: prefer every event for it, or record again
  once it is whitelisted.
- In a `watch:` group the whitelist is shared: a line added for one path reaches the group's other
  paths too, and the warning names them.
- Encryption is not offered for such a path: change its [`need_encryption`](config-reference.md#need_encryption) with `edit-protected config`.
- Selecting nothing new applies nothing. Paths around or inside a guarded path, a `lib_dir`, or a
  group's encryption root are still refused.

## Editor keys

The editors (edit-protected, `edit-protected config`, the installer's config step) and the
diff/changelog viewers open at the first line.

| Key | Action |
|---|---|
| `Ctrl+S` | Save |
| `Tab` / `Shift+Tab` | Indent / dedent by four spaces |
| `PgUp` / `PgDn` | Page |
| `Ctrl+←` / `Ctrl+→` | Jump between words and punctuation, across lines (`Alt+←` / `Alt+→` too, except in edit-protected, where they switch panes) |
| `Shift` + arrows, `Home`, `End` | Select; with `Ctrl+Shift` or `Alt+Shift`, `←`/`→` select by word and `Home`/`End` to the buffer's ends (`Alt+Shift` for terminals that keep `Ctrl+Shift+←`/`→`, like kitty's tab switching) |
| Mouse drag | Select (the wheel scrolls) |
| `Ctrl+A` | Select everything |
| `Ctrl+C` | Copy the selection |
| `Ctrl+X` / `Ctrl+V` | Cut / paste (editors only); typing, `Backspace` or `Delete` replace the selection |
| `Esc` | Drop the selection (when there is one) |
| `Ctrl+F` | Find box: *Search* jumps to the next match, *Search all* marks every match |
| `Ctrl+R` | Find and replace (editors only): *Replace* / *Replace all* |
| `Tab`, `Enter`, `Esc` (in a box) | Move between fields, activate, close |

The editors capture the mouse, so a drag selects text in the editor only, never the tree or the
line numbers. Most terminals still make their own selection with `Shift` held down. Copying puts
the text on your desktop clipboard two ways:

- the OSC 52 escape sequence, through `sudo`, `ssh` and tmux, in terminals that support it (kitty,
  foot, Alacritty, WezTerm, iTerm2, Windows Terminal, ...). tmux passes it on only with
  `set -g set-clipboard on` or `set -g allow-passthrough on`; its default (`external`) drops it.
- the session's clipboard tool (`wl-copy`, else `xclip` or `xsel`), run as the user `sudo` or
  `pkexec` ran the editor for, never as root, when that user's shell names a Wayland socket or X
  display they own. Over `ssh` there is none, so only OSC 52 applies.

`Ctrl+V` pastes what was last copied in the editor; your terminal's paste (usually
`Ctrl+Shift+V`) pastes from the desktop clipboard.

Matching is literal and smart-case: case-sensitive only when the query has an upper-case letter.
Text is syntax-highlighted by file name or `#!` line (Go, Python, C, shell, JSON, YAML, TOML, INI,
Markdown, diffs, ... and `daemon.conf` itself); buffers over 512 KiB, or files with no recognized
language, are not colored.

## Exit audit

Before exiting, both modes check the edited tree against `daemon.conf` and warn (advisory,
acknowledged once) about anything that would sit outside the daemon's protection: a file created
outside every guarded watch path of a grouped vault, a new symlink, a world-readable new secret, a
freshly dropped executable.
