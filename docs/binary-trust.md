# Binary trust

A whitelist entry is only as good as the file it names. If anyone can rewrite a whitelisted
binary, or feed it code at launch, the whitelist protects nothing. This page covers how the daemon
keeps whitelisted binaries trustworthy: across updates, across restarts, and at exec time.

## Binary replacement

Binaries get replaced all the time (package upgrades, self-updating apps). The rules:

- A whitelisted binary at a **user-writable path** may be modified only by a binary of a resource
  that whitelists it, never by a shell, interpreter, `git`, `cp`, ...
- A **new inode at a whitelisted path** is re-admitted with no reload when either:
  - one of those updaters created it, or
  - it is a root-owned file in a root-owned directory, on a filesystem mounted without `nosuid`
    (a package upgrade).
- Anything else stays denied (`not re-admitted`), at the next reload or start too, until you
  confirm it with [`trust`](#trust).
- A new root-owned match of the catalog's absolute patterns (`/opt/*/jbr/bin/java`) is admitted
  the same way.
- A binary that was **missing when the daemon started or reloaded** (its directory was moved, a disk
  was not mounted, it lies in a locked vault) stays denied when it is back until its files are protected
  from other writers and its launch rules are loaded. That takes no reload, a few seconds after the first
  denial and at most 30. A process started from it before is refused every protected file until you
  restart it. In a container with its own process namespace, the binary waits until no such process runs.

A process started before its binary was replaced keeps its access, through a reload too, without
a gap: the reload's new guard holds the old binary's entry before it takes over the directory.
Re-running the replaced image afterwards (an fd held across the update, `/proc/<pid>/exe`) does
not, and neither does a file that later reuses the old inode number.

Every resource whitelisting the path judges the new inode, even one whose app hasn't run since. A
self-updating app such as Steam restarts as soon as it has written its update, which frees the old
binary the update was recorded against; before forgetting a freed binary, the daemon re-syncs
every guard, so none of them is left judging the update after its updater is gone. A freed binary
is also kept for at least one 30 second prune cycle, and while a catalog refresh is pending or
running (up to 5 minutes), so an app that deletes its old version right after writing the new one
(Discord) still has its update judged against the updater that wrote it.

A program somebody else holds open for writing when the daemon starts protecting it is blocked until
they close it, and admitted again within 10 seconds if its content is what was approved (`is held open
for writing by another process` in the journal). Otherwise it stays blocked, like any program
[rewritten in place](guard.md#replaced-binaries).

## Binary ledger

Nothing guards a whitelisted path while the daemon is stopped (apart from the runtime sections a
clean stop leaves guarded), booting or being reinstalled. So
every start and reload checks each whitelisted binary against the content hash recorded for its
line in `/etc/app-listener/binaries.db` (for a symlink line, the link path).

A binary is admitted when:

- only root could have placed it (root-owned file and directories, outside every user home, on a
  mount without `nosuid`), or
- its hash matches the ledger, or
- its resource's updater created it while the daemon ran (recorded automatically, as are live
  replacements). A new version directory counts too when the old version is already gone by the
  time the refresh adds the new one: the updater is judged by the resource, not by a path.

Anything else, for example a binary changed while the daemon was not running in a home or a
user-owned directory, or a new catalog match planted meanwhile, is refused:

```
DAEMON binary-unconfirmed resource=... path=... reason=new|changed sha256=...
```

A refused binary gets no access, and no updater or reserved-name writer rights either.

The first start after upgrading from a version without the ledger records what it finds once
(with a warning). Lines the install wizard just added are recorded at the next start. The ledger
is self-guarded with the rest of `/etc/app-listener` and removed by `uninstall`.

### Hash cache

To spare reading every binary at each start (gigabytes for Steam or Electron apps), the ledger
also remembers each binary's hash under its file identity: device, inode, size, modification,
change and birth times, and filesystem id. A start whose binary still shows exactly that identity
reuses the hash instead of reading the file; the ledger check above still decides admission. Any
change to the content moves the change time, which no user can set back, so a changed binary is
always read again.

Only files on ext4, xfs, btrfs or f2fs, on a mount without `nosuid`, are cached: FUSE, network
and overlay filesystems, and images a user mounted, report whatever timestamps their author
chose. Before a hash is cached the file is flushed to disk, so a process writing it through a
shared memory mapping can't change it later without moving its change time. A file changed less
than a second before it is read is never cached. Rows unused by a start are dropped. The ready
line in the journal says how many hashes came from the cache.

## trust

```bash
sudo app-listener trust list                      # only list the refused binaries
sudo app-listener trust                           # review and confirm one by one
sudo app-listener trust add /opt/myapp/bin/myapp  # confirm a hand-added line
```

Lists the binaries the daemon refused (line, resolved path, resource, sha256, owner, mtime) and
asks you to confirm each. An app maintainer script the daemon refused to run (Steam's `steam.sh`,
see [App maintainers](daemon.md#app-maintainers-steam-runtime-updates)) is listed and confirmed the
same way.

| Command or flag | Description |
|---|---|
| `trust list` | Only list the refused binaries |
| `trust add PATH...` | Confirm these lines as they are now (a line added to `daemon.conf` by hand) |
| `-y, --yes` | `trust` and `trust add`: confirm every binary without asking |
| `--no-reload` | `trust` and `trust add`: don't reload a running daemon afterwards |

Only the exact content that was refused is confirmed: a file that changed again is skipped and
judged afresh.

The desktop window's Trust page does the same (see [gui.md](gui.md#trust)).

## Launch scan

Identity is the executable, so `ELECTRON_RUN_AS_NODE=1 code -e ...` or
`NODE_OPTIONS=--require=/tmp/x.js discord` is the whitelisted binary running **its caller's** code.
For whitelisted Node/Electron, Chromium, JVM and Bun runtimes (detected from the binary's own
strings, the name `java`, or `JNI_CreateJavaVM` for a launcher that loads the JVM into its own
process, such as JetBrains' `bin/idea`), the daemon judges the new process's environment and arguments at
exec, before any of its code runs. Bun covers `bun build --compile` apps such as opencode and the
native `claude`.

A launch is **risky** when it has any of:

- environment: `ELECTRON_RUN_AS_NODE`, `NODE_PATH`, `NODE_REPL_EXTERNAL_MODULE`, `PKG_EXECPATH`
  (a Node app built with pkg, like the Bitwarden CLI, runs as plain `node` with it), or
  `NODE_OPTIONS` / `JAVA_TOOL_OPTIONS` / `_JAVA_OPTIONS` / `JDK_JAVA_OPTIONS` holding anything but
  a short allowlist of harmless options (heap size, warnings, TLS/CA settings, font and UI
  scaling);
- Bun environment: `BUN_BE_BUN` (a compiled app becomes the `bun` CLI), `BUN_OPTIONS`
  (`--preload`), `BUN_INSPECT*`, `BUN_RUNTIME_TRANSPILER_CACHE_PATH`;
- JetBrains launcher environment: `<PRODUCT>_VM_OPTIONS`, `<PRODUCT>_JDK`, `<PRODUCT>_PROPERTIES`
  (`IDEA`, `PYCHARM`, `WEBSTORM`, `CLION`, `GOLAND`, `WEBIDE`, `PHPSTORM`, `RIDER`, `DATAGRIP`,
  `RUSTROVER`, `RUBYMINE`, `DATASPELL`, `STUDIO`);
- code-loading flags: `--inspect*`, `--eval`, `--print`, `--require`, `--import`, `--loader`,
  `--env-file*`, `--remote-debugging-*`, `--load-extension`, `--disable-extensions-except`,
  `--load-apps` (whatever `--disable-features` re-enables in branded Chrome);
- TLS and proxy flags: `--ignore-certificate-errors*`, `--proxy-server`, `--proxy-pac-url` (the
  app would send its cookies and tokens to a server its caller chose);
- output and log flags: `--headless`, `--dump-dom`, `--screenshot`, `--print-to-pdf` (a headless
  browser prints or renders any `file://` it can read, its own profile included), `--log-net-log`,
  `--net-log-capture-mode`, `--ssl-key-log-file` and the `SSLKEYLOGFILE` environment variable
  (cookies and TLS keys written to a file of the caller's choosing), `--pack-extension` (a `.crx` of
  the directory it names, written beside it);
- file access flags: `--allow-file-access-from-files`, `--disable-web-security` (a `file://` page
  reads any other file the browser can read and sends it out, with or without a window);
- for Node/Electron and Chromium, an argument starting with whitespace: Chromium trims it off and
  reads what follows as a switch. Whitespace after a switch name ends it, as Chromium trims that
  too: `'--headless '` matches `--headless`;
- child-process launchers: `--renderer-cmd-prefix`, `--utility-cmd-prefix`,
  `--zygote-cmd-prefix`, `--gpu-launcher`, `--browser-subprocess-path`;
- VS Code extension flags: `--extensions-dir`, `--extensionDevelopmentPath`,
  `--extensionTestsPath`, `--install-extension`.

Flags are matched also with Chromium's single dash and with Node's `_` for `-`. `--user-data-dir`
is not judged: Electron apps pass it, with their own profile, to the processes they start.

A risky launch still runs, but the process (and its forks; an exec is judged afresh):

- never reads a protected file nor changes an app's read-only code dir
  (`TRUST DENIED  op=LAUNCH comm=... path=...`);
- loses the binary's updater and writer rights: it can't replace the app's binaries or create a
  reserved name (a new version's binary, `settings.json`), and nothing it creates is admitted as
  updater-made (`op=PLANT` / `op=WRITEBLOCK`);
- gets nothing else below a whitelist-mode tree either: no `stat`, directory listing or xattr;
- can't attach to or read the memory of a process that may hold protected content, not even a clean one of
  the same program (`DAEMON DENIED  op=PTRACE ... caller=LAUNCH`). Its own crash reporter is refused too.

Fix: start the app without that variable or flag. A process that mapped untrusted code before its
binary was whitelisted is refused the same way (`op=PRELOADED`), and so is one started before a
[catalog update](catalog.md#updating-the-catalog) gave its binary access.

A launch counts as risky until it has been judged. When many programs start at once, the kernel can
skip the check of one of them (seen since Linux 7.0). That process is refused the same way
(`TRUST DENIED  op=UNJUDGED`), and starting the program again fixes it.

A Bun app compiled with the default `bun build --compile` (and the `bun` CLI itself) also runs the
`preload` of a `bunfig.toml` in the directory it starts in. The daemon reads each Bun binary's
embedded flags; one that loads `bunfig.toml` never reads a secret (`TRUST DENIED  op=BUNFIG`),
wherever it starts: the file it loads may be a symlink or a bind mount under that name, which no
name check can tell. The daemon names such a binary when it loads the configuration. Build it with
`--no-compile-autoload-bunfig`. `opencode` and the native `claude` don't load it. A binary whose
flags can't be read counts as loading it. Libraries from a `lib_dir` of the
updater that created the binary don't count: a self-updating app such as Steam starts its new binary
before the daemon admits it, and everything that process runs is code its updater chose. That new
binary's launch is judged at exec too, before the daemon knows what runtime it is: by every
runtime's rules above (so a flag only another runtime treats as risky marks it too), except the
generic Electron app rule below, and by the launch rules of the program that created it.

A process that ran a replaced binary before the daemon admitted the new file is refused the secrets until
it is started again, if its launch could not be judged that way: a package manager's new file, started by a
user before the daemon saw it. Processes of root pass, so a service its package restarts keeps working. The
same goes for a process another program attached to, or whose memory it opened, before the admission.

Generic Electron binaries that run an app named on the command line are covered by
[`[electron_apps]`](config-reference.md#electron_apps).

### Browser profiles

A browser runs whatever its profile tells it to: a `user.js` can turn off Firefox's `file://`
isolation, and a Chromium profile can carry an extension. A page on a profile its caller made then
reads any file the whitelisted browser may, its real profile included. No flag is needed:
`HOME=/tmp/x firefox` finds a planted `.mozilla/firefox` by itself.

So the catalog gives each browser its **profile anchors**, the files it locks or reads first in the
profile it runs on:

| Browser | Anchors |
|---|---|
| Firefox | `prefs.js`, `user.js`, `extensions.json` |
| Chrome, Chromium, Brave | `SingletonLock`, `Local State`, `Preferences`, `Secure Preferences` |

A whitelisted browser that creates or opens one outside every guarded tree (`--profile`,
`--user-data-dir`, `-P` with a profile elsewhere, another `HOME` or `XDG_CONFIG_HOME`) is marked
for life, its forks and the programs it execs included (Firefox execs the fork server that starts
its content processes): `trust guard: PROFILE comm=... anchor=<path>` in the log, then
`op=PROFILE` for every guarded file it asks for. A profile planted in another guarded tree is
refused to the browser by that tree's guard. The anchors are applied by basename (`firefox`,
`firefox-bin`, `chrome`, `chromium`, `brave`) to every whitelisted binary of that name, also in
hand-written sections. They need the whole profile guarded: a section that watches only some of a
profile's subdirectories leaves `Local State` outside, and the browser is marked on its own
profile. Firefox's lock files are no anchors: it locks `$TMPDIR/firefox` the same way at every start.

Fix: run test and automation profiles without the real profile's secrets, which is what the mark
does. A browser that started before the daemon is not marked.

## Launch rules

Some whitelisted CLIs print or spend their secret when asked. The launch scan also judges any
whitelisted binary with launch rules, and a match marks the process the same way. Its denials
name the binary, who ran it and the word that matched:
`TRUST DENIED  op=ARGV  comm=... commFullPath=<its exe>  parentFullPath=<who ran it> ... path=<the secret>  word=<the word>`.
From the catalog (each entry's `launch_rules`, see [Catalog](development.md#catalog)), by the whitelisted
file's name, in every section that whitelists a file of that name, and on a new install the daemon
admits live at a name matching a catalog pattern (`/opt/*/bin/idea`):

- `gh`: `auth token`, `auth status` (its `-t` hides in any flag cluster), `auth git-credential`,
  `alias set`, `alias import`, `config get ... oauth_token` (prints a file-stored token) and
  `config set`, and `GH_CONFIG_DIR`, or `HOME` or `XDG_CONFIG_HOME` at anything but a login user's
  own, set: `http_unix_socket` in a config of the caller's makes `gh` send every request, its
  token included, in plain HTTP to the socket it names, whichever storage holds the token.
- `aws`: `configure export-credentials`, `configure get`.
- `pi`: `-e` and `--extension` (it runs the extension in its own process), and
  `PI_CODING_AGENT_DIR` set (an agent directory whose `extensions/` its caller wrote).
- `opencode`: `OPENCODE_CONFIG`, `OPENCODE_CONFIG_DIR` or `OPENCODE_CONFIG_CONTENT` set (a config,
  plugins and provider URLs of its caller's choosing); the commands `debug` (`debug file read` and
  `debug rg search` print files, `debug config` the config), `db` (runs SQL: `VACUUM INTO` copies the
  database), `export` (prints sessions), `serve`, `web` and `acp`, and the flags `--port`,
  `--hostname`, `--mdns` and `--cors`: each server serves any file at `/file/content`, without
  authentication, on port 4096 or, when another instance holds it, on a random port no section can
  guard. opencode matches commands and flags exactly, so each word is refused as written.
- `codex`: run under the name `apply_patch` or `applypatch` (the basename of `argv[0]`), or with
  `--codex-run-as-apply-patch` or `--codex-run-as-fs-helper`: `codex` is also its own patch tool,
  whose `*** Move to:` hunk copies any file it reads, and a file helper that reads on request, both
  under its own inode. The commands `app-server`, `exec-server` and `remote-control` start a server
  whose `fs/readFile` and `fs/copy` serve any file to its client. The TUI and `codex exec` run the app
  server inside their own process, so they keep working; the patch tool Codex starts for its agent
  still edits your files, but not a guarded one. Also `OPENAI_BASE_URL` set (the server it sends its
  key to); `-c` and `--config` are only logged: they override any config key, base URLs included,
  and are too common to refuse.
- `claude`: run under the name `rg`, `ugrep`, `ug` or `bfs` (the basename of `argv[0]`, through
  `exec -a`, a link of that name or `/tmp/rg`, or the `ARGV0` variable). `claude` is also ripgrep,
  ugrep and bfs and runs them under its own inode, so `ARGV0=rg claude -uu . ~/.claude` would print
  the token. Logged as `word=rg`; an `argv[0]` of 255 bytes or more matches too (`word=argv0`), as
  its name lies past what the scan reads. Also `ANTHROPIC_BASE_URL` or `CLAUDE_CODE_ARGS_FROM_ENV`
  set, `--settings` and `--args-from-env`: the server it sends its token to, or settings of the
  caller's choosing.
- `ssh`: `-F`, in any cluster of short options (`-4F/tmp/c`): `ssh` prints every line of a
  config file it can't parse, so `ssh -F ~/.ssh/id_ed25519 -G x` would print the key. Also matched
  in a remote command (`ssh host ls -F`); `-o Include` is refused by `ssh` itself. Also `-E`, the
  same way: `ssh` appends its log to the file it names, its `argv[0]` first on a line, so
  `exec -a 'Include id_ed25519 ' ssh -E ~/.ssh/config x@` would write an Include of the key into
  the config. What `ssh` reads as config no whitelisted binary writes at all (see
  [Catalog](catalog.md)). Also `HOME` set to anything but a login user's own home: `ssh` looks for
  a relative or `~/` Include of `~/.ssh/config` (`Include config.d/*`) below `$HOME`, so
  `HOME=/tmp/x ssh` would read a config of its caller's that includes a key. Also
  `-o UserKnownHostsFile`, in any spelling `ssh` reads (`-4oUserKnownHostsFile=x`, any case, a space
  or `=` before the value, padding, the keyword quoted in whole or in part): with `UpdateHostKeys`,
  `ssh` copies every line of that file, a key included when it is a link to one, to a temp file
  beside the name, then renames the copy over the link. Logged as `word=userknownhostsfile`. And
  `-o IdentityAgent`: with `AddKeysToAgent`, `ssh` hands each key it loads to that agent.
  `SSH_AUTH_SOCK` names that agent too, but it is no tripwire: set to empty or an agent socket in a
  guarded section (the catalog's "SSH agent socket", "GCR SSH agent socket", GnuPG and 1Password
  entries; the daemon allows each one's exact path, up to 63 bytes with the name) `ssh` runs as
  usual, and set to any other path of up to 63 bytes `ssh` still reads its keys, but its dial to
  that path must reach a socket inside a guarded tree, so an agent in `/tmp` or at the top of
  `/run/user/<uid>` gets nothing (`DAEMON DENIED op=CONNECT comm=ssh resource=unguarded-socket`).
  A longer value, or the variable set twice, marks the launch (`word=SSH_AUTH_SOCK`). In those
  sections only an agent program (`ssh-agent`, `gpg-agent`, `gcr-ssh-agent`, `1password`) may read
  what `ssh` sends: a socket unit binding the agent's path for another program gets nothing. `ssh`
  dialing one of those paths must reach a socket inside a guarded tree, so a mount over the runtime
  dir can't put a listener there.
- `ssh-keygen`: `-R` or `-H` together with `-f`, in any cluster and either order (`-Hf /tmp/k`).
  Both rewrite the known_hosts file `-f` names and copy every line of it, a key included, to a temp
  file beside that name: a link outside the tree to a key lands the copy there. `ssh-keygen -R host`
  without `-f` rewrites `~/.ssh/known_hosts` in place and still works. Also `-c` and `-p` on their
  own: they load the key, wait on a prompt, then save it to the name they were given (read from
  stdin without `-f`), so a link swapped in the meantime receives the plaintext key.
- `sshd`, `sshd-session`, `sshd-auth`: run by any uid but 0 (logged as `word=uid`): `sshd -t -f`
  prints the config it names line by line, and only root runs the server.
- `gpg`: `--export-secret-keys`, `--export-secret-subkeys`, `--export-secret-ssh-key`, `--enarmor`
  (`--enarmour`) and `--store`, each in every abbreviation gpg accepts (`--export-se` up to the full
  name: gpg runs any unambiguous prefix of a long option). The first three print secret keys,
  the last two wrap any file gpg reads; the secret keys themselves are out of gpg's reach
  ([what they miss](limitations.md#whitelisted-programs-that-disclose-on-request)).
- `firefox` (not a Chromium runtime, so the launch scan doesn't judge it): `--headless`,
  `--screenshot`, `--remote-debugging-port`, `--marionette`, `--start-debugger-server`,
  `--jsdebugger` and `--MOZ_LOG`, each with one or two dashes and, but for `--MOZ_LOG`, in any
  case (Firefox ignores a flag's case: `-HEADLESS` runs headless), and the variables `MOZ_HEADLESS`,
  `MOZ_MARIONETTE`, `MOZ_LOG`, `MOZ_LOG_MODULES`, `NSPR_LOG_MODULES` and `SSLKEYLOGFILE`: the same
  output, remote-control and log routes as Chromium's. Also `--xpcshell` (`firefox -xpcshell -e
  '<js>'` runs a script with chrome privileges, which reads any file Firefox can), `--app` and
  `XUL_APP_FILE` (start an application of the caller's in Firefox); `XUL_APP_FILE` set empty, as
  Firefox sets it for its own child processes, passes.
- No crash reporter is whitelisted on a secret tree: Chromium's `chrome_crashpad_handler` (Chrome,
  Chromium, Brave and every Electron app) copies the file `--attachment` names into its
  `--database` when it dumps a process that lets it, and Firefox's `crashreporter` uploads whatever
  it is given as a dump. A refresh drops the `chrome_crashpad_handler`, `crashhelper` and
  `crashreporter` lines an older catalog added, or that you wrote, in any directory. One exception:
  Discord, VS Code (and Insiders, VSCodium), Antigravity (and its IDE), Brave, Chrome and Chromium
  abort at start when their handler can't open its own database, so the catalog whitelists each
  app's handler on that directory alone (`~/.config/discord/Crashpad`, `~/.config/Code/Crashpad`,
  `~/.config/BraveSoftware/Brave-Browser/Crash Reports`, ...; a
  [`scoped_binary`](config-reference.md#scoped_binary) line), never on the rest of the profile.
  Nor can the handler attach (ptrace, `process_vm_readv`) to an app process that holds what it read
  from the profile: a minidump would write that memory wherever `--database` points. A crash of
  such a process leaves an empty report.
  `chrome_crashpad_handler` is refused `--attachment`, `--trace-parent-with-exception` and
  `--monitor-self-argument`, in every abbreviation (`--at`, `--t`, `--monitor-self-ar`). Discord
  passes none of them. It does pass `--url` and `--database`, so any caller can point the handler
  at a database of its own whose folders lead into `Crashpad` (a relative symlink), with uploads
  on. So the guard confines `chrome_crashpad_handler` itself, by inode: it gets no network (no
  `connect` or send on any socket but a unix one, logged as `op=CONNECT` with
  `resource=network`), and it can't move or hardlink a guarded file to a place outside every
  guarded tree. Whatever database it is given, nothing it reads in `Crashpad` leaves it. The daemon
  holds a confined handler open while it runs; a stop lets go of one inside a vault before
  locking it (Discord's), keeping it confined.
- JetBrains launchers (`idea`, `pycharm`, ..., Android Studio's `studio`): `installPlugins` and
  `installFrontendPlugins` (a plugin from any repository, which then runs in the IDE), `ideScript`
  (runs script files in the IDE), `mcpServer` (serves a project's files to MCP clients, headless),
  `inspect`, `qodana` and `duplocate` (analyze a project of the caller's choosing into reports that
  quote what they flag), `dump-shared-index` (writes out a project's index), and the remote
  development hosts `remoteDevHost`, `serverMode`, `splitMode`, `rdserver-headless`, `cwmHost` and
  `cwmHostNoLobby` (they serve the IDE, editor included, to whoever holds the join link they print
  to their caller). A running IDE takes
  these from any program over its own socket, which no launch rule sees
  ([Limitations](limitations.md#secrets-served-over-ipc)).
- Apps that load code from a home-relative directory, refused `HOME`, `XDG_CONFIG_HOME` or
  `XDG_DATA_HOME` set to anything but a login user's own (`/home/u`, `/home/u/.config`,
  `/home/u/.local/share`, from `/etc/passwd` when the daemon loads): VS Code, Insiders, VSCodium,
  Cursor and the Antigravity apps (extensions in `~/.vscode`, user data in `~/.config/Code`), also
  refused `VSCODE_EXTENSIONS`, `VSCODE_PORTABLE` and `VSCODE_APPDATA`; the JetBrains launchers (the
  user's vmoptions, which can add a `-javaagent`, and the plugins), also refused `XDG_CACHE_HOME`
  but the user's `~/.cache` (the IDE runs the `plugins/action.script` it finds there at startup); Discord (its modules),
  Insomnia (its plugins) and `gnome-keyring-daemon` (its keyrings: as the
  [Secret Service](config-reference.md#secret_service) provider on a caller's dir, it would keep
  what apps store from then on where the caller reads it; marked, it can't reach the relay). An unset variable passes; a value longer than a launch rule key (63
  bytes with the name) is refused, and the daemon logs it at start.
- `sublime_text` (Sublime Text, also run as `subl`): `--command`, which runs any editor command;
  `open_file`, `select_all` and `copy` leave a file on the clipboard.
- `steam`: `-cef-enable-debugging`, `-devtools-port` and `-opendevtools` (a DevTools port whose
  pages reach the client's APIs) and `-dev` (the UI's JavaScript served from local files). The
  catalog also reserves the marker `.cef-enable-remote-debugging` and `steam_dev.cfg` below
  `~/.local/share/Steam`: only Steam's binaries may create either.
- `wassabee` (Wasabi Wallet, a .NET app): the variables `DOTNET_STARTUP_HOOKS` (an assembly run
  before the app), `DOTNET_ADDITIONAL_DEPS`, `DOTNET_DiagnosticPorts` and `COMPlus_DiagnosticPorts`
  (the runtime connects to a diagnostics socket its caller listens on, which can apply a startup
  hook) and `DOTNET_BUNDLE_EXTRACT_BASE_DIR` (a single-file bundle's assemblies from its caller's
  folder). The code they load runs JIT-compiled, out of the trust guard's sight.
- Every whitelisted binary (built into the daemon, not the catalog): `SSL_CERT_FILE` or `SSL_CERT_DIR` (Go, OpenSSL, GnuTLS) or
  `NODE_EXTRA_CA_CERTS` (Node, Bun) set, which would make its TLS stack trust a certificate its
  caller chose and send its token to that server, and `NODE_TLS_REJECT_UNAUTHORIZED`, which can turn
  verification off, at anything but exactly `1` (verification on, Node's default, which the
  [Claude Code managed settings](installation.md#claude-code-managed-settings) set for every command
  `claude` runs). A CA value that is exactly a distribution's system bundle passes (`/etc/ssl/certs/ca-certificates.crt`,
  `/etc/pki/tls/certs/ca-bundle.crt`, `/etc/ssl/ca-bundle.pem`, `/etc/ssl/cert.pem`,
  `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`,
  `/etc/ca-certificates/extracted/tls-ca-bundle.pem`; directories `/etc/ssl/certs`,
  `/etc/pki/tls/certs`), as does one you add with [`allow_env`](config-reference.md#allow_env), when only root decides what the path
  holds. For `NODE_EXTRA_CA_CERTS` only the first four bundles fit the rule's 63-byte key.
  A match logs the variable's name only, never its value.
- Every whitelisted binary, run where its caller decides what root's files are. Any user may make a
  user namespace and be root in it, so without the rule `unshare -U -r -m` with a file system of
  their own mounted over `/etc/ssh` would have `ssh` read their configuration, and print the key it
  includes. Two cases, matched whatever the arguments: a mount namespace made inside a user
  namespace (`word=mount-namespace`; `unshare -m` with `-U`, `bwrap`, a rootless container, a
  `systemd --user` unit with `PrivateTmp=` or `ProtectSystem=`), and, in a user namespace, a root
  directory other than the host's (`word=chroot`). A process already in such a mount namespace when
  the daemon starts is refused at its first guarded file. A user namespace alone passes (a browser
  makes one for its sandboxed processes), and so does a mount namespace root made (a system
  service's `PrivateTmp=`, `snap`). The Steam client and its helpers are exempt from the first
  case, by file name: they run in a container Steam builds itself.
- Every whitelisted binary, started under a seccomp filter that can answer its system calls in the
  kernel's place (`word=seccomp-filter`). A filter survives the exec, so its author could hand `ssh`
  another file when it opens its configuration. Refused: a filter with a listener
  (`SECCOMP_RET_USER_NOTIF`), one that makes a call succeed without running it
  (`SECCOMP_RET_ERRNO` with errno 0, as `systemd-nspawn --suppress-sync=` installs), and one whose
  verdict is computed (`BPF_RET|BPF_A`). Filters that only fail or kill calls (Docker, Flatpak,
  `SystemCallFilter=`) pass, and so do those a program installs on itself.

A rule's words match in order anywhere in the arguments, with anything between them, so a flag's
value can't split them (`gh auth --hostname x token`). Add your own with
[`[launch_rules]`](config-reference.md#launch_rules).

The rules are a tripwire. Except for `ssh`'s and `ssh-keygen`'s, they don't see combined short flags (`-th`), aliases, a script that
feeds the CLI its arguments another way, or a token the CLI reads from the keyring rather than a
guarded file: with keyring storage, `gh auth token` still prints it.

## The dynamic loader

`/lib64/ld-linux-x86-64.so.2 <program>` (any `ld-*.so*`, or a copy with its `DT_SONAME`) runs
`<program>` with the loader as its executable, so a whitelisted loader admits every program run
through it. `install`, `edit-protected config` and `config record` refuse a new loader line; `config record` lists a
program run that way as not whitelistable. Whitelist the program itself.

## Multicall binaries

uutils coreutils (Ubuntu 25.10+ and 26.04) is one file behind every applet name. app-listener
tells its applets apart: the kernel attests at exec which applet runs (the exec'd basename and
`argv[0]` must both name it), so whitelisting `/usr/bin/head` admits `head` only, never `cat` or
`dd`. Whitelist an applet by its own link (`/usr/bin/<applet>` or
`/usr/lib/cargo/bin/coreutils/<applet>`), not a symlink of another name.

Refused, because their applets can't be told apart:

- **BusyBox and toybox**, which run applets without an exec;
- any other binary that calls itself multi-call (a future uutils diffutils or findutils) until it
  is vetted;
- **GNU coreutils built as one binary** (Fedora's `coreutils-single`, whose applets are
  `#!/usr/bin/coreutils --coreutils-prog-shebang=...` scripts);
- a uutils path that isn't an applet's own name;
- a uutils build with no root-placed `coreutils` link beside it, in `/usr/bin` or in `/bin` (a
  copy, say): Ubuntu's uutils only lists its applets when run under that name.

Where they are refused: `guard -w/-b`, `network guard -w/-b` and `edit-protected forward` reject
them; the installer and `edit-protected config` refuse a new such line; the catalog never
writes one; and the daemon drops one already in `daemon.conf` (CRITICAL in the log) while keeping
everything else enforced.

Use a dedicated binary instead: on Ubuntu the GNU `gnu*` tools or `coreutils-from-gnu`; on Fedora
`dnf swap coreutils-single coreutils`.

`network monitor` watches an applet the same way; a multicall it can't tell apart is watched by
its file, with a warning.

Whitelisting a single binary with several hard links logs a warning: all its names share one
identity. That is fine for one program under several names (`perl`, `e2fsck`), but not for a
multicall the classifier doesn't recognize. The warning needs another name for it in the same
directory, where a multicall's applet links sit; links only in other directories (Steam's
pressure-vessel hard-links its tools into each container it builds) are logged at debug level.

**Processes started before the guard.** The applet is attested at exec, so a multicall process
already running when a guard starts (or the daemon restarts; a `systemctl reload` keeps them) has
no attested applet. A whitelist denies it and a blacklist blocks it until it execs again, and
`network monitor` doesn't report it. Restart long-running applet processes (a `tail -f`, a `sleep`
loop) after starting the guard.
