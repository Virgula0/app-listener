# Limitations

app-listener answers one question: *which executable* may touch this file or this socket. Knowing
where that answer stops is part of using it well.

## Whitelisted programs that disclose on request

A whitelisted program that hands out its secret when asked still does. With `/usr/bin/aws`
whitelisted on `~/.aws`, `aws configure export-credentials` prints the access key and secret to
whoever runs it; many apps have a similar export, debug or "show token" command. The guard
authorizes which executable opens the file, not why. Any process that can run the whitelisted
binary with arguments of its choosing gets whatever that binary prints.

[Launch rules](binary-trust.md#launch-rules) refuse the secret to the known disclosure commands
(`gh auth token`, `aws configure export-credentials`, `gpg --export-secret-keys`), but they are a
tripwire: a CLI has more ways to print a secret than any list names.

A whitelisted program run in a mount namespace or `chroot` its caller made in a user namespace is
refused the secret ([launch rules](binary-trust.md#launch-rules)). Not covered: Steam's own
programs, which run in such a container; a process that was already in such a `chroot`, without a
mount namespace of its own, when the daemon started; a binary admitted by
[`edit-protected forward`](edit-protected.md) for the length of its session; and a FUSE file system,
which any user may mount without a user namespace, but only over a directory they own.

Programs that read a configuration file can disclose too: `ssh` and `sshd` print each line of a
config they can't parse, a key included. The catalog's rules refuse `ssh -F` and any `sshd` not run
by root, the routes to a config of the caller's choosing, and `ssh -E`, which appends `ssh`'s log
to a file of the caller's choosing. `~/.ssh/config` and the files it includes are
[`[narrow]`](config-reference.md#narrow-path) sections only `ssh` may read: no whitelisted program
writes them (`ssh-keygen` writes a `-C` comment, newlines kept, to a `.pub` file that can be a link
into the tree). Edit them through `edit-protected`. A `~/.ssh` whose config is a symlink, or
includes a file outside `~/.ssh` (OrbStack, Colima and Lima add such an Include), is not guarded
at all: anyone could write an `Include ~/.ssh/id_ed25519` into that file. `install` says so and
leaves it out; a catalog refresh only warns about a `~/.ssh` already guarded. With `UpdateHostKeys`, `ssh` rewrites the
known_hosts file it was told to use by copying every line to a temp file beside the name: the
catalog refuses `ssh -o UserKnownHostsFile` in every spelling. With `AddKeysToAgent` (which
`install` writes to `~/.ssh/config`), `ssh` hands each key it loads to the agent `SSH_AUTH_SOCK` or
`-o IdentityAgent` names: the catalog refuses `ssh -o IdentityAgent`, and `ssh` reaches the agent
`SSH_AUTH_SOCK` names only when it is a socket inside a guarded tree. `ssh-keygen -R` and `-H` copy the
known_hosts file they rewrite to a temp file beside the name they were given, so a link in `/tmp`
to a key puts a copy of the key in `/tmp`: the catalog refuses them with `-f`. `ssh-keygen -c` and
`-p` save the key they loaded back to its name after a prompt, so a link swapped during the prompt
receives the plaintext key: the catalog refuses both.

Some whitelisted CLIs also process any file they are given, so a rule only stops the one-command
dump, never the copy:

- `gpg`: `gpg -e -r <their key> <file>` or `gpg -c <file>` wraps any file gpg reads (pass needs
  `-e`, so it can't be refused). The catalog keeps the secret keys out of its reach instead: a
  [`[narrow]`](config-reference.md#narrow-path) section lets only `gpg-agent` into
  `~/.gnupg/private-keys-v1.d`, and gpg only writes `openpgp-revocs.d`. What gpg still reads (the
  public keyring, the trust database, the configuration) is what it needs.
- `gh` with its token in `~/.config/gh/hosts.yml` (`--insecure-storage`): `gh gist create <file>`
  and `gh api -F x=@<file>` upload any file `gh` reads. With gnome-keyring, keep the token in the
  keyring instead, where its [secret scope](config-reference.md#secret-name) covers it.

When a tool's whole job is to read the secret it holds, guarding the directory and whitelisting the
tool protects nothing: whoever can run the tool reads the secret through it, and no launch rule
closes that. Such entries are deliberately left out of the catalog rather than offered with a false
sense of protection:

- **`docker`** (`~/.docker`): docker reads `config.json` on every command, so it would disclose the
  registry logins on request. Keep them in the Secret Service keyring (`credsStore` set to a keyring
  helper) and gate that with a [secret scope](config-reference.md#secret-name), or use short-lived
  tokens.
- **Bitcoin Core, Litecoin Core** (`~/.bitcoin`, `~/.litecoin`): the node opens the wallets for
  whoever starts it. Run with another `HOME` whose `bitcoin.conf` names the real `walletdir` and a
  cookie of its own, `bitcoind` loads the wallet and answers `listdescriptors true` (the private
  keys) over its caller's RPC; any config it reads can `includeconf` the RPC cookie, which it prints
  as a parse error. `bitcoin-cli` sends the cookie to whatever `-rpcport` or config names. Keep the
  wallet encrypted (`encryptwallet`) and locked when not spending.
- **`age`** (`~/.config/age`): `age -d` decrypts with the identity it reads, and `age -e -r
  <recipient>` re-encrypts that identity to any key the caller names. A file guard cannot stop age
  from handing out the key it is meant to use.
- **Kubernetes** (`~/.kube`): `kubectl create configmap x --from-file=<kubeconfig> --dry-run=client
  -o yaml` prints the file, and so does `helm template` of a chart that prints a value `--set-file`
  read from it. Prefer an exec credential plugin or short-lived tokens over keys in the kubeconfig.
- **`rclone`** (`~/.config/rclone`): `rclone cat` prints any file rclone reads, its config too, and
  `rclone copy` copies it anywhere. Set a config password (`rclone config encryption set`) to keep
  the tokens encrypted at rest.
- **`chezmoi`** (`~/.local/share/chezmoi`): `chezmoi cat` and `chezmoi archive` print the source
  state, which is the directory itself.
- **OpenVPN** (`~/.config/openvpn`): a config of the caller's choosing makes `openvpn` send the
  first two lines of any file it reads (`auth-user-pass <file>`) to the caller's server.
- **adb keys** (`~/.android`): `adb push ~/.android/adbkey` hands the private key to a device the
  caller connected (`adb connect` to a listener of its own). The `adb` server's port section stays.
- **Solana CLI** (`~/.config/solana`): `id.json` is a plaintext keypair, and `solana transfer`, the
  withdraw commands, the authority changes and `program` spend with it for whoever runs them: more
  commands than launch rules can name. Keep the key on a hardware wallet (`usb://ledger`), or have
  the CLI ask for the seed phrase each time (`--keypair prompt://`) instead of keeping `id.json`.
- **Foundry** (`~/.foundry`): `forge script` and `chisel` run their caller's Solidity, and its
  `vm.readFile` reads any file the project's `foundry.toml` allows (`fs_permissions`), a keystore
  included. Use `cast wallet` with a hardware wallet (`--ledger`, `--trezor`), or keep keystores
  under a strong password.
- **LND, Core Lightning** (`~/.lnd`, `~/.lightning`): `lnd` and `lightningd` started by another
  program, once the running node is stopped, open the real data directory and serve the node over
  that program's RPC.
- **DBeaver** (`~/.local/share/DBeaverData`): `dbeaver -translate-sql-script <dialect>,<file>`
  prints the file, `credentials-config.json` included (its key is public), and DBeaver reads its
  options from `@file` arguments, where no launch rule sees them. Its OSGi configuration area
  (`~/.eclipse/org.jkiss.dbeaver.product_*`) is outside the data directory too, and a bundle
  planted there runs in DBeaver. Keep database passwords out of DBeaver (it asks for them when
  "Save password" is off) or in a password manager.

The installer and the daemon warn about a section an older catalog wrote for `rclone`, `kubectl`,
`oc`, `helm`, `chezmoi`, `openvpn`, `dbeaver`, `forge` or `chisel`, which now count as general tools (see below). Remove such a
section, or keep it knowing what it doesn't stop.

Python- and Node-launched tools are the opposite case: because a `#!` script runs as its
interpreter, a whitelist line naming the tool never matches, so the directory is locked against
everyone, the tool included. The entry protects the files but the app can't use them while guarded
(see [Script launchers](catalog.md#what-an-entry-cant-cover)).

A browser shows any file it can read, its own profile included: `brave --headless --dump-dom
file://<profile file>` prints it, and `firefox --screenshot` renders it into an image; `firefox
-xpcshell` runs a script of its caller's with chrome privileges. Headless, scripting,
remote-control and logging launches of a browser therefore run without its profile
([the table below](#commands-that-stop-working)).
So does a browser started on a profile outside its guarded tree (`--profile`, `--user-data-dir`,
another `HOME`): that profile's settings and extensions are its caller's
([Browser profiles](binary-trust.md#browser-profiles)).
A browser handed a `file://` URL of its own profile also shows it, or downloads a binary file
(`cookies.sqlite`, `Login Data`) in full to `~/Downloads`. The URL comes on its command line or over
a running browser's remote channel (Chromium's `SingletonSocket` in `/tmp`, Firefox's D-Bus remote),
and the read is the browser's own: only the [browser file:// block](installation.md#browser-file-block)
facultative closes it, at the cost of opening no local file in that browser. Firefox still opens
`jar:file:` URLs, which only reach an entry of a zip archive in the tree (a profile's add-ons).

A browser or Electron app sends its cookies and tokens wherever its TLS stack trusts. The launch
scan refuses the flags that redirect it (`--ignore-certificate-errors`, `--proxy-server`), but not a
CA added to `~/.pki/nssdb` (Chromium trusts that store) combined with a desktop or `https_proxy`
proxy setting: both are your own to change.

- Whitelist only what needs the resource.
- Prefer apps that keep secrets in a running agent.
- Never whitelist a general tool: a shell, an interpreter (`node`, `python`, `java`), `git`, `cp`,
  `curl`, a file reader or encoder (`cat`, `dd`, `head`, `base64`, `sed`, `grep`, `openssl`, `nc`),
  an editor, ... reads the resource on behalf of any script. The installer and the daemon warn about
  every resource that whitelists one.

## Unix sockets

A unix socket bound inside a guarded tree (an SSH agent or ControlMaster socket in `~/.ssh`,
`~/.1password/agent.sock`) is guarded like a file: connecting,
sending a datagram, or sending and receiving on a connection handed to another program counts as
`CONNECT`, judged by the program doing it. A daemon.conf line with an explicit event list needs
`CONNECT` for a program that talks to such a socket. What stays outside:

- **Sockets outside the tree.** Agents in `/run/user/<uid>` are guarded only through a
  [runtime section](config-reference.md#runtime): the catalog has one for `gpg-agent` and one
  for the installer's `ssh-agent`. An agent you start elsewhere, and the session bus, can be asked
  by any of your programs (see below).
- **Impersonating a guarded agent.** The programs allowed to create sockets in a runtime directory
  can be run by any of your programs: the agents themselves, and systemd's user manager, which binds
  the GnuPG socket units and takes orders from `systemctl --user` and `systemd-run --user`. With the
  real agent stopped and its socket gone, a program can have one of them listen at the agent's name
  for it. Clients then talk to that listener: it can show its own passphrase prompt, and read what
  `gpg` sends it. What `ssh-add` sends anywhere, and what `ssh` sends to a socket in a section
  holding an ssh agent's socket (a key it loads with `AddKeysToAgent`), only an agent program may
  read: see [Agents as oracles](#secrets-served-over-ipc).
- **Logins with no daemon running.** A runtime directory created then (by the agent's own unit) is
  guarded once the daemon starts, but may already hold sockets bound by any program. A clean stop
  keeps the sections already there guarded ([details](daemon.md#shutdown-and-crashes)), but a
  logout and a new login while the daemon is down make a new, unguarded directory.
- **Abstract sockets** have no file and are never judged.

## Secrets served over IPC

The guard judges who opens a file or a guarded socket. A program that serves secrets on request
over a channel the guard doesn't see answers whoever asks:

- **The keyring.** The Secret Service (GNOME keyring, KDE Wallet, KeePassXC) is reached over the
  session bus, so any of your programs can read an unlocked collection. `gh`, Copilot CLI, Gemini CLI,
  the Antigravity CLI, Codex (in keyring mode), the Epic Games Launcher, JetBrains IDEs, Zed, ProtonVPN, `docker` with a `secretservice` helper and `git`'s libsecret helper
  keep tokens there. With gnome-keyring, [secret scopes](config-reference.md#secret-name)
  restrict the items they cover to their whitelists, with the limits below. Elsewhere, prefer file
  storage inside a guarded tree where the app offers it
  (`gh auth login --insecure-storage`), or let KeePassXC serve the Secret Service with "Confirm when
  passwords are retrieved by clients" on, so every read asks you first.
- **Agents as oracles.** A guarded agent socket stops other programs from connecting, but a
  whitelisted client run by malware still asks on its behalf: `ssh-add -L`, `ssh` signing to a host
  of the attacker's choice, `gpg --decrypt`. `git credential fill`, run by anyone, prints what your
  credential helper (`store`, `cache`, libsecret, Git Credential Manager) hands back. `ssh-add` sends the key it read to whatever socket it is pointed at, so it may reach
  only an agent: a socket inside a guarded tree (the catalog's `ssh-agent`, gcr and `gpg-agent`
  runtime sections, or one in a guarded directory), whose connection only a whitelisted agent
  program (`ssh-agent`, `gpg-agent`, `gcr-ssh-agent`, 1Password) may read or answer. An agent started
  with `eval $(ssh-agent)` listens in `/tmp`, so `ssh-add` is refused it (`DAEMON DENIED op=CONNECT
  comm=ssh-add resource=unguarded-socket`). A listener another program made inside the tree (a
  socket unit systemd binds, an `ssh -L` forward) accepts the connection, but its reads are refused
  (`resource=agent-only-connection`). Its own user lookup is refused the same way as `/tmp`, so for
  a user known only to `sssd` or LDAP `ssh-add` fails (`nscd` is skipped, local users work). `ssh`
  with `AddKeysToAgent` sends the same key to its agent: dialing the socket `SSH_AUTH_SOCK` names,
  or one the catalog guards, it must reach a socket inside a guarded tree, or the connect is
  refused (`DAEMON DENIED op=CONNECT comm=ssh resource=unguarded-socket`) and `ssh` goes on with
  its key files alone. A path proves nothing (a FUSE mount or a mount in a user namespace over
  `/run/user/<uid>` puts any listener there), and a listener another program made in a guarded
  tree gets nothing from it either. Its other sockets (ControlMaster, X11, forwards) are not
  judged. Any
  `gpg-agent` counts as an agent, including one a program starts on a home directory of its own,
  and `gpg-agent` hands its keys to any client that asks (see [Whitelisted programs that disclose on request](#whitelisted-programs-that-disclose-on-request)).
- **Secret scopes.** The gate covers gnome-keyring's Secret Service only:
  - items no scope covers stay open to every program, as do item labels and attributes;
  - a whitelisted program run by malware still asks on its behalf (`gh auth token`);
  - programs started before the daemon (re)started, or before it first installed its bus policy,
    are refused every scoped item until restarted;
  - the bus is trusted for who sent each call: it must be a root-placed `dbus-broker` or
    `dbus-daemon`, but one you start yourself with your own configuration counts, and so does one
    any of your programs can debug (`kernel.yama.ptrace_scope` 0). After a broker upgrade and a
    daemon restart, a bus still running the old binary can't answer the relay until you log in again;
  - the keyring must be started by its user unit (`gnome-keyring-daemon.service`): one started some
    other way (D-Bus activation outside systemd, a PAM `auto_start`) can't own the Secret Service
    name, so secrets are unavailable;
  - `dbus-monitor` and `busctl monitor` stop working for your user;
  - gnome-keyring's control and pkcs11 sockets in `/run/user/<uid>/keyring` bypass the bus: guard
    them with the catalog's runtime section, which a browser loading the keyring's PKCS#11 module
    then can't use.
- **Local servers.** A service on a loopback port (`ollama` on 11434, `adb` on 5037, `opencode
  serve`) answers any local client that has its credential, or any client when it has none, unless
  a [port section](config-reference.md#port-tcpn) guards the port. Even then:
  - a whitelisted client run by malware still asks on its behalf, as with agents;
  - connections opened before the daemon started are not judged;
  - UDP, other hosts and other network namespaces are out of scope;
  - a socket-activated service is listened on by systemd, which needs `MKNOD` itself;
  - a port the service picks at random (the opencode TUI's own server) can't be named;
  - user-mode network stacks (`pasta`, `slirp4netns`) connect as themselves, so a rootless
    container reaching the host's service needs them whitelisted, which admits every container.
- **A running app's command channel.** Some apps take command lines from a second launch over a
  socket, with no check of who sent them, and act on them in the running, whitelisted process. A
  launch rule refuses that second launch its secrets, but it needs none to pass the command on:
  - a JetBrains IDE listens on `~/.cache/JetBrains/<product>/.port`: `ideScript <file>` runs a
    script in it;
  - VS Code (and Insiders, VSCodium, Cursor, the Antigravity IDE) on
    `$XDG_RUNTIME_DIR/vscode-*-main.sock`: `--extensionDevelopmentPath` loads an extension from any
    folder into it;
  - Sublime Text over its single-instance socket: `subl --command` runs any editor command in
    it, `copy` included;
  - Chromium-based browsers on their `SingletonSocket` in `/tmp`: a `file://` URL, which the
    [browser `file://` block](installation.md#browser-file-block) refuses.

  Close the app while you are away from it; the launch rules cover only a launch with no running
  instance.
- **The display.** Under X11, any client can read the clipboard, other windows' contents and
  keystrokes. Wayland compositors isolate clients, but the clipboard is still shared. Neither is in
  scope.

## Interpreters and JITs

A whitelisted interpreter runs whatever script its caller passes, and a JIT inside a whitelisted
app runs code from anonymous memory, which is never judged. The [launch scan](binary-trust.md#launch-scan)
catches the common ways of injecting code into Node, Electron, Chromium and JVM apps through
environment or flags; it doesn't make `node` itself safe to whitelist.

Some apps load code, or settings that redirect their token, from the directory they start in, which
no launch rule can see:

- `opencode` runs the plugins of the project it starts in (`.opencode/plugins`), in its own process,
  and takes provider base URLs from the project's `opencode.json`;
- `claude` takes `ANTHROPIC_BASE_URL` and the TLS variables from the project's
  `.claude/settings.json`, unless the [Claude Code managed settings](installation.md#claude-code-managed-settings)
  facultative pins them;
- `codex -c openai_base_url=...` (any `-c` key) is logged, not refused;
- a JetBrains IDE asks before trusting a project, and pi before loading a project's extensions:
  keep those prompts.

## Root

Root can stop the daemon or load its own BPF programs. app-listener
protects against processes running **as you** (a malicious package, a compromised dependency, an
info-stealer), not against an attacker who already has root.

## Binaries you can write

Identity is the inode. If a whitelisted binary is writable by a user, that user controls what the
whitelisted identity does. The daemon limits who may replace such binaries
([Binary trust](binary-trust.md)), but root-owned binaries are the strong case.

## Event masks are not confinement

A binary restricted to `READ` that execs another whitelisted binary escapes its mask. Masks are a
least-privilege hint.

## Already-running processes

- Processes started before a guard are judged once from `/proc`; code injected into them earlier
  can't be seen. Restart whitelisted apps after starting `network guard -w`.
- A whitelisted program that already ran under a debugger when a guard started, or when it was
  whitelisted, is refused every protected file until restarted, unless the debugger is whitelisted too.
  So is one a [perf event](daemon.md#perf-events) already watched.
- A file opened by handle (`open_by_handle_at`, root only) while nothing of its path is cached can't be
  placed in or out of a guarded tree. On a filesystem that holds one it is refused to every program not
  whitelisted everywhere, so handle-based tools (userspace NFS servers, `xfsdump`, CRIU) may fail there. Reading its metadata works.
- A CPU-wide perf event opened before a guard started keeps sampling. It needs `CAP_PERFMON` or
  `kernel.perf_event_paranoid` below 1.
- Multicall applets started before a guard have no attested applet and are denied until they exec
  again ([details](binary-trust.md#multicall-binaries)).
- A process started before its binary was replaced keeps its access.
- A unix socket connection to a guarded socket made before the guard started (a daemon restart
  counts, a reload does not) is judged by nobody: whoever holds it later can keep using it.

## Side effects to expect with the daemon

- **Backups and snapshots.** Raw block-device reads and btrfs snapshot/send are blocked on any
  filesystem that hosts a guarded resource, so `snapper`, `timeshift`, `btrbk`, `snap-pac` and raw
  imaging stop working there ([details](daemon.md#filesystem-wide-gates)).
- **Process inspection.** Programs outside a resource's whitelist can't read `/proc/<pid>` of a
  process that read protected content. Screen-sharing portals are allowed by default through
  [`[inspectors]`](config-reference.md#inspectors); other tools may break silently (see
  [Troubleshooting](troubleshooting.md#an-app-breaks-and-nothing-is-logged)). Recent kernels let a
  process with `CAP_PERFMON` or `CAP_SYS_ADMIN` (root) read `environ` and `maps` all the same: the
  denial is logged, but the read goes through. Memory (`mem`, `ptrace`) stays refused to root too.
- **No core dumps.** A whitelisted program, or any process that read protected content, dies of
  its crash signal without a core file, and `systemd-coredump` gets nothing
  ([details](daemon.md#core-dumps)). A secret-free program still dumps. The daemon itself never
  dumps either.
- **Bun apps from desktop menus** still use `/tmp` and are denied their native library
  ([details](installation.md#bun-based-apps-opencode)).
- **Refused launches.** Some commands of whitelisted programs run without their secrets, so they
  fail: see [Commands that stop working](#commands-that-stop-working).

## Commands that stop working

These launches of a whitelisted program still run, but can't open anything the daemon guards (the
journal logs `TRUST DENIED op=ARGV` or `op=LAUNCH`), so they usually fail. The match doesn't look
at what a flag points to: `ssh -F /tmp/test` is refused like `ssh -F ~/.ssh/id_ed25519`, since the
file named and the file opened can differ (a symlink, a relative path) by the time the program
opens it. The full list is in [Binary trust](binary-trust.md#launch-rules).

| Program | What stops working | Why it is refused | Do instead |
|---|---|---|---|
| `ssh` | `-F <any file>`, in any option cluster (`-4F/tmp/c`), also in a remote command (`ssh host ls -F`) and through `GIT_SSH_COMMAND="ssh -F ..."` | `ssh` prints each line of a config it can't parse, a private key included | Put the settings in `~/.ssh/config`, or pass them as `-o Option=value` |
| `ssh` | `-E <any file>`, in any option cluster | `ssh` appends its log to that file, its `argv[0]` first on a line: an `Include` of a key in `~/.ssh/config` | `-v` to stderr (`ssh -v host 2>log`) |
| `ssh` | `HOME` set to anything but a login user's own home | `ssh` finds the relative Includes of `~/.ssh/config` below `$HOME`, so another `HOME` reads a config of the caller's that includes a key | Leave `HOME` alone, or pass settings as `-o Option=value` |
| `ssh` | `-o UserKnownHostsFile=<any file>`, in any spelling (`-oUserKnownHostsFile`, `-o 'userknownhostsfile /dev/null'`), also `/dev/null`, which `vagrant ssh` passes | With `UpdateHostKeys`, `ssh` copies every line of that file, a key included when it is a link to one, to a temp file beside the name | Set `UserKnownHostsFile` in a `Host` block of `~/.ssh/config` (through `edit-protected`) |
| `ssh` | `-o IdentityAgent`; `SSH_AUTH_SOCK` longer than 63 bytes, or set twice | With `AddKeysToAgent`, `ssh` hands each key it loads, private half included, to that agent | Set `IdentityAgent` in `~/.ssh/config` (through `edit-protected`); use the catalog's agent (`$XDG_RUNTIME_DIR/ssh-agent/socket`) |
| `sshd` | Any run by a user other than root (`sshd -t -f <file>`) | `sshd -t -f` prints the file it names line by line | Run it as root |
| `ssh-keygen` | `-R` or `-H` with `-f <any file>`, in any option cluster (`-Hf`), also the `ssh-keygen -f ~/.ssh/known_hosts -R host` that `ssh` suggests | They copy every line of the file named, a key included, to a temp file beside that name | `ssh-keygen -R host` (no `-f`) |
| `ssh-keygen` | `-c` and `-p` (change a key's comment or passphrase) | They save the key back to the name given after a prompt: a link swapped meanwhile gets the plaintext key | Stop the daemon, change it, start it again |
| `ssh-add` | Talking to an agent outside a guarded tree (`eval $(ssh-agent)` in `/tmp`) | It would hand the key it read to that socket | Use the catalog's `ssh-agent` |
| `ssh` | Using an agent outside a guarded tree (`SSH_AUTH_SOCK` in `/tmp`, at the top of `/run/user/<uid>` where earlier releases bound `ssh-agent`, or forwarded into this host). `ssh` still logs in with its key files, but neither loads a key into that agent nor signs with one | With `AddKeysToAgent` it would hand that socket each key it loads | Rerun `app-listener install` for its `ssh-agent` unit and point `SSH_AUTH_SOCK` at `$XDG_RUNTIME_DIR/ssh-agent/socket` |
| Chrome, Chromium, Brave | `--headless`, `--dump-dom`, `--screenshot`, `--print-to-pdf` | A headless browser prints or renders any file it reads | Run automation on a separate profile (`--user-data-dir=/tmp/p`) |
| Firefox | `--headless`, `--screenshot`, `MOZ_HEADLESS=1` | Same | Run automation on a separate profile (`firefox --profile /tmp/p`) |
| Browsers | `--remote-debugging-port`/`-pipe`, and for Firefox `--marionette`, `--start-debugger-server`, `--jsdebugger` | Whoever connects drives the browser and reads its cookies | Run Selenium, Playwright or Puppeteer on a separate profile |
| Chrome, Chromium, Brave | `--allow-file-access-from-files`, `--disable-web-security` | A local page reads any file the browser can read and sends it out | Serve the page over `http://localhost`; test on a separate profile |
| Firefox, Chrome, Chromium, Brave, with the [`file://` block](installation.md#browser-file-block) | Every `file://` URL: Ctrl+O, drag and drop, a saved page or PDF, `xdg-open` of a local `.html` | The browser would show or download a file of its profile to whoever names it | Serve the file over `http://localhost`, or open it in another program |
| Firefox, Chrome, Chromium, Brave | Any profile outside the guarded tree: `--profile`, `--user-data-dir`, `-P` naming one elsewhere, another `HOME` or `XDG_CONFIG_HOME` | The profile's `user.js` or extensions would run in the whitelisted browser | Nothing to change: a test or automation profile runs, only without the real profile's secrets |
| Browsers | `--log-net-log`, `--net-log-capture-mode`, `--ssl-key-log-file`, `SSLKEYLOGFILE`, Firefox's `MOZ_LOG` / `-MOZ_LOG`, `MOZ_LOG_MODULES`, `NSPR_LOG_MODULES` | The log holds cookies or the TLS keys | Debug on a separate profile |
| Firefox | `-xpcshell`, `-app`, `XUL_APP_FILE` | Firefox would run its caller's script or application with chrome privileges, which read any file | Run XPCShell tests from a separate Firefox build or install |
| Browsers and Electron apps | Crash reports: Signal Beta's `chrome_crashpad_handler` and Firefox's crash reporter can't open their database in the guarded tree, so a crash leaves no report and the attempt logs a denial. The handler of Discord, VS Code (and Insiders, VSCodium), Antigravity (and its IDE), Brave, Chrome and Chromium opens only its own database (`Crashpad` or `Crash Reports`), refused `--attachment`, `--trace-parent-with-exception` and `--monitor-self-argument`, and gets no network: it can't upload a report or move one out. It can't read the memory of an app process that read the profile, so its reports are mostly empty | The handler copies any file its caller names (`--attachment`) into its database; Firefox's reporter uploads any file it is given as a dump | Reproduce the crash on a separate profile with the daemon stopped |
| Browsers, Electron apps | `--proxy-server`, `--proxy-pac-url`, `--ignore-certificate-errors*` | The app would send its cookies and tokens to the caller's server | Use the desktop's proxy settings |
| Browsers, Electron apps | `--load-extension`, `--disable-extensions-except`, `--pack-extension`, `--remote-debugging-*`, `--inspect*` | They run code of the caller's choosing in the app | Install extensions from the store; debug on a separate profile |
| Steam | `-cef-enable-debugging`, `-devtools-port`, `-opendevtools`, `-dev`; creating `.cef-enable-remote-debugging` or `steam_dev.cfg` in `~/.local/share/Steam` | They open the client's UI to a debugger, or serve its JavaScript from local files | Client mods that need the debugger (Millennium) don't work; nothing else changes |
| Epic Games Launcher | `-debugtools`, `-debugtoolsaccess`, `EGL_DEBUG_TOOLS`; `WEBKIT_INSPECTOR_SERVER`, `WEBKIT_INSPECTOR_HTTP_SERVER`; `HOME`, `XDG_CONFIG_HOME` or `XDG_DATA_HOME` set to another directory than the user's own | They let the caller name the servers the launcher sends its token to, open its pages to a debugger, or move its session to the caller's directory | Keep the defaults |
| Wasabi Wallet | `DOTNET_STARTUP_HOOKS`, `DOTNET_ADDITIONAL_DEPS`, `DOTNET_DiagnosticPorts`, `COMPlus_DiagnosticPorts`, `DOTNET_BUNDLE_EXTRACT_BASE_DIR` | They load the caller's code into the wallet | Leave them unset for Wasabi |
| Node, Electron, Bun, JVM apps | Code-loading variables and flags (`NODE_OPTIONS=--require`, `ELECTRON_RUN_AS_NODE`, `BUN_OPTIONS`, `JAVA_TOOL_OPTIONS=-javaagent`, ...) | Same | Leave them unset for whitelisted apps |
| `gh` | `auth token`, `auth status`, `auth git-credential`, `alias set`, `alias import`, `config set`, `config get oauth_token`; `GH_CONFIG_DIR`, or `HOME` or `XDG_CONFIG_HOME` at anything but a login user's own | They print the token (`auth status -t`, also as `-tt` or `-at`; `git-credential` to anyone who asks), make `gh` run a command of the caller's choosing, or send it in plain HTTP to a socket the caller names (`http_unix_socket`) | `gh api user -q .login` shows who is logged in. `gh` can't be git's credential helper (`gh auth setup-git`): push over SSH. Edit `~/.config/gh/config.yml` with [`edit-protected`](edit-protected.md) instead of `gh config set` |
| `aws` | `configure export-credentials`, `configure get` | They print the keys | Read `~/.aws` with an editor through `edit-protected` |
| `gpg` | `--export-secret-keys`, `--export-secret-subkeys`, `--export-secret-ssh-key`, `--enarmor`, `--store`, in every abbreviation | They print the secret keys, or wrap any file `gpg` reads | None today |
| `claude` | Run as `rg`, `ugrep`, `ug` or `bfs` (`exec -a`, a link of that name, `ARGV0`): its Bash tool's `rg`, `grep` and `find` in a guarded tree; `ANTHROPIC_BASE_URL`, `--settings`, `--args-from-env`, `CLAUDE_CODE_ARGS_FROM_ENV` | `claude` is also ripgrep, ugrep and bfs, which print any file it reads, its token included; the rest send the token to a server of the caller's choosing | Search `~/.claude` through `edit-protected`; set the base URL in `~/.claude/settings.json` |
| `opencode` | `debug`, `db`, `export`, `serve`, `web`, `acp`, `--port`, `--hostname`, `--mdns`, `--cors`: an editor's ACP integration (Zed) and IDE plugins talking to `opencode serve` | They print files, the config, the database or sessions, or start a server that serves any file to any local client | Use the TUI or `opencode run`; run the server only with the daemon stopped |
| `codex` | Run as `apply_patch` or `applypatch`, `--codex-run-as-apply-patch`, `--codex-run-as-fs-helper`, `app-server`, `exec-server`, `remote-control`: the Codex IDE extension and desktop app, which drive `codex app-server` | `codex` is also its own patch tool and a file helper, which copy or print any file it reads; its servers serve any file to their client | Use the TUI or `codex exec`; run the app server only with the daemon stopped |
| VS Code (and forks), JetBrains IDEs, Discord, Insomnia, `gnome-keyring-daemon` | `HOME`, `XDG_CONFIG_HOME` or `XDG_DATA_HOME` set to another directory than the user's own; JetBrains' `XDG_CACHE_HOME`; VS Code's `VSCODE_EXTENSIONS`, `VSCODE_PORTABLE`, `VSCODE_APPDATA` | The app would load extensions, plugins, vmoptions, a startup script or modules from its caller's directory; the keyring would keep new secrets there | Keep the defaults; a user added after the daemon started needs `systemctl reload app-listener-daemon` |
| JetBrains IDEs, Sublime Text, `pi`, `opencode`, `codex` | `installPlugins`, `installFrontendPlugins`, `ideScript`, `mcpServer`, `inspect`, `qodana`, `duplocate`, `dump-shared-index`, the remote development hosts (`remoteDevHost`, `serverMode`, `splitMode`, `cwmHost`); `subl --command`; `pi -e` / `--extension`; `OPENCODE_CONFIG*`; `OPENAI_BASE_URL` | They load code, or send the token to a server of the caller's choosing | Install plugins from the IDE, run commands from Sublime's palette; keep these in the app's own config |
| Every whitelisted program but Steam's | Running in a user's own mount namespace or `chroot`: `bwrap`, `unshare -U -m`, a rootless container, a `systemd --user` unit with `PrivateTmp=` and the like, a sandboxed shell of an AI agent, a NixOS FHS environment | The caller mounts what it likes over `/etc/ssh`, `/etc/ssl` or any other path, so the program would run on its configuration: `ssh` prints the key a config includes | Run the program outside the sandbox |
| Every whitelisted program | `SSL_CERT_FILE`, `SSL_CERT_DIR`, `NODE_EXTRA_CA_CERTS` set to anything but the system bundle; `NODE_TLS_REJECT_UNAUTHORIZED` at anything but `1` | The program would trust a certificate of the caller's choosing | Add the corporate bundle with [`allow_env`](config-reference.md#allow_env) |

## Forensics

[Forensics](forensics.md) findings are leads to investigate, not proof. Its own list of what it
can and can't see is in [forensics limitations](forensics.md#limitations).

- **Correlation, not content.** A finding rests on what the kernel reported and when: "read 411 B
  of the key, then sent 4.1 KB to a new endpoint 282 ms later". The bytes sent are never read, so
  whether the key was in them can't be known, and a secret sent through a process the collection
  doesn't watch leaves no trail.
- **What is watched.** The guarded resources, every process that touched one or was denied
  anywhere, its children, the files they write afterwards, and their network activity, up to
  4096 executables per segment. Activity outside that set isn't recorded at all.
- **Root.** As with [Root](#root) above, root can stop the daemon or keep events from ever reaching
  it. The segment HMAC proves that no stored row changed after it was written, not that every
  event was recorded.
- **Programs that talk to many hosts.** A program that reached at least 32 endpoints during the
  baseline (a browser) raises no new-endpoint finding while it reads only what it read in the
  baseline. A compromised browser sending its own profile out therefore stays silent; reading
  `~/.ssh` would still raise one.
- **Load.** Under a burst of activity the kernel probes can drop events. Every loss is counted and
  logged per segment, but a segment with drops may miss the events a finding would have rested on.
- **A denial counted under the wrong class.** A denied `process_vm_readv` counts as `ptrace`
  ([details](forensics.md#limitations)). It is still denied.
- **A model learns its baseline, malware included.** `model review` lists what stands out, but an
  attacker who acts like your usual programs, or often enough to look usual, doesn't stand out. A
  short baseline misses what you do rarely, and calibrates poorly.
- **Models need Landlock and seccomp.** [Their workers](daemon.md#the-model-workers) refuse to start
  without both, so a kernel whose `lsm=` list leaves out `landlock` gets no training and no model
  scores. `model load` then refuses and says why. Another process running as uid 65534 (`nobody`) or root can kill the worker; the episodes
  it was scoring are then reported as unscored.
- **A loaded model scores what was recorded, minutes later.** An episode is judged once it is over, so
  a model never stops anything. A slow attacker who spreads the work over many small, ordinary
  episodes can stay below the threshold. One program raises at most one finding an hour from the
  model; later episodes are counted on it, so read the count too.
- **A restart within a minute of `model load`** can skip the activity in between: the position is
  saved at the first scoring run after the load.

## Project status

This is a vibe-coding experiment, coded mainly with DeepSeek V4 Flash and Claude Code. It is not
meant for production systems.
