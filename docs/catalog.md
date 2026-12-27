# Self-updating apps and the catalog

## The catalog

The install wizard doesn't ask you to know where every app keeps its secrets. It ships a built-in
catalog ([its source](https://github.com/Virgula0/app-listener-catalog)) of sensitive directories with a ready-made whitelist for
each, and offers the ones that exist on your host. It covers, among others:

- **Keys and credentials:** SSH, GnuPG (and the `ssh-agent`, gcr `ssh` and `gpg-agent` sockets in
  `/run/user/<uid>`, guarded as [runtime sections](config-reference.md#runtime)), AWS, Google Cloud, Azure,
  GitHub CLI, pip
- **AI agents and editors:** Claude Code, Gemini CLI and Antigravity (CLI, 2.0 and IDE), OpenAI
  Codex CLI, pi, opencode, Codeium, Cursor, GitHub Copilot (and Copilot CLI), VS Code (and Insiders, server, VSCodium), JetBrains IDEs, Zed, Sublime Text
- **API clients:** Insomnia, Postman
- **Password managers:** pass, gopass, Bitwarden (and its CLI), 1Password, KeePassXC, GNOME keyring, KDE Wallet
- **Browsers:** Firefox, Chrome, Chromium, Brave (see the [`file://` block](installation.md#browser-file-block)
  facultative: without it a browser can be handed a `file://` URL of its own profile)
- **Messaging and apps:** Discord, Telegram, Signal, Element, Steam, Epic Games Launcher
- **VPNs:** NordVPN, Mullvad, ProtonVPN, WireGuard
- **Crypto wallets:** Monero, Electrum, Sparrow, Wasabi, Ledger Live,
  Trezor Suite, Exodus, geth
- **Keyring items** ([secret scopes](config-reference.md#secret-name)): the `gh`, Codex,
  Antigravity CLI and Epic Games Launcher tokens, `git`'s libsecret credentials and the Chrome and Chromium Safe Storage keys, plus gnome-keyring's
  sockets as a runtime section. Offered when gnome-keyring and one of the binaries are installed.
- **Loopback services** ([port sections](config-reference.md#port-tcpn)): the `adb` server, the
  Ollama API, `opencode serve`. Offered when one of their binaries is installed.

The catalog narrows each watch to the sensitive subtrees, so apps that update themselves inside
their own config directory keep working (see below).

Inside a watch, an entry can give a subtree a narrower whitelist (a
[`[narrow]`](config-reference.md#narrow-path) section): `~/.gnupg/private-keys-v1.d` is
`gpg-agent`'s alone, as gpg can be made to print any file it reads. The installer makes such a
directory when it is missing, so it is narrowed from the start.

The reverse, a [`[readable]`](config-reference.md#readable-path) section, lets every process read
one non-secret file inside a watch, while only the entry's own binaries may change it: Steam's
`config/virtualgamepadinfo.txt`, which every game's SDL reads to recognize Steam Input
controllers. It is added only while the file exists, as the refresh saw it with the vault unlocked
(`install catalog refresh` locks the vault again before rewriting `daemon.conf`). A file the app saves by writing a temporary
file and renaming it over (Steam's `libraryfolders.vdf`) can't be one: the rename would move a
file into the section, which only the daemon may do.

An entry also carries the [launch rules](binary-trust.md#launch-rules) of the CLIs it whitelists
that print or spend its secret on request (`gh auth token`, `gpg --export-secret-keys`). The daemon
applies them by the binary's file name in every section, a hand-written one too, so a rule changes
with the catalog, never in the guard. Add your own in
[`[launch_rules]`](config-reference.md#launch_rules). Steam's entry instead exempts its programs, by
file name, from the rule against a mount namespace a user made: its client runs in a container.

### What an entry can't cover

- **Tokens in the keyring.** These apps keep their main token in the Secret Service keyring by
  default, so their entry protects only the files: `gh`, Copilot CLI, Gemini CLI, JetBrains IDEs, Zed,
  ProtonVPN, and anything stored in the GNOME keyring or KDE Wallet. Any of your programs can ask
  the keyring ([Secrets served over IPC](limitations.md#secrets-served-over-ipc)) unless a secret
  scope covers the item: the catalog has scopes for `gh`, Codex, the Antigravity CLI, the
  Epic Games Launcher, git and Chromium browsers only, on gnome-keyring. Codex's keyring mode also caches its token in the
  session's kernel keyring, which no scope covers: keep `cli_auth_credentials_store = "file"` (the
  default) and the guarded `auth.json`. `install catalog refresh` leaves secret sections as written. The installer
  says when `gh` could keep the token in its guarded file instead
  (`gh auth login --insecure-storage`), and names your git credential helper.
- **Script launchers.** A `#!` script runs as its interpreter, so a whitelist line naming one never
  matches, and the app is denied like any other program. Google Cloud SDK, Azure CLI, pip, Electrum
  and ProtonVPN are Python apps, and Gemini CLI and pi (from npm or pi's installer) are Node apps:
  their entries lock the guarded files against everyone, the app included, unless you whitelist an
  ELF they end up running (pi's release tarball ships one). Never whitelist the interpreter. The
  installer writes no line for a file that is a script on this machine (a launcher may be a script on
  one distro and an ELF on another), so such a section may have an empty whitelist. The daemon's own
  catalog refresh keeps existing whitelist lines, so one an older installer wrote stays until
  `install catalog refresh` drops it. A catalog `lib_binary` writer that is a script (Steam's
  `pressure-vessel-unruntime` and `pv-locale-gen` match its helper globs) is dropped by every
  refresh; a hand-written one stays. The installer and the daemon warn about every script line left,
  once per set of lines with every section that lists it.
- **Bitwarden CLI sessions.** The entry guards `~/.config/Bitwarden CLI` for the native `bw` (the
  npm, Homebrew and Arch builds are node scripts, so their section has no whitelist line). `bw` itself
  prints the vault to whoever holds a session key: a `BW_SESSION` exported in your shell's
  environment, which your other programs can read, lets any of them run `bw list items`. Pass the
  key to one command at a time, and run `bw lock` when done.
- **`~/.claude.json`.** Claude Code keeps MCP server tokens and headers there, but saves it by
  writing a temporary file in your home and renaming it over, which a single-file watch refuses (the
  rename would move a file into the section): the Claude Code entry guards only `~/.claude` and
  `~/.config/claude`. Prefer MCP servers that sign in with OAuth, whose tokens Claude Code keeps
  under `~/.claude`, over a token written into a server's `env` or `headers`.
- **opencode snapshots.** opencode 2 keeps provider credentials in
  `~/.local/share/opencode/opencode.db`, which the entry guards. opencode runs `git` on its snapshot
  repositories in the same directory, and `git` is never whitelisted (it would print the database), so
  snapshots fail while the directory is guarded.
- **`~/.ssh/config`.** `ssh` prints every line of a config it can't parse, a key it includes too,
  so the SSH entry makes `~/.ssh/config` and every file it includes inside `~/.ssh` (a directory
  for an `Include config.d/*`) [`[narrow]`](config-reference.md#narrow-path) sections only `ssh` may
  read, and creates an empty config when there is none. Edit them through `edit-protected`. A
  config that is a symlink, or that includes a file outside `~/.ssh` (OrbStack's, Colima's), or one
  only `ssh` can resolve (`%d`, `${VAR}`), leaves `~/.ssh` unguarded: `install` says why and skips
  it. Move the file into `~/.ssh` (or copy what the include holds) and run `install` again.
- **File copiers on `~/.ssh`.** The SSH entry whitelists neither `scp`, `sftp` nor `sftp-server`:
  each copies or serves whatever file its caller names, the keys included. Their `ssh` child does the
  reading they need, so `scp` and `sftp` keep working. A section an older installer wrote may still
  list them (and `git` on `~/.config/github-copilot`): remove those lines with
  `sudo app-listener edit-protected config`; the installer and the daemon warn about each.
- **Git.** There is no entry for `~/.config/git` or `~/.git-credentials`: `git` reads its config on
  every run, so a guard there would have to whitelist it, and `git` prints any file it is pointed at
  (`git diff --no-index /dev/null <file>`); its `store` and `cache` credential helpers are `git`
  itself. Keep git credentials in the keyring (`git-credential-libsecret`, which the catalog's secret
  scope covers). A section an older installer wrote for `~/.config/git` whitelists `git`: remove it
  with `sudo app-listener edit-protected config`; the installer and the daemon warn about it.
- **Cursor logins.** The Cursor entry guards `~/.cursor` (MCP and extension config). The IDE keeps
  its login in `~/.config/Cursor/User/globalStorage/state.vscdb` and `cursor-agent` in
  `~/.config/cursor/auth.json`; neither is in the catalog. Add a section for them yourself,
  whitelisting the executable that actually runs, not a launcher script. `cursor-agent` runs on a
  bundled `node`, which is an interpreter: whitelisting it admits any script.
- **`~/.gemini` is shared.** Gemini CLI and every Antigravity product (`agy`, the 2.0 hub's
  `language_server`, the IDE) keep state there, so one entry covers it and each whitelisted binary
  can read the others' tokens. It guards the token files and the config the agents run (MCP servers,
  hooks, plugins), not the whole directory. The binaries are matched at the paths the Arch packages
  and `agy`'s installer use (`/opt/Antigravity`, `/opt/antigravity-ide`, `~/.local/bin/agy`); add
  yours if you unpacked the tarball elsewhere.
- **Files created after install.** The Codex, pi and `~/.gemini` entries guard named files
  (`auth.json`, `oauth_creds.json`, ...) inside their directory, and only those that exist when the
  section is written; `install catalog refresh` updates whitelists, never `watch:` lines. Log in to
  the app before you install, or add the missing `watch: <path>` line later with
  `sudo app-listener edit-protected config` ([`watch:`](config-reference.md#watch)).
  If none of them exists yet, the section guards the whole directory, which breaks Codex's
  standalone updates in `~/.codex/packages`. The files an agent takes its server or code from are
  created when missing, so they are guarded from the start: Codex's `config.toml` and `.env` (empty),
  pi's `models.json` and `settings.json`.
- **pi extensions.** pi runs every extension in `~/.pi/agent/extensions`, the packages in
  `~/.pi/agent/npm` and `~/.pi/agent/git`, and the `.pi/extensions` of each project
  `~/.pi/agent/trust.json` trusts, in its own process, where they can read its tokens. The entry
  guards all of them; the installer creates an empty `extensions` and `trust.json` when missing, so
  they are guarded from the start. `pi install` then fails while the daemon runs: npm and git write
  the package, and they are not pi. A section written by an older installer lacks these `watch:`
  lines: add them with `sudo app-listener edit-protected config`.
- **Chromium crash handlers.** Brave, Chrome, Chromium, VS Code, VSCodium and Antigravity won't start
  when their `chrome_crashpad_handler` can't open its database inside the guarded profile: `Crash
  Reports` for the browsers, `Crashpad` for the others. The catalog whitelists the handler on that
  directory alone ([`scoped_binary`](config-reference.md#scoped_binary)). The installer and the
  daemon's own catalog refresh create it when missing: the handler can't create it in the guarded
  profile. A section written by an older installer gets the line at the daemon's next
  refresh, or at `install catalog refresh` if the directory exists.
- **NordVPN.** The entry covers a system service, so systemd starts it after the daemon and stops it
  before ([Services that live in a vault](daemon.md#services-that-live-in-a-vault)). At boot its kill
  switch, and the network behind it, wait for the daemon to unlock the folder.
- **Copilot CLI `/ide`.** The VS Code Copilot extension writes lock files to `~/.copilot/ide`.
  Whitelist the VS Code binary on `~/.copilot` for that integration.
- **Other clients of a guarded port.** A port entry whitelists the service and its own client: a
  web UI for Ollama needs its own `CONNECT` line. `opencode serve`, `web` and `acp` run without
  opencode's credentials ([launch rules](binary-trust.md#launch-rules)), so its port entry only
  keeps other programs off port 4096. A
  port in the default ephemeral range can't be guarded (the daemon refuses it), and
  `install catalog refresh` leaves port sections as written.

To add catalog directories that appeared after you installed (a newly installed app), run
`sudo app-listener install catalog diff`. To stop guarding some, run
`sudo app-listener install catalog delete` ([installation](installation.md#install-subcommands-and-flags)).

## Updating the catalog

The catalog has its own releases, so a new app path or launch rule doesn't have to wait for a new
app-listener:

```bash
sudo app-listener update catalog            # shows what gains access here, then asks
sudo app-listener update catalog status     # the catalogs on this host, what waits, the last check
sudo app-listener update catalog rollback   # return to the one used before
```

`update schema` is the same command. `--yes` (`-y`) answers the question for a script. The window has the
same on its [Update page](gui.md#update).

The command downloads the release from GitHub, checks its Ed25519 signature and hash, and refuses an
index older than one it has seen. It then lists what the new catalog allows on this host that the one in
use doesn't: a program that may read more, a rule that is gone. It compares the catalogs, so a program
that isn't installed yet is listed too. A catalog that needs a newer app-listener is named and
skipped for the newest one that doesn't.

### Automatic updates

The daemon also looks for a new release by itself: a few minutes after it starts, then once a day. When
GitHub can't be reached it tries again after 15 minutes, then less and less often, up to every 6 hours.

- **A release that gives no program access on this host** is applied at once: new launch rules, retired
  lines, apps you don't guard.
- **Any other** is only stored. The journal says so, `status` shows it as `staged` with the reason, the
  window puts a dot on **Update**, and `update catalog` shows what it allows and asks. This is judged
  again each time, so guarding another app can turn the first kind into the second. A section whose folder
  is missing now, such as one in a home mounted at login, counts as guarded.
- A release that was rejected here, or that you rolled back from, is not tried again. A newer one is.

[`catalog_updates`](config-reference.md#catalog_updates) in `daemon.conf` changes this: `notify` always
asks, `off` never looks. The check asks GitHub for the public release files and sends nothing about your
host, but GitHub sees its address.

The daemon holds the key of your encrypted folders, so it opens no connection itself. A short-lived
process does, running as `nobody` with no capability and with limits on memory, time and size. What it
returns is checked in the daemon like any other release. That process needs the unit's `OOMPolicy=continue`,
which `install` and `update` set: `status` names the fix if it is missing.

### How an update is applied

A running daemon applies the update at once, in this order:

1. both catalogs' restrictions are put in force, on the configuration that is running
2. the new catalog becomes the stored one
3. `daemon.conf` is refreshed and reloaded, which is when new programs gain access
4. restrictions only the old catalog had are dropped

If a step fails, the ones before it are undone and the old catalog stays. The command says why, and so
does `status`. While an `edit-protected` session is open the update waits for it to end. With the
daemon stopped, the update takes effect at the next start.

### Programs already running

The daemon judges how a program was started only when it starts. A program
that was running before an update gave it access, or more of it, is therefore refused every protected file
until you restart it. The journal names it. A program that only gets a new launch rule keeps running as it
is, and the rule applies from its next start. After an update made with the daemon stopped, restart the
programs it whitelisted yourself: the daemon can't tell how a program started before it did. In a container
with its own process namespace the daemon can't single a running program out, so the update waits until you
stop it.

### When an approved update waits

`status` shows it as `approved`, with the reason. `sudo systemctl reload
app-listener-daemon` tries again. It happens when `daemon.conf` has an edit you haven't reloaded, or when
the old and new launch rules of one program don't fit the kernel's 16 slots together: then a restart
applies it.

### Where it is kept

The signed files are in `/etc/app-listener/binaries.db`, which the daemon guards, and
are checked again at every load. An app-listener release carries the catalog it was built with, and a
stored one is used only while it is newer. If the stored catalog is damaged, the daemon logs `CRITICAL` and
starts with the one before it, or the built-in one. Those may lack launch rules for programs the damaged
one had whitelisted, so run `update catalog` again. An update approved while the daemon was stopped that
it can't start with is rejected, and it starts with the catalog used before. Launch rules of the catalog in
use that don't fit your `daemon.conf` still refuse the start: with older rules, the programs it whitelisted
would run unrestricted.

### Rolling back

A rollback also takes the lines only the newer catalog admitted out of `daemon.conf`, in every section
an app of the newer catalog decides: a line you wrote there by hand for the same path goes too, and so do
the lines of a section whose folder is missing now. A section for an app only the newer catalog has stays
guarded, without the app's programs: add them by hand, or remove the section with
`install catalog delete`. Sections of your own are left alone. The lines go before the older catalog is
stored, so an interrupted rollback never leaves a program listed without its launch rules: the next start
finishes it. The version you left is marked `rejected`, and `update catalog` says so
before offering it again.

`app-listener update catalog verify FILE` checks a compiled `catalog.json` against this version's rules,
without root.

## Catalog refresh

The daemon keeps the catalog whitelists current by itself. It watches the catalog's directories
(inotify, as a hint only; for a pattern with several `*`, the existing directories at each level too, up
to 256) and re-expands the catalog whitelists at startup, whenever a binary
is written below a catalog pattern, and whenever a match of a home pattern is deleted or moved
away (below the pattern's last component, only one holding a path of the running config), with
the same rules as `install catalog refresh`,
keeping lines whose binary still exists. In the app's `[libraries]` block it also drops the
`lib_dir` and `lib_binary` lines a catalog pattern produced whose path is gone (an old version
directory the updater removed). Hand-written lines stay, and nothing is dropped from an encrypted
section that shows no library directory at all (its vault looks locked).

Both refreshes always drop a binary line an older catalog produced and a newer one retired as
unsafe, hand-written or not, from the whitelist and from the `[libraries]` block (`lib_binary`):
Steam's Wine lines (`wine-preloader`, `wine64-preloader`, `wineserver`). A `lib_dir` is never
retired, since a reload refuses to stop guarding a live tree: the Proton `lib_dir`s an older catalog
added (`steamapps/common/Proton*/files/lib`, `compatibilitytools.d`) stay read-only until you stop
the daemon, delete those lines, and start it again.

A [`# reviewed:`](config-reference.md#reviewed-lines) comment in a section limits what both refreshes, and
the daemon's admission of newly installed catalog programs, may give the program it names there. That is
how access you took away with a [suggested rule](forensics.md#suggested-rules) stays away.

Each run logs one line naming the first event that asked for it, for example `catalog refresh
(/home/alice/.local/share/Steam/steamrt64/pv-runtime/.../pv-adverb (binary written), +9 more
event(s)): no change`, and a `re-scanned` line only for a section whose text changed. Steam
redeploys its container runtime at every start and game launch, so a run follows each.

`daemon.conf` is rewritten only while it still holds the configuration the daemon runs, then
reloaded in-process. The journal shows:

```
DAEMON catalog-refresh resource=... admitted=... dropped=...
```

No package-manager hook or boot unit is involved.

## Self-updating apps

Discord, VS Code helpers and similar apps change their own binaries outside the package manager.
The daemon follows them:

- An update written in place of the binary by the app's own updater is re-admitted directly.
- A new version directory (Discord's `~/.config/discord/0.0.N/`) is admitted by the catalog
  refresh as soon as the updater finishes writing the binary, also when it deletes the old version
  first. No restart, no manual step.
- An old version directory the app deletes later (Discord removes it on its next start) is dropped
  from `daemon.conf` by the refresh that deletion triggers.
- A process that creates such a directory without being one of the app's binaries can't plant the
  binary name there (the names are reserved), so nothing it does is admitted.
- The directories on the way to such a reserved root (`~/.config/discord`, `~/.local/share/Steam`)
  are reserved in their parents too: only the app's binaries may create, rename or remove them. A
  root renamed away and recreated would be a new directory, holding whatever was planted in it, that
  the next reload reserves as the app's own.

Only the sensitive subtrees are guarded (Discord's `Local Storage/`, `Cookies`, ...); the root the
updater writes to stays unguarded. Discord's crash handler is whitelisted on `Crashpad`, its own
database, and none of the others ([`scoped_binary`](config-reference.md#scoped_binary)): Discord
won't start without it. The code these apps run is not left writable either. These are
read-only `lib_dir`s that only the app's own binaries may change:

- Discord's `app-*` version dirs (inside its vault, guarded once unlocked)
- `~/.vscode`, `~/.vscode-insiders`, `~/.vscode-oss`, `~/.antigravity` (Antigravity 1.x),
  `~/.antigravity-ide` (extensions)
- `~/.local/share/JetBrains` (plugins), and the IDEs' startup script `plugins/action.script` in
  `~/.cache/JetBrains` and Android Studio's `~/.cache/Google` (it copies, unzips and deletes any
  path at the next start). The name is reserved anywhere below `~/.cache`: only the IDEs' launchers
  may create a file of that name there, and a launcher opens one only where it really sits below
  `~/.cache`. One reached through a symlink or a mount elsewhere is refused (`TRUST DENIED
  op=ANCHORED`), as is a project file of that name and one in a system dir moved by
  `idea.system.path`. Reserved at `~/.cache`, not at the product dirs, so a dir made or replaced
  before a reload holds no plant the reload would adopt. The daemon makes `~/.cache` when it is
  missing. It reserves nothing while `~/.cache` is a symlink or a FUSE mount, and the launchers then
  open no `action.script` at all. While JetBrains is configured, only its launchers may rename
  `~/.cache` or remove it (`rm -rf ~/.cache` empties it but leaves the directory), and only they may
  move a directory into it from elsewhere
- `~/.goland`, a GoLand unpacked there: its launcher loads the JARs, runtime and `.vmoptions` in it.
  GoLand's own updater runs as the bundled `java`, which is not a writer, so its patches fail while
  the daemon runs: update through Toolbox, or unpack the new version with the daemon stopped
- Steam's update staging `~/.local/share/Steam/package`

Discord's updater inputs (`settings.json`, which names the update endpoint, and `installer.db`)
are reserved names only Discord's binaries may write, so no other process can make the genuine
updater install chosen code.

The refresh also adopts an app's fixed library dirs as read-only `lib_dir`s once they exist
(Steam's `ubuntu12_*`, `linux*`, `steamrt64`, and `steamui`, the JavaScript `steamwebhelper`
runs) and trusts their libraries for that app. So that a non-app process can't plant one ahead of
it, the daemon reserves those dir names for the app's own binaries, present or not: only Steam can
create `~/.local/share/Steam/steamui`, not your shell.

Proton and Wine are not part of the Steam entry. Every Windows program Proton runs has Wine's
preloader as its executable, so whitelisting it would let `wine cmd /c type` read Steam's
credentials. Proton games don't read them (they reach the Steam client over IPC), and Proton builds
(`steamapps/common/Proton*`, `compatibilitytools.d`) stay writable, so ProtonUp-Qt can install
GE-Proton.

`steam.sh` unpacks and pins Steam's runtimes inside those dirs with general tools the read-only
dirs refuse, so the daemon runs it sandboxed and commits only what it validates (see
[App maintainers](daemon.md#app-maintainers-steam-runtime-updates)). It is a reserved name too:
only Steam's binaries may write it.

The Epic Games Launcher entry covers the native Linux launcher installed as a package: Epic's `.deb`
or the AUR's `epic-games-launcher-bin`. It guards `~/.local/share/com.epicgames.eglv2/auth`, where
the launcher keeps your session, and the key that seals it, when no keyring runs; with gnome-keyring
a secret scope covers the same session. The rest of that folder holds no login, and Proton and the
games' prefixes live there, so games start as before. The AppImage can't be protected: it runs from a
FUSE mount your own user makes, so any program can present the launcher's inode with other code, and
root can't open the file to check it. With `auth` guarded, the AppImage is refused its own session:
install the package instead.

There is no npm entry: npm runs as `node`, and whitelisting `node` would let `node -e` read the
tree.
