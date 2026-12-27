# Troubleshooting

## Is the daemon running and enforcing?

```bash
systemctl is-active app-listener-daemon              # expect: active
sudo app-listener daemon logs -f                     # follow live
sudo app-listener daemon logs --blocked -n 0         # every denial still in the journal
sudo fscrypt status /home/alice/.ssh                 # Encrypted / Not encrypted
```

## The daemon crashes at every start

If the crash comes from one guarded folder, take that folder out of the config:

```bash
sudo systemctl stop app-listener-daemon             # ends systemd's restart loop
sudo app-listener install catalog delete            # pick the folder
```

The crashed daemon's guards still protect its folders, so this one can't be decrypted yet. The
command offers to turn its section off instead: the section is commented out in `daemon.conf`,
between a `# turned-off:` and a `# turned-off-end` line, and the daemon can start without it. The
folder stays encrypted and locked, so nothing can read it, its own app included. A folder that is
still unlocked is refused: close every program using it, then run `sudo app-listener daemon lockdown`,
then try again.

To decrypt it, start the daemon, stop it, and run `install catalog delete` again: the section is
listed as `turned off, still encrypted`. To guard it again instead, uncomment it as its first line
says. Don't delete the commented lines by hand: they are what keeps the folder's encryption metadata
from being cleaned up, and without that metadata the folder can never be unlocked.

Run it from a terminal with the installed binary: the guards let no other one change `daemon.conf`,
the desktop window included.

## Check the guard by hand

```bash
sudo systemctl stop app-listener-daemon
sudo /usr/local/sbin/app-listener daemon --headless --verbose 3
# in another terminal:
#   ssh -T git@github.com    must WORK
#   cat ~/.ssh/id_ed25519    must be DENIED
```

`--headless --blocked-only` prints only denials.

## A program I use is denied

1. Find the denial in the journal; it names the program and the resource.
2. If the program should have access, add its **real executable** (not a wrapper script) to the
   resource's section with `sudo app-listener edit-protected config`
   ([how to find it](how-it-works.md#identity-is-the-executables-inode)). For a one-off, use
   `edit-protected forward -w <binary>` instead.
3. If the journal says `binary-unconfirmed` or `not re-admitted`, the binary changed while it
   wasn't watched, or was replaced by something other than its updater. Check it, then
   `sudo app-listener trust` ([Binary trust](binary-trust.md#trust)).
4. `TRUST DENIED op=LAUNCH` means the app was started with an environment variable or flag that
   loads foreign code ([launch scan](binary-trust.md#launch-scan)). Start it without.

## After a package update replaced a binary

Root-placed binaries replaced by a package upgrade are re-admitted automatically. If something
still looks stale:

```bash
sudo systemctl reload app-listener-daemon
```

## An app breaks and nothing is logged

Usually a denied metadata-only inspection of another process (`op=PTRACE mode=READ`): a component
reading `/proc/<pid>` of a process that holds protected content. The systemd unit doesn't log
these by default ([details](daemon.md#quiet-metadata-denials)). Reinstall with them visible:

```bash
sudo app-listener install --allow-metadata-output
```

Re-run `install` without the flag to quiet them again. If the reader is a desktop service that
legitimately needs every process's metadata (a screen-sharing portal), list it under
[`[inspectors]`](config-reference.md#inspectors).

## A browser or Electron app won't start: `op=STAT comm=chrome_crashpad ...`

Brave, Chrome, Chromium, VS Code, VSCodium and Antigravity abort when their crash handler can't open
its database inside the guarded profile (`Crash Reports` for the browsers, `Crashpad` for the
others). The catalog whitelists the handler there alone
([`scoped_binary`](config-reference.md#scoped_binary)). A section an older installer wrote lacks
the line: the daemon's own catalog refresh adds it when the handler is installed at one of the
catalog's paths (`sudo app-listener install catalog refresh --live` does too, if the directory exists).

## NordVPN fails at boot, or keeps the daemon from stopping

NordVPN's service reads its settings from a folder the daemon unlocks, and keeps a file open there.
The daemon therefore has systemd start `nordvpnd` and its boot kill switch after the unlock, and stop
`nordvpnd` first ([details](daemon.md#services-that-live-in-a-vault)). If the journal still shows
`nordvpnd` failing with `required key not available`, look for the ordering:

```bash
systemctl show -p After,PartOf nordvpnd    # expect app-listener-daemon.service in both
```

The first stop of a daemon older than this ordering (the one `update` replaces) still waits for
`nordvpnd`: run `sudo systemctl stop nordvpnd` once.

## Stopping the daemon never finishes

`systemctl stop`, `install`, `install catalog refresh` (without `--live`) or the GUI's Stop wait
while an app keeps files open in an encrypted folder: the daemon locks every vault before it lets
go, and it can't lock one in use. The log names the app (`is still unlocked: waiting for Discord
(pid 1234, ...)`), and the installer and the GUI repeat it. Close that app and the stop finishes.
A system service in the catalog is [stopped by systemd](daemon.md#services-that-live-in-a-vault); for
one in a section you wrote, add the same drop-in yourself.
To refresh the catalog without stopping, use `install catalog refresh --live`.

If the holder named is `the app-listener daemon itself`, nothing you close will help: that is a bug,
please report it. Killing the daemon (`systemctl kill -s KILL app-listener-daemon`) is safe: its
guards stay pinned and enforcing until the unit's `ExecStopPost` (`daemon lockdown`) locks every
vault, which it can once the daemon is gone.

If `install`, `update` or `catalog refresh` stop with `could not read the daemon unit's state while
it stops` or `daemon process(es) ... still run`, they couldn't confirm the stop finished. A vault
whose key was removed while an app still had files open looks locked, so they never go on without
that confirmation. Check `systemctl status app-listener-daemon` and re-run once it is inactive.

## A crashed app left no core dump

The daemon refuses core dumps of whitelisted programs and of every process that read protected
content: the core would hold its secrets ([details](daemon.md#core-dumps)). The log has an
`op=COREDUMP` line for each one. To debug such a crash, reproduce it on a separate profile, or with
the daemon stopped and the app's secrets out of reach.

## Snapshots or disk backups stopped working

Expected on filesystems that host a guarded resource, see
[Filesystem-wide gates](daemon.md#filesystem-wide-gates).

## Encryption key errors

A wrong or old master key fails immediately with "invalid wrapping key". The daemon never silently
generates a new one.

## Backups

The install wizard backs up every directory before encrypting it, at `<dir>.app_listener.backup`.

```bash
sudo app-listener install backups restore   # undo the migration from the backups
sudo app-listener install backups delete    # delete the backups
```

`uninstall` also offers to delete them at the end.
