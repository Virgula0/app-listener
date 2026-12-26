//go:build gui && e2e

package gui

import (
	"context"
	"errors"
	"fmt"
	"github.com/Virgula0/app-listener/internal/editbackend"
	"image/png"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/viewtest"
	"github.com/Virgula0/app-listener/internal/guard"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
	"github.com/Virgula0/app-listener/internal/journal"
	"github.com/Virgula0/app-listener/internal/networkguard"
	"github.com/Virgula0/app-listener/internal/repository"
	"github.com/Virgula0/app-listener/internal/wizard"
	"github.com/Virgula0/app-listener/internal/workbench"
)

// e2eDir is where a render test writes: $env (an existing directory) to keep the output, else a
// temp dir, so `make test-e2e` still drives every page.
func e2eDir(t *testing.T, env string) string {
	if dir := os.Getenv(env); dir != "" {
		return dir
	}
	return t.TempDir()
}

// TestSnapshots renders every page and state off-screen into $APPLISTENER_GUI_SNAPSHOTS for design
// review.
func TestSnapshots(t *testing.T) {
	dir := e2eDir(t, "APPLISTENER_GUI_SNAPSHOTS")
	for _, v := range []struct {
		name    string
		variant fyne.ThemeVariant
	}{{"dark", theme.VariantDark}, {"light", theme.VariantLight}} {
		t.Run(v.name, func(t *testing.T) {
			a := test.NewApp()
			a.Settings().SetTheme(&appTheme{variant: v.variant})
			if v.variant == theme.VariantLight {
				a.Preferences().SetString("theme", "light")
			}
			w := a.NewWindow("app-listener")
			s := newShell(a, w, &Options{Version: "dev"})
			s.syncBackground = true
			fe := &snapEngines{}
			s.files = workbench.NewFiles(fe.engines())
			ne := &snapNet{}
			s.network = workbench.NewNetwork(ne.engines())
			snapLink := newFakeLink(true)
			snapLink.trust = snapTrustRows()
			s.startBackend = func() (backendLink, error) { return snapLink, nil }
			w.SetContent(s.view())
			w.Resize(fyne.NewSize(1280, 820))
			s.setStatus(sysStatus{root: true, lsmErr: errors.New("bpf not in /sys/kernel/security/lsm")})
			for _, p := range pageDefs {
				s.show(p.id)
				save(t, filepath.Join(dir, v.name+"-"+p.title+".png"), w)
			}

			s.setStatus(sysStatus{root: true})
			fillFiles(t, s, fe)
			fp := newFilesPage(s, s.files)
			s.views[pageFiles] = container.NewScroll(fp.view())
			s.show(pageFiles)
			fp.reloadTargets(s.files.Targets()[0])
			for i, tab := range []string{"Activity", "Processes", "Guard"} {
				fp.current.tabs.SelectIndex(i)
				fp.current.refresh(true)
				save(t, filepath.Join(dir, v.name+"-Files-"+tab+".png"), w)
			}
			fp.current.tabs.SelectIndex(0)
			fp.current.activity.table.Select(widget.TableCellID{Row: 1, Col: 2})
			save(t, filepath.Join(dir, v.name+"-Files-RowSelected.png"), w)
			fp.toggleTargets()
			save(t, filepath.Join(dir, v.name+"-Files-TargetsCollapsed.png"), w)
			fp.toggleTargets()

			fillNetwork(t, s, ne)
			np := newNetworkPage(s, s.network)
			s.views[pageNetwork] = container.NewScroll(np.view())
			s.show(pageNetwork)
			for i, tab := range []string{"Watched", "Activity", "Processes", "Guard"} {
				np.tabs.SelectIndex(i)
				np.refresh(true)
				save(t, filepath.Join(dir, v.name+"-Network-"+tab+".png"), w)
			}

			s.toggleSidebar()
			save(t, filepath.Join(dir, v.name+"-Collapsed.png"), w)
			s.toggleSidebar()

			w.Resize(fyne.NewSize(860, 600))
			s.show(pageHome)
			save(t, filepath.Join(dir, v.name+"-Narrow-Home.png"), w)
			s.show(pageNetwork)
			np.tabs.SelectIndex(1)
			s.exportTable("network-events", np.feed.table)
			save(t, filepath.Join(dir, v.name+"-Narrow-Export.png"), w)
			w.Canvas().Overlays().Top().Hide()
			np.tabs.SelectIndex(0)
			np.watch.bins.pick()
			save(t, filepath.Join(dir, v.name+"-Narrow-AddExecutable.png"), w)
			w.Canvas().Overlays().Top().Hide()
			s.show(pageFiles)
			fp.addTarget()
			save(t, filepath.Join(dir, v.name+"-Narrow-AddTarget.png"), w)
			w.Canvas().Overlays().Top().Hide()
			w.Resize(fyne.NewSize(1280, 820))

			s.pickPath(pickFile, "File to monitor", pickerTree(t), func(string) {})
			s.picker.deep = true
			test.Type(s.picker.search, "alpha")
			s.picker.search.TypedKey(&fyne.KeyEvent{Name: fyne.KeyDown})
			save(t, filepath.Join(dir, v.name+"-Picker.png"), w)
			s.picker.close()

			snapInstall(t, s, filepath.Join(dir, v.name+"-Install-"))
			snapUpdate(t, s, filepath.Join(dir, v.name+"-Update-"))
			snapProtected(t, s, snapLink, filepath.Join(dir, v.name+"-Protected-"))
			snapDaemonLogs(t, s, filepath.Join(dir, v.name+"-Daemon-"))
			w.Close()
		})
	}
}

// TestIconGallery renders every embedded icon (and the logo) for a rasterizer check.
func TestIconGallery(t *testing.T) {
	dir := e2eDir(t, "APPLISTENER_GUI_SNAPSHOTS")
	a := test.NewApp()
	a.Settings().SetTheme(&appTheme{variant: theme.VariantDark})
	entries, _ := assets.ReadDir("assets/icons")
	grid := container.NewGridWithColumns(6)
	for _, e := range entries {
		n := strings.TrimSuffix(e.Name(), ".svg")
		img := canvas.NewImageFromResource(icon(n))
		img.FillMode = canvas.ImageFillContain
		img.SetMinSize(fyne.NewSquareSize(32))
		grid.Add(container.NewVBox(img, widget.NewLabel(n)))
	}
	logo := newLogo(96)
	w := a.NewWindow("g")
	w.SetContent(container.NewBorder(logo, nil, nil, nil, grid))
	w.Resize(fyne.NewSize(1200, 1100))
	save(t, filepath.Join(dir, "gallery.png"), w)
}

type snapEngines struct {
	monitors []chan ebpf.FileEvent
	guards   []chan guard.GuardEvent
}

type snapMonitor struct{ ch chan ebpf.FileEvent }

func (m *snapMonitor) Start() error                   { return nil }
func (m *snapMonitor) Stop()                          {}
func (m *snapMonitor) Events() <-chan ebpf.FileEvent  { return m.ch }
func (m *snapMonitor) SetEventTypes([]ebpf.EventType) {}

type snapGuard struct{ ch chan guard.GuardEvent }

func (g *snapGuard) Start() error                         { return nil }
func (g *snapGuard) Stop()                                {}
func (g *snapGuard) Events() <-chan guard.GuardEvent      { return g.ch }
func (g *snapGuard) SetBinaries([]ebpf.BinaryEntry) error { return nil }

func (f *snapEngines) engines() workbench.FileEngines {
	return workbench.FileEngines{
		NewMonitor: func(ebpf.Target, bool, int) (repository.MonitorRepository, error) {
			ch := make(chan ebpf.FileEvent, 64)
			f.monitors = append(f.monitors, ch)
			return &snapMonitor{ch: ch}, nil
		},
		NewGuard: func(string, guard.Mode, []ebpf.BinaryEntry, bool, int) (workbench.FileGuard, error) {
			ch := make(chan guard.GuardEvent, 64)
			f.guards = append(f.guards, ch)
			return &snapGuard{ch: ch}, nil
		},
		Hash: func(p string) (ebpf.BinaryEntry, error) { return ebpf.EntryWithHash(p, snapFileHashes[p]), nil },
	}
}

// snapFileHashes are the whitelisted entries' hashes the e2e pages apply.
var snapFileHashes = map[string][32]byte{
	"/usr/bin/ssh":       {0x5c, 0x1e, 0x09},
	"/usr/bin/ssh-agent": {0xab, 0xcd, 0x12},
}

// fillFiles adds two targets with a whitelist and a little traffic.
func fillFiles(t *testing.T, s *shell, fe *snapEngines) {
	t.Helper()
	home := t.TempDir()
	ssh := filepath.Join(home, ".ssh")
	gnupg := filepath.Join(home, ".gnupg")
	for _, d := range []string{ssh, gnupg} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	tg, err := s.files.Add(workbench.FileSpec{Path: ssh, Recursive: true})
	if err != nil {
		t.Fatal(err)
	}
	tg2, err := s.files.Add(workbench.FileSpec{Path: gnupg, Recursive: true})
	if err != nil {
		t.Fatal(err)
	}
	agent := ebpf.BinaryEntry{Path: "/usr/bin/ssh-agent", Comm: "ssh-agent", Hash: [32]byte{0xab, 0xcd, 0x12}}
	if err := tg.Apply(workbench.Policy{Mode: workbench.GuardWhitelist, Binaries: []ebpf.BinaryEntry{agent}}); err != nil {
		t.Fatal(err)
	}
	// Add stats real dirs; once the engines run, Spec.Path is display-only: show a home, not a TempDir.
	ssh, tg.Spec.Path, tg2.Spec.Path = "/home/alice/.ssh", "/home/alice/.ssh", "/home/alice/.gnupg"
	now := time.Now().UnixNano()
	for i, ev := range []struct {
		comm, path string
		typ        ebpf.EventType
	}{
		{"ssh", "id_ed25519", ebpf.EventOpen}, {"ssh", "id_ed25519", ebpf.EventRead},
		{"ssh-agent", "id_ed25519", ebpf.EventRead}, {"code", "config", ebpf.EventStat},
		{"python3", "known_hosts", ebpf.EventOpen},
	} {
		fe.monitors[0] <- ebpf.FileEvent{PID: uint32(4000 + i), Comm: ev.comm, Path: filepath.Join(ssh, ev.path), //nolint:gosec // test
			Type: ev.typ, Timestamp: now + int64(i)*int64(time.Millisecond)}
	}
	fe.guards[0] <- guard.GuardEvent{FileEvent: ebpf.FileEvent{PID: 4242, Comm: "stealer", Type: ebpf.EventOpen,
		Path: filepath.Join(ssh, "id_ed25519"), Timestamp: now + int64(10*time.Millisecond)}, Blocked: true,
		Exe: guard.GuardInodeKey{Dev: 2049, Ino: 1311}}
	fe.guards[0] <- guard.GuardEvent{FileEvent: ebpf.FileEvent{PID: 4100, Comm: "ssh-agent", Type: ebpf.EventRead,
		Path: filepath.Join(ssh, "id_ed25519"), Timestamp: now + int64(11*time.Millisecond)}}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if c, _ := tg.Counts(); c.Observed+c.Allowed+c.Denied == 7 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("events never reached the target")
}

func save(t *testing.T, path string, w fyne.Window) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := png.Encode(f, w.Canvas().Capture()); err != nil {
		t.Fatal(err)
	}
}

type snapNet struct {
	mon   chan ebpf.NetEvent
	guard chan networkguard.NetGuardEvent
}

type snapNetMonitor struct{ ch chan ebpf.NetEvent }

func (m *snapNetMonitor) Start() error                      { return nil }
func (m *snapNetMonitor) Stop()                             {}
func (m *snapNetMonitor) Events() <-chan ebpf.NetEvent      { return m.ch }
func (m *snapNetMonitor) SetEventTypes([]ebpf.NetEventType) {}

type snapNetGuard struct {
	ch chan networkguard.NetGuardEvent
}

func (g *snapNetGuard) Start() error                              { return nil }
func (g *snapNetGuard) Stop()                                     {}
func (g *snapNetGuard) Events() <-chan networkguard.NetGuardEvent { return g.ch }

func (f *snapNet) engines() workbench.NetEngines {
	return workbench.NetEngines{
		NewMonitor: func([]ebpf.BinaryEntry) (repository.NetworkMonitorRepository, error) {
			f.mon = make(chan ebpf.NetEvent, 64)
			return &snapNetMonitor{ch: f.mon}, nil
		},
		NewGuard: func(workbench.NetGuardConfig, repository.NetworkGuardRepository) (repository.NetworkGuardRepository, error) {
			f.guard = make(chan networkguard.NetGuardEvent, 64)
			return &snapNetGuard{ch: f.guard}, nil
		},
		Infra: func() ([]string, error) { return []string{"/usr/lib/systemd/systemd-resolved"}, nil },
		Hash:  func(p string) (ebpf.BinaryEntry, error) { return snapEntry(p), nil },
		Self:  func() (string, error) { return "/usr/local/bin/app-listener-gui", nil },
	}
}

func snapEntry(path string) ebpf.BinaryEntry {
	return ebpf.EntryWithHash(path, [32]byte{byte(len(path)), 0x5e, 0x77})
}

// fillNetwork watches two programs, starts a whitelist and feeds a little traffic.
func fillNetwork(t *testing.T, s *shell, f *snapNet) {
	t.Helper()
	curl, firefox := snapEntry("/usr/bin/curl"), snapEntry("/usr/lib/firefox/firefox")
	if err := s.network.Watch([]ebpf.BinaryEntry{curl, firefox}); err != nil {
		t.Fatal(err)
	}
	if err := s.network.Apply(workbench.NetPolicy{Mode: workbench.GuardWhitelist, Binaries: []ebpf.BinaryEntry{firefox},
		AutoInfra: true, Throttle: true}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixNano()
	at := func(i int) int64 { return now + int64(i)*int64(time.Millisecond) }
	f.mon <- ebpf.NetEvent{PID: 5100, Comm: "firefox", Type: ebpf.NetDNS, Protocol: 17,
		SrcAddr: "10.0.0.7:51122", DstAddr: "127.0.0.53:53", Timestamp: at(0)}
	f.mon <- ebpf.NetEvent{PID: 5100, Comm: "firefox", Type: ebpf.NetConnect, Protocol: 6,
		SrcAddr: "10.0.0.7:40112", DstAddr: "140.82.121.4:443", Timestamp: at(1)}
	f.mon <- ebpf.NetEvent{PID: 5100, Comm: "firefox", Type: ebpf.NetSend, Protocol: 6, Size: 517,
		SrcAddr: "10.0.0.7:40112", DstAddr: "140.82.121.4:443", Timestamp: at(2)}
	f.mon <- ebpf.NetEvent{PID: 5201, Comm: "curl", Type: ebpf.NetConnect, Protocol: 6,
		SrcAddr: "10.0.0.7:40200", DstAddr: "93.184.215.14:80", Timestamp: at(3)}
	f.guard <- networkguard.NetGuardEvent{NetEvent: ebpf.NetEvent{PID: 5201, Comm: "curl", Type: ebpf.NetConnect,
		Protocol: 6, DstAddr: "93.184.215.14:80", Timestamp: at(4)}, Blocked: true}
	f.guard <- networkguard.NetGuardEvent{NetEvent: ebpf.NetEvent{PID: 5300, Comm: "node", Type: ebpf.NetConnect,
		Protocol: 6, DstAddr: "104.16.0.35:443", Timestamp: at(5)}, Blocked: true, Reason: "ld-preload"}
	f.guard <- networkguard.NetGuardEvent{NetEvent: ebpf.NetEvent{PID: 5100, Comm: "firefox", Type: ebpf.NetConnect,
		Protocol: 6, DstAddr: "140.82.121.4:443", Timestamp: at(6)}}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if c, _ := s.network.Counts(); c.Observed+c.Allowed+c.Denied == 7 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("network events never arrived")
}

// snapInstall renders the Install page with a staged build, a run in progress, a failed run and a
// prompt.
func snapInstall(t *testing.T, s *shell, prefix string) {
	t.Helper()
	ip := newInstallPage(s)
	s.install = ip
	s.views[pageInstall] = ip.view()
	s.show(pageInstall)
	ip.bin = &stagedBinary{path: "/tmp/app-listener-gui-81723/app-listener", sha: strings.Repeat("3fa9c0d1", 8),
		tag: "v0.3.0", guiPath: "/tmp/app-listener-gui-81723/app-listener-gui", guiSha: strings.Repeat("9be0a412", 8)}
	ip.present = installedBinary{present: true, version: "v0.3.0", sha: "ff", guiVersion: "v0.2.9"}
	ip.daemonUp = true
	ip.renderBinary()
	s.win.Resize(fyne.NewSize(1280, 2450)) // the whole overview, actions and uninstall included
	save(t, prefix+"Overview.png", s.win)
	s.win.Resize(fyne.NewSize(1280, 820))

	ip.run.start("Install wizard", "shield-check")
	ip.show(ip.run.root)
	for _, st := range []string{"Stopping the daemon", "Deploying the binary and the master key",
		"Choosing what to protect", "Encrypting"} {
		ip.run.stage(st)
	}
	now := time.Now()
	for i, l := range []logLine{
		{level: log.InfoLevel, text: "daemon stopped"},
		{level: log.InfoLevel, text: "binary is installed: /usr/local/sbin/app-listener"},
		{level: log.WarnLevel, text: "~/.config/Code: general-purpose tools whitelisted (python3)"},
		{level: log.InfoLevel, text: "migrating /home/user/.ssh into an encrypted directory"},
	} {
		l.at = now.Add(time.Duration(i) * time.Second)
		ip.run.appendLog(l)
	}
	ip.run.progress("Encrypting /home/user/.ssh", 0.42)
	save(t, prefix+"Run.png", s.win)

	ip.run.finish(errors.New("filesystem /home is not fscrypt-ready: run `fscrypt setup /home`"), false)
	save(t, prefix+"Failed.png", s.win)

	ui := &installUI{s: s, run: ip.run}
	ui.showMultiSelect("Which users should be protected?", "Their catalog folders are probed next.",
		[]wizard.Choice{{Label: "alice (/home/alice)", Selected: true}, {Label: "bob (/home/bob)"}},
		func(multiAnswer) {})
	save(t, prefix+"Prompt.png", s.win)
	s.win.Canvas().Overlays().Top().Hide()
}

// snapUpdate renders the Update page with a newer release, a run and the changelog prompt.
func snapUpdate(t *testing.T, s *shell, prefix string) {
	t.Helper()
	up := newUpdatePage(s)
	s.update = up
	s.views[pageUpdate] = up.view()
	s.show(pageUpdate)
	up.present = installedBinary{present: true, version: "v0.3.0"}
	up.daemonUp, up.loaded = true, true
	up.latest[false] = &latestRelease{tag: "v0.4.0", newer: true}
	up.renderStatus()
	s.setUpdateAvailable("v0.4.0", true)
	save(t, prefix+"Overview.png", s.win)
	s.setUpdateAvailable("", false)
	snapCatalog(t, s, prefix)

	up.run.start("Update: Latest stable release", "arrow-clockwise")
	up.show(up.run.root)
	for _, st := range []string{"Checking the installed version", "Looking up the latest stable release",
		"Downloading and verifying v0.4.0"} {
		up.run.stage(st)
	}
	up.run.appendLog(logLine{level: log.InfoLevel, at: time.Now(), text: "latest stable release: v0.4.0"})
	up.run.progress("Downloading app-listener", 0.63)
	save(t, prefix+"Run.png", s.win)

	ui := &installUI{s: s, run: up.run}
	ui.showText("Changelog up to v0.4.0", "## v0.4.0\n\n- gui: updater page\n- guard: fixes", func() {})
	save(t, prefix+"Changelog.png", s.win)
	s.win.Canvas().Overlays().Top().Hide()
}

// snapCatalog renders the catalog card with a release waiting, and its review.
func snapCatalog(t *testing.T, s *shell, prefix string) {
	t.Helper()
	c := s.catalog
	c.st = &editbackend.CatalogStatus{InUse: "1.1.0", BuiltIn: "1.0.0", Updates: "auto", CheckedAt: time.Now(),
		Stored: []editbackend.CatalogRelease{{Version: "1.2.0", State: "staged", Note: "it allows 2 more thing(s) on this host"}}}
	c.render()
	save(t, prefix+"Catalog.png", s.win)
	c.confirm(&editbackend.CatalogOffer{From: "1.1.0", Version: "1.2.0", Changes: 4, Gains: []string{
		"Discord: %HOME%/.config/discord/*/DiscordPTB may do everything", "gh: launch rule dropped: auth token"}})
	save(t, prefix+"CatalogReview.png", s.win)
	s.win.Canvas().Overlays().Top().Hide()
}

// snapDaemonLogs renders the Daemon page's Logs tab over sample journal lines.
func snapDaemonLogs(t *testing.T, s *shell, prefix string) {
	t.Helper()
	prev := followJournal
	followJournal = func(ctx context.Context, _ journal.Options, _ func(journal.Entry)) error {
		<-ctx.Done()
		return nil
	}
	daemonEUID = func() int { return 0 }
	t.Cleanup(func() { followJournal, daemonEUID = prev, os.Geteuid })
	s.show(pageDaemon)
	s.daemon.logs.renderClear()
	d := s.daemon
	d.tabs.SelectIndex(1)
	at := time.Date(2026, 12, 18, 9, 41, 0, 0, time.Local)
	var es []journal.Entry
	for i, text := range []string{
		"Started app-listener-daemon.service.",
		"guard attached for /home/alice/.ssh (whitelist: 3 binaries)",
		"DAEMON ALLOWED  op=OPEN  comm=ssh  pid=4120  uid=alice  resource=/home/alice/.ssh  path=/home/alice/.ssh/id_ed25519",
		"DAEMON DENIED  op=OPEN  comm=python3  commFullPath=/usr/bin/python3.13  pid=4188  uid=alice  " +
			"resource=/home/alice/.ssh  path=/home/alice/.ssh/id_ed25519",
		"catalog refresh: nothing changed",
		"DAEMON DENIED-REPEAT  op=PTRACE  comm=gdb  commFullPath=/usr/bin/gdb  pid=4301  " +
			"resource=/home/alice/.mozilla  path=/proc/2210/mem  repeats=12  window=1m0s",
	} {
		level := log.InfoLevel
		if strings.Contains(text, "DENIED") {
			level = log.WarnLevel
		}
		es = append(es, journal.Entry{Time: at.Add(time.Duration(i) * 7 * time.Second), Level: level, Text: text})
	}
	es = append(es, journal.Entry{Time: at.Add(time.Minute), Level: log.ErrorLevel, Text: "reload failed: " +
		"daemon.conf line 12: unknown directive"})
	d.logs.append(es)
	save(t, prefix+"Logs.png", s.win)
	d.logs.blocked.SetChecked(true)
	d.logs.table.Select(widget.TableCellID{Row: 0, Col: 0})
	save(t, prefix+"Logs-Blocked.png", s.win)
	d.logs.blocked.SetChecked(false)
	d.tabs.SelectIndex(0)
	d.logs.stop()
}

func snapProtected(t *testing.T, s *shell, link *fakeLink, prefix string) {
	t.Helper()
	s.show(pageProtected)
	p := s.protect
	save(t, prefix+"Overview.png", s.win)

	p.link = link
	p.s.authenticate(link, "Edit protected files", p.timeoutSec(), p.finish, func([]string) {})
	save(t, prefix+"Password.png", s.win)
	s.win.Canvas().Overlays().Top().Hide()

	v := newEditView(p, link, "/home/alice/.ssh", true, false)
	p.show(v.root)
	v.start()
	v.tree.Select("config")
	test.Type(v.editor, "# edited\n")
	save(t, prefix+"Edit.png", s.win)
	v.onEnded("the daemon ended the live session (idle timeout or reload) — saves made before it are kept, " +
		"later ones were not written")
	save(t, prefix+"Edit-Ended.png", s.win)

	off := newEditView(p, link, "/home/alice/.gnupg", false, false)
	p.show(off.root)
	off.start()
	save(t, prefix+"Edit-Offline.png", s.win)

	p.show(p.over)
	p.link = nil
	p.startForward()
	save(t, prefix+"Forward-Form.png", s.win)
	fv := newForwardView(p, link, []string{"/home/alice/.ssh"}, []string{"/usr/bin/vim"}, true, []string{"OPEN", "READ"})
	p.show(fv.root)
	for i, op := range []string{"OPEN", "READ", "STAT", "WRITE"} {
		fv.add(&editbackend.Event{Time: time.Date(2026, 10, 17, 9, 30, i, 0, time.UTC), PID: 4242, UID: 1000,
			Comm: "vim", Op: op, Path: "/home/alice/.ssh/config", Allowed: op != "WRITE"})
	}
	save(t, prefix+"Forward-Active.png", s.win)

	cv := newConfigView(p, link, []byte("[/home/alice/.ssh]\nmode = whitelist\nbinaries = /usr/bin/ssh\n"))
	p.show(cv.root)
	save(t, prefix+"Config.png", s.win)
	p.openConfig(link, []byte("[watch \"/home/alice/.ssh\"]\nneed_encryption: true\n\"/usr/bin/ssh\"\n\"/usr/bin/node\"\n"),
		func(conf string) (string, error) {
			return strings.Replace(conf, "need_encryption: true\n\"/usr/bin/ssh\"\n\"/usr/bin/node\"\n",
				"# reviewed: \"/usr/bin/node\" none\nneed_encryption: true\n\"/usr/bin/ssh\"\n", 1), nil
		})
	save(t, prefix+"Config-Rule.png", s.win)
	s.win.Canvas().Overlays().Top().Hide()
	p.show(p.over)
}

// TestForensicsSnapshots renders the Forensics page's session at three window sizes, over a small
// finding and one the size a build tool makes: the list, a finding's tabs with and without the side
// panel, a pivot and the export dialogs.
func TestForensicsSnapshots(t *testing.T) {
	dir := e2eDir(t, "APPLISTENER_GUI_SNAPSHOTS")
	for _, v := range []fyne.ThemeVariant{theme.VariantDark, theme.VariantLight} {
		for _, f := range []*doc.Finding{snapFinding(), viewtest.LargeFinding()} {
			name := []string{"dark", "light"}[v] + "-Forensics-" + map[bool]string{true: "Large", false: "Small"}[len(f.Timeline) > 100]
			t.Run(name, func(t *testing.T) {
				link := newForensicsLink()
				link.finding = f
				if len(f.Timeline) < 100 {
					f.SuggestedRule = "In the 6 days of baseline it was seen in, /usr/bin/node never used /home/alice/.ssh: " +
						"remove /usr/bin/node in [watch /home/alice/.ssh]. A use rarer than that would be denied too."
					f.RuleEdits = []doc.RuleEdit{{Section: "/home/alice/.ssh", Line: "/usr/bin/node"}}
				}
				s, _ := forensicsShell(t, link)
				s.app.Settings().SetTheme(&appTheme{variant: v})
				for _, size := range []fyne.Size{{Width: 860, Height: 600}, {Width: 1258, Height: 792}, {Width: 1280, Height: 820}} {
					s.win.Resize(size)
					snapSession(t, s, fmt.Sprintf("%s-%.0f-", filepath.Join(dir, name), size.Width))
				}
			})
		}
	}
}

func snapSession(t *testing.T, s *shell, prefix string) {
	t.Helper()
	s.show(pageForensics)
	p := s.forensics
	// Earlier snapshots leave hidden dialogs in s.dialogs: confirm only the password prompt.
	stale := maps.Clone(s.dialogs)
	p.open()
	save(t, prefix+"Password.png", s.win)
	for d := range s.dialogs {
		if _, old := stale[d]; !old {
			d.(interface{ Confirm() }).Confirm()
		}
	}
	save(t, prefix+"List.png", s.win)
	p.groupBtn.OnTapped()
	save(t, prefix+"Groups.png", s.win)
	p.openRow(0)
	save(t, prefix+"Group.png", s.win)
	p.groupBtn.OnTapped()
	p.listPane.begin("opening finding 407")
	save(t, prefix+"Loading.png", s.win)
	p.listPane.cancel()
	p.findings.Select(widget.TableCellID{Row: 0, Col: 0})
	a := p.activity
	for i, tab := range []string{"Overview", "Graph", "Timeline"} {
		a.tabs.SelectIndex(i)
		save(t, prefix+tab+".png", s.win)
	}
	a.table.OnSelected(widget.TableCellID{Row: len(a.events) - 2})
	save(t, prefix+"Timeline-Selected.png", s.win)
	a.tabs.SelectIndex(0)
	a.showEvidence(p.cur.Reasons[0].Text, p.cur.Reasons[0].Evidence)
	save(t, prefix+"Overview-Evidence.png", s.win)
	a.insp.show.OnTapped()
	a.graph.cited.OnTapped()
	save(t, prefix+"Graph-Selected.png", s.win)
	a.graph.flow.fit()
	save(t, prefix+"Graph-Fit.png", s.win)
	a.insp.pivot.OnTapped()
	save(t, prefix+"Pivot.png", s.win)
	p.showScreen(p.findingRoot)
	p.exportDialog()
	save(t, prefix+"Export.png", s.win)
	s.win.Canvas().Overlays().Top().Hide()
	p.exportDatasetDialog()
	save(t, prefix+"ExportDataset.png", s.win)
	s.win.Canvas().Overlays().Top().Hide()
	p.end()
}

// TestForensicsModelsSnapshots renders the Models tab, the training screen at each step and a job's
// progress over the findings, at three window sizes.
func TestForensicsModelsSnapshots(t *testing.T) {
	dir := e2eDir(t, "APPLISTENER_GUI_SNAPSHOTS")
	for _, v := range []fyne.ThemeVariant{theme.VariantDark, theme.VariantLight} {
		name := []string{"dark", "light"}[v] + "-Models"
		t.Run(name, func(t *testing.T) {
			for _, size := range []fyne.Size{{Width: 860, Height: 600}, {Width: 1258, Height: 792}, {Width: 1280, Height: 820}} {
				link := newModelsLink()
				s, p := openModels(t, link)
				s.app.Settings().SetTheme(&appTheme{variant: v})
				s.win.Resize(size)
				snap := func(state string) {
					save(t, fmt.Sprintf("%s-%.0f-%s.png", filepath.Join(dir, name), size.Width, state), s.win)
				}
				snap("List")
				p.models.testSelect("laptop-abababab")
				snap("Selected")
				p.models.trainBtn.OnTapped()
				snap("Train")
				p.models.datasetSel.SetSelectedIndex(1)
				p.models.reviewBtn.OnTapped()
				p.models.checks[1].SetChecked(true)
				snap("Review")
				p.models.trainGo.OnTapped()
				snap("Trained")
				p.showList()
				finish := heldJob(t, link, p)
				snap("Running")
				p.showList()
				p.tabs.SelectIndex(0)
				snap("Running-Findings")
				p.models.stripBtn.OnTapped()
				finish()
			}
		})
	}
}

func snapTrustRows() []editbackend.TrustRow {
	seen := time.Date(2026, 10, 28, 9, 12, 0, 0, time.UTC)
	return []editbackend.TrustRow{
		{Line: "/home/alice/.local/bin/gh", Resolved: "/home/alice/.local/bin/gh", Resources: "/home/alice/.config/gh",
			SeenAt: seen, SHA256: "9f2c4e1b7a0d3c58e6f1a2b4c7d9e0f3a5b8c1d4e7f0a3b6c9d2e5f8a1b4c7d0", HasStat: true,
			UID: 1000, Mode: 0o755, ModTime: seen.Add(-time.Hour)},
		{Line: "/opt/discord/Discord", Resolved: "/opt/discord/Discord", Resources: "/home/alice/.config/discord",
			SeenAt: seen.Add(time.Minute), SHA256: "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809",
			Skip: "changed again since the daemon refused it (now 77aa…): reload the daemon to have it judged again"},
	}
}
