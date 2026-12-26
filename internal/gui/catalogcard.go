//go:build gui

package gui

import (
	"fmt"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"github.com/Virgula0/app-listener/internal/binledger"
	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/editbackend"
	"github.com/Virgula0/app-listener/internal/logging"
)

// catalogCard is `app-listener update catalog` on the Update page. The catalogs are in binaries.db,
// sealed to the daemon's own binary, so all of it runs in the installed binary's edit-protected backend.
type catalogCard struct {
	s *shell
	// link is the open review's backend, which holds the offered catalog; nil when idle.
	link    backendLink
	probing bool

	st  *editbackend.CatalogStatus
	err error

	summary, updates, note *widget.Label
	checkBtn, backBtn      *handButton
	box                    *fyne.Container
}

func (c *catalogCard) view() fyne.CanvasObject {
	c.summary, c.updates, c.note = boldLabel(""), mutedText(""), warnText()
	c.checkBtn = newButton("Check", icon("arrow-clockwise"), func() {
		c.review(editbackend.OpCatalogCheck, "Looking for a new catalog…")
	})
	c.backBtn = newButton("Go back", nil, func() {
		c.review(editbackend.OpCatalogRollback, "Reading the catalog used before…")
	})
	c.box = container.NewVBox(
		container.NewBorder(nil, nil, nil, container.NewHBox(c.backBtn, c.checkBtn), c.summary), c.note,
		mutedText("The list of apps, folders, whitelists and launch rules has its own signed releases. A new one "+
			"is applied to the running daemon without a restart, its restrictions before any new access."),
		c.updates)
	c.render()
	c.probe()
	return newPanel(c.box)
}

// probe reads the state with a short-lived backend. The sidebar badge follows it even while the page
// isn't built.
func (c *catalogCard) probe() {
	if c.probing || c.link != nil || c.s.running() {
		return
	}
	c.probing = true
	var st *editbackend.CatalogStatus
	var err error
	c.s.background(func() {
		link, serr := c.s.startBackend()
		if serr != nil {
			err = serr
			return
		}
		defer link.Close()
		var m editbackend.Message
		if m, err = link.Call(&editbackend.Request{Op: editbackend.OpCatalogStatus}); err == nil {
			st = m.Catalog
		}
	}, func() {
		c.probing, c.st, c.err = false, st, err
		c.render()
		c.s.badgeUpdate()
	})
}

// waiting is the release that needs the user's yes, nil when there is none.
func (c *catalogCard) waiting() *editbackend.CatalogRelease {
	return c.stored(binledger.CatalogStaged)
}

func (c *catalogCard) stored(state binledger.CatalogState) *editbackend.CatalogRelease {
	if c.st == nil {
		return nil
	}
	for i := range c.st.Stored {
		if c.st.Stored[i].State == string(state) {
			return &c.st.Stored[i]
		}
	}
	return nil
}

func (c *catalogCard) render() {
	if c.summary == nil {
		return // not built yet
	}
	defer c.box.Refresh() // a child's visibility change doesn't relayout its parent
	c.checkBtn.Disable()
	c.backBtn.Disable()
	switch {
	case c.err != nil:
		c.summary.SetText("Unavailable")
		c.updates.SetText("")
		setWarn(c.note, logging.SanitizeText(c.err.Error()))
		return
	case c.st == nil:
		c.summary.SetText("Reading the catalogs…")
		c.updates.SetText("")
		setWarn(c.note, "")
		return
	}
	c.summary.SetText("Catalog " + c.st.InUse + " in use")
	c.updates.SetText(c.updatesText())
	setWarn(c.note, c.noteText())
	if c.link == nil {
		c.checkBtn.Enable()
		if c.st.InUse != c.st.BuiltIn {
			c.backBtn.Enable()
		}
	}
}

func (c *catalogCard) updatesText() string {
	var b strings.Builder
	switch c.st.Updates {
	case daemonconfig.CatalogUpdatesAuto:
		b.WriteString("The daemon looks for a new one every day. It applies one that gives no program access here, and " +
			"asks for any other.")
	case daemonconfig.CatalogUpdatesNotify:
		b.WriteString("The daemon looks for a new one every day and always asks (catalog_updates: notify).")
	case daemonconfig.CatalogUpdatesOff:
		b.WriteString("The daemon doesn't look for new ones (catalog_updates: off).")
	}
	checked := "never"
	if !c.st.CheckedAt.IsZero() {
		checked = c.st.CheckedAt.Local().Format("2006-01-02 15:04")
	}
	fmt.Fprintf(&b, "\nBuilt into this version: %s. Last check: %s.", c.st.BuiltIn, checked)
	return strings.TrimSpace(b.String())
}

func (c *catalogCard) noteText() string {
	var lines []string
	add := func(format string, args ...any) {
		lines = append(lines, logging.SanitizeText(fmt.Sprintf(format, args...)))
	}
	if c.st.Damaged != "" {
		add("The updated catalog can't be used, so the built-in one is: %s. Check downloads it again.", c.st.Damaged)
	}
	if r := c.waiting(); r != nil {
		add("Catalog %s is available and waits for your yes: %s. Check shows what it changes.", r.Version, r.Note)
	}
	if r := c.stored(binledger.CatalogApproved); r != nil {
		why := r.Note
		if why == "" {
			why = "the daemon uses it from its next start or reload"
		}
		add("Catalog %s is approved: %s.", r.Version, why)
	}
	if r := c.stored(binledger.CatalogRejected); r != nil {
		add("Catalog %s was dropped here: %s.", r.Version, r.Note)
	}
	if c.st.CheckErr != "" {
		add("The last check failed: %s.", c.st.CheckErr)
	}
	return strings.Join(lines, "\n")
}

// blocked is why no review may start now ("" = one may): applying a catalog reloads the daemon.
func (c *catalogCard) blocked() string {
	switch {
	case c.s.running():
		return "Wait for the running installer, updater or daemon run to finish."
	case c.s.sessionOpen():
		return "Finish the open edit-protected session or review first: reloading the daemon would end it."
	}
	return ""
}

// review asks for op's offer and shows it; the backend stays open until the answer.
func (c *catalogCard) review(op, doing string) {
	if why := c.blocked(); why != "" {
		showInformation("App catalog", why, c.s.win)
		return
	}
	if why := c.s.guardsBlocking(); why != "" {
		showInformation("Guards are running", why, c.s.win)
		return
	}
	c.checkBtn.Disable()
	c.backBtn.Disable()
	c.summary.SetText(doing)
	var link backendLink
	var m editbackend.Message
	var err error
	c.s.background(func() {
		if link, err = c.s.startBackend(); err == nil {
			m, err = link.Call(&editbackend.Request{Op: op})
		}
	}, func() {
		c.link = link
		switch {
		case err != nil:
			c.end()
			c.s.showError("App catalog", err)
		case m.CatalogOffer == nil:
			c.end()
			text := "The catalog in use is the newest one."
			if m.CatalogBlocked != "" {
				text = "Catalog " + m.CatalogBlocked + " needs a newer app-listener: update it above first."
			}
			showInformation("App catalog", text, c.s.win)
		default:
			c.confirm(m.CatalogOffer)
		}
	})
}

func (c *catalogCard) confirm(o *editbackend.CatalogOffer) {
	title, button := "Use catalog "+o.Version+"?", "Use it"
	if o.Rollback {
		title, button = "Go back to catalog "+o.Version+"?", "Go back"
	}
	d := dialog.NewCustomConfirm("App catalog", button, "Cancel", scrollable(offerBody(title, o)), func(ok bool) {
		if !ok {
			c.end()
			return
		}
		c.use(o.Version)
	}, c.s.win)
	c.s.showSized(d, fyne.NewSize(680, 460))
}

func offerBody(title string, o *editbackend.CatalogOffer) fyne.CanvasObject {
	body := container.NewVBox(promptBody(title, fmt.Sprintf("From catalog %s, %d change(s).", o.From, o.Changes)))
	if o.Dropped != "" {
		body.Add(warnLabel("It was dropped on this host before: " + logging.SanitizeText(o.Dropped)))
	}
	if len(o.Gains) == 0 {
		body.Add(widget.NewLabel("No program gains access to what this host guards."))
		return body
	}
	gains := make([]string, len(o.Gains))
	for i, g := range o.Gains {
		gains[i] = "+ " + logging.SanitizeText(g)
	}
	body.Add(boldLabel("On this host it allows more:"))
	body.Add(selectable(strings.Join(gains, "\n")))
	return body
}

func (c *catalogCard) use(version string) {
	link := c.link
	c.summary.SetText("Applying catalog " + version + "…")
	var m editbackend.Message
	var err error
	c.s.background(func() {
		m, err = link.Call(&editbackend.Request{Op: editbackend.OpCatalogUse, Version: version})
	}, func() {
		c.end()
		switch {
		case err != nil:
			c.s.showError("App catalog", err)
		case m.CatalogApplied:
			showInformation("App catalog", "Catalog "+version+" is in use. A program that was running before it "+
				"gained access here is refused until you restart it.", c.s.win)
		default:
			showInformation("App catalog", "Catalog "+version+" is stored: the daemon uses it from its next start.", c.s.win)
		}
	})
}

// end closes the review's backend, then reads the state again.
func (c *catalogCard) end() {
	link := c.link
	c.link = nil
	c.render()
	if link == nil {
		c.probe()
		return
	}
	c.s.background(link.Close, c.probe)
}
