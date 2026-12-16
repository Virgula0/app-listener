//go:build gui

package gui

// Phosphor icon names and labels shared across pages.
const (
	iconShieldCheck = "shield-check"
	iconPulse       = "pulse"
	iconProhibit    = "prohibit"
	iconCPU         = "cpu"

	labelAllVerdicts = "All verdicts"
	labelDenied      = "Denied"
	labelAllowed     = "Allowed"
	labelEvents      = "Events"
	labelWhitelist   = "Whitelist"
	labelBlacklist   = "Blacklist"
	labelPID         = "PID"
	labelExecutable  = "Executable"
	labelProcesses   = "Processes"
	labelGuard       = "Guard"
	labelVerdict     = "Verdict"
	labelProcess     = "Process"
	labelTime        = "Time"
)

// unitFailed is systemd's failed unit state.
const unitFailed = "failed"
