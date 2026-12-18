// Package embeds holds the report package's embedded assets.
package embeds

import _ "embed"

//go:embed report.html.tmpl
var reportHTML string

// ReportHTML is the html report's template source.
func ReportHTML() string { return reportHTML }
