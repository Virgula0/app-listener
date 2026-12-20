// Package embeds holds the report package's embedded assets.
package embeds

import _ "embed"

//go:embed report.html.tmpl
var reportHTML string

// ReportHTML is the html report's template source.
func ReportHTML() string { return reportHTML }

//go:embed dataset.html.tmpl
var datasetHTML string

// DatasetHTML is the dataset report's template source.
func DatasetHTML() string { return datasetHTML }
