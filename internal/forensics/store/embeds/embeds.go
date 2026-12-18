// Package embeds holds the store package's embedded migrations.
package embeds

import (
	"embed"
	"io/fs"
)

//go:embed schema/*.sql
var schema embed.FS

// Schema holds the migrations as schema/NNN_*.sql.
func Schema() fs.FS { return schema }
