// Package migrations embeds the SQL files into the binary.
package migrations

import (
	"embed"
)

//go:embed *.up.sql
var Files embed.FS

//go:embed seed.sql
var Seed string
