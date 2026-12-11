// Package migrations embeds the SQL migration files into the binary, so the
// deployed image can migrate without shipping a separate folder.
package migrations

import "embed"

//go:embed *.sql
var FS embed.FS
