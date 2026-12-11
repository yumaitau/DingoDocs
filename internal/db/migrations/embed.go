// Package migrations embeds the SQL migrations. The *.sql files and
// meta/_journal.json are byte-identical copies of src/db/migrations (drizzle
// hashes the exact bytes). New migrations are added HERE and to
// meta/_journal.json; keep src/db/migrations in sync until the Next.js app is
// removed (TestEmbeddedMatchesDrizzleFolder enforces it while both exist).
package migrations

import "embed"

//go:embed *.sql meta/_journal.json
var FS embed.FS
