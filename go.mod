module dingodocs

go 1.26.0

// Go route handlers (src/app/**/route.go) and the packages under internal/
// build as one module. Keep the toolchain away from JavaScript dependencies
// and build output, some of which ship stray .go files.
ignore (
	./.next
	./node_modules
	./web
)

require (
	github.com/jackc/pgx/v5 v5.13.0
	golang.org/x/crypto v0.61.0
	golang.org/x/text v0.45.0
)

require (
	github.com/go-chi/chi/v5 v5.5.0 // indirect
	github.com/go-pdf/fpdf v0.9.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.3 // indirect
	golang.org/x/sync v0.25.0 // indirect
)
