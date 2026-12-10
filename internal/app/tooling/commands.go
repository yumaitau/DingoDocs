package tooling

import (
	"context"
	"errors"
	"fmt"
	"os"

	"dingodocs/internal/app/tooling/dotenv"
	"dingodocs/internal/app/tooling/mcp"
	"dingodocs/internal/app/tooling/seed"
	"dingodocs/internal/config"
	"dingodocs/internal/db"
)

func openDatabase(ctx context.Context) (*db.DB, *config.Config, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, nil, err
	}
	if cfg.DatabaseURL == "" {
		return nil, nil, errors.New("DATABASE_URL is not set")
	}
	database, err := db.Open(ctx, cfg.DatabaseURL, cfg.Production)
	if err != nil {
		return nil, nil, err
	}
	return database, cfg, nil
}

// runSeed is `dingodocs seed` (pnpm db:seed): src/db/seeds/index.ts. Its
// first line was `import "dotenv/config"`, so ./.env fills any variable the
// shell did not set (never overriding one).
func runSeed(ctx context.Context, _ []string) error {
	dotenv.Load(dotenv.OS, "")
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if cfg.Production {
		return seed.ErrProduction
	}
	database, _, err := openDatabase(ctx)
	if err != nil {
		return err
	}
	defer database.Close()
	if err := seed.Run(ctx, database, seed.Options{Production: cfg.Production}); err != nil {
		return err
	}
	fmt.Println(seed.Done)
	return nil
}

// runSeedTesterArmy is `dingodocs seed-testerarmy`
// (tests/testerarmy/support/seed.ts). Requires TESTERARMY_PASSWORD and a
// disposable loopback DATABASE_URL ending in _e2e.
func runSeedTesterArmy(ctx context.Context, _ []string) error {
	if err := seed.RequireDisposable(os.Getenv("DATABASE_URL")); err != nil {
		return err
	}
	password := os.Getenv("TESTERARMY_PASSWORD")
	if password == "" {
		return seed.ErrNoPassword
	}
	database, _, err := openDatabase(ctx)
	if err != nil {
		return err
	}
	defer database.Close()
	return seed.TesterArmy(ctx, database, password, nil)
}

// runStdioMCP is `dingodocs mcp` (pnpm mcp): src/mcp/server.ts.
func runStdioMCP(ctx context.Context, _ []string) error {
	client, err := mcp.FromEnvironment(os.Getenv)
	if err != nil {
		return err
	}
	return (&mcp.StdioServer{API: client, Stderr: os.Stderr}).Serve(ctx, os.Stdin, os.Stdout)
}
