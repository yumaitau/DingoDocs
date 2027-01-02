package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"strings"

	"dingodocs/internal/app/engagements"
	"dingodocs/internal/audit"
	"dingodocs/internal/config"
	"dingodocs/internal/db"
)

func runClientErasure(ctx context.Context, args []string) error {
	f := flag.NewFlagSet("erase-client", flag.ContinueOnError)
	org := f.String("org", "", "organisation UUID")
	client := f.String("client", "", "client UUID")
	confirm := f.String("confirm", "", "preview by default. Stop all servers and workers before confirming ERASE:<client UUID>")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if f.NArg() != 0 || !db.IsUUID(*org) || !db.IsUUID(*client) {
		return errors.New("usage: dingodocs erase-client --org UUID --client UUID [--confirm ERASE:UUID]")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if cfg.DatabaseURL == "" || cfg.GetDefault("STORAGE_PROVIDER", "local") != "local" {
		return errors.New("client erasure requires DATABASE_URL and local storage")
	}
	database, err := db.Open(ctx, cfg.DatabaseURL, cfg.Production)
	if err != nil {
		return err
	}
	defer database.Close()
	auditLogger := &audit.Logger{DB: database, SIEMWebhookURL: strings.TrimSpace(cfg.Get("SIEM_WEBHOOK_URL")), Production: cfg.Production}
	report, err := engagements.EraseClientWithAudit(ctx, database, auditLogger, cfg.Get("LOCAL_STORAGE_ROOT"), *org, *client, *confirm)
	if report.Status != "" {
		if writeErr := json.NewEncoder(os.Stdout).Encode(report); writeErr != nil {
			return writeErr
		}
	}
	if err != nil {
		return err
	}
	if *confirm != "" && report.Status != "completed" {
		return errors.New("erasure blocked, review holds, retention dates and running jobs")
	}
	return nil
}
