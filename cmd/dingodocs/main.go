// Command dingodocs is the single binary: HTTP server, migrations and CLI.
//
//	dingodocs serve                  # HTTP server (PORT, HOSTNAME); DINGODOCS_MIGRATE_ON_SERVE=true migrates first
//	dingodocs migrate                # apply embedded migrations (drizzle-compatible)
//	dingodocs migrate status         # list pending migrations
//	dingodocs verify-report-exports  # audit stored report exports against report_versions metadata/content
//	dingodocs verify-evidence        # audit stored evidence objects against database metadata/checksums
//	dingodocs check-cvss-scores      # list findings whose CVSS score differs from their vector
//	dingodocs siem-resend            # queue audit events again that SIEM delivery has given up
//	dingodocs <tooling cmd>          # export-findings | import-findings | export-templates | gate | seed | mcp
package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"dingodocs/internal/app/authcore"
	"dingodocs/internal/app/findings"
	"dingodocs/internal/app/integrationsops"
	"dingodocs/internal/app/reports"
	"dingodocs/internal/app/tooling"
	"dingodocs/internal/audit"
	"dingodocs/internal/config"
	"dingodocs/internal/db"
	"dingodocs/internal/db/migrate"
	"dingodocs/internal/db/migrations"
	"dingodocs/internal/logx"
	"dingodocs/internal/server"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func usage() error {
	names := "serve, migrate, verify-report-exports, verify-evidence, check-cvss-scores, erase-client, siem-resend, reencrypt-auth-secrets"
	for _, c := range tooling.Commands() {
		names += ", " + c.Name
	}
	return fmt.Errorf("usage: dingodocs <command> [args]\ncommands: %s", names)
}

func known(command string) bool {
	if command == "serve" || command == "migrate" || command == "verify-report-exports" || command == "verify-evidence" || command == "check-cvss-scores" || command == "erase-client" || command == "siem-resend" || command == "reencrypt-auth-secrets" {
		return true
	}
	for _, c := range tooling.Commands() {
		if c.Name == command {
			return true
		}
	}
	return false
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usage()
	}
	// AWS Marketplace builds check the entitlement before any gated command
	// does anything (the Node image's entrypoint ran the enforcer before
	// `exec "$@"`), and return the seat before exiting. No-op otherwise.
	var licence *integrationsops.Licence
	if known(args[0]) && integrationsops.LicenceGated(args[0]) {
		licence = integrationsops.EnforceLicence(ctx, os.Getenv)
		defer licence.Release()
	}
	switch args[0] {
	case "serve":
		return serve(ctx, licence)
	case "migrate":
		return runMigrate(ctx, args[1:])
	case "verify-report-exports":
		return runVerifyReportExports(ctx, args[1:])
	case "erase-client":
		return runClientErasure(ctx, args[1:])
	case "verify-evidence":
		return runVerifyEvidence(ctx, args[1:])
	case "siem-resend":
		return runResendSIEM(ctx, args[1:])
	case "check-cvss-scores":
		return runCheckCvssScores(ctx, args[1:])
	case "reencrypt-auth-secrets":
		return runReencryptAuthSecrets(ctx, args[1:])
	case "-h", "--help", "help":
		return usage()
	}
	for _, c := range tooling.Commands() {
		if c.Name == args[0] {
			return c.Run(ctx, args[1:])
		}
	}
	return usage()
}

func parseMigrateArgs(args []string) (statusOnly bool, err error) {
	switch len(args) {
	case 0:
		return false, nil
	case 1:
		if args[0] == "status" {
			return true, nil
		}
	}
	return false, errors.New("usage: dingodocs migrate [status]")
}

func runMigrate(ctx context.Context, args []string) error {
	statusOnly, err := parseMigrateArgs(args)
	if err != nil {
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	migrationURL := strings.TrimSpace(cfg.Get("MIGRATION_DATABASE_URL"))
	if migrationURL == "" {
		migrationURL = cfg.DatabaseURL
	}
	if migrationURL == "" {
		return errors.New("MIGRATION_DATABASE_URL or DATABASE_URL is not set")
	}
	database, err := db.Open(ctx, migrationURL, cfg.Production)
	if err != nil {
		return err
	}
	defer database.Close()
	if statusOnly {
		pending, err := migrate.Pending(ctx, database.Pool, migrations.FS)
		if err != nil {
			return err
		}
		if len(pending) == 0 {
			fmt.Println("Database is up to date")
		}
		for _, tag := range pending {
			fmt.Println("pending", tag)
		}
		return nil
	}
	result, err := migrate.Run(ctx, database.Pool, migrations.FS)
	if err != nil {
		return err
	}
	// Same final line as scripts/run-migrations.ts.
	logx.Info("db.migrations.applied", map[string]any{"applied": len(result.Applied)})
	fmt.Println("Database migrations applied")
	return nil
}

func runVerifyReportExports(ctx context.Context, args []string) error {
	opts, help, err := reports.ParseVerifyExportsArgs(args)
	if err != nil {
		return err
	}
	if help {
		_, _ = fmt.Fprint(os.Stdout, reports.VerifyExportsUsage())
		return nil
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	migrationURL := strings.TrimSpace(cfg.Get("MIGRATION_DATABASE_URL"))
	if migrationURL == "" {
		migrationURL = cfg.DatabaseURL
	}
	if migrationURL == "" {
		return errors.New("MIGRATION_DATABASE_URL or DATABASE_URL is not set")
	}
	database, err := db.Open(ctx, migrationURL, cfg.Production)
	if err != nil {
		return err
	}
	defer database.Close()
	deps := server.NewDeps(ctx, cfg, database)
	if err := server.Provide(deps); err != nil {
		return err
	}
	result, err := reports.VerifyExports(ctx, database, deps.Storage, opts, os.Stdout)
	if err != nil {
		return err
	}
	if result.IssueCount > 0 {
		return fmt.Errorf("verify-report-exports found %d discrepancy(ies)", result.IssueCount)
	}
	return nil
}

func runVerifyEvidence(ctx context.Context, args []string) error {
	opts, help, err := findings.ParseVerifyEvidenceArgs(args)
	if err != nil {
		return err
	}
	if help {
		_, _ = fmt.Fprint(os.Stdout, findings.VerifyEvidenceUsage())
		return nil
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	migrationURL := strings.TrimSpace(cfg.Get("MIGRATION_DATABASE_URL"))
	if migrationURL == "" {
		migrationURL = cfg.DatabaseURL
	}
	if migrationURL == "" {
		return errors.New("MIGRATION_DATABASE_URL or DATABASE_URL is not set")
	}
	database, err := db.Open(ctx, migrationURL, cfg.Production)
	if err != nil {
		return err
	}
	defer database.Close()
	deps := server.NewDeps(ctx, cfg, database)
	if err := server.Provide(deps); err != nil {
		return err
	}
	result, err := findings.VerifyEvidence(ctx, database, deps.Storage, opts, os.Stdout)
	if err != nil {
		return err
	}
	if result.IssueCount > 0 {
		return fmt.Errorf("verify-evidence found %d discrepancy(ies)", result.IssueCount)
	}
	return nil
}

func runCheckCvssScores(ctx context.Context, args []string) error {
	opts, help, err := findings.ParseCheckCvssArgs(args)
	if err != nil {
		return err
	}
	if help {
		_, err := fmt.Fprint(os.Stdout, findings.CheckCvssUsage())
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	url := strings.TrimSpace(cfg.Get("MIGRATION_DATABASE_URL"))
	if url == "" {
		url = cfg.DatabaseURL
	}
	if url == "" {
		return errors.New("MIGRATION_DATABASE_URL or DATABASE_URL is not set")
	}
	database, err := db.Open(ctx, url, cfg.Production)
	if err != nil {
		return err
	}
	defer database.Close()
	_, err = findings.CheckCvssScores(ctx, database, opts, os.Stdout)
	return err
}

func runResendSIEM(ctx context.Context, args []string) error {
	for _, a := range args {
		if a == "-h" || a == "--help" {
			_, err := fmt.Fprint(os.Stdout, audit.ResendSIEMUsage)
			return err
		}
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if cfg.DatabaseURL == "" {
		return errors.New("DATABASE_URL is not set")
	}
	database, err := db.Open(ctx, cfg.DatabaseURL, cfg.Production)
	if err != nil {
		return err
	}
	defer database.Close()
	return audit.RunResendSIEM(ctx, server.NewDeps(ctx, cfg, database).Audit, args, os.Stdout)
}

func runReencryptAuthSecrets(ctx context.Context, args []string) error {
	opts, help, err := authcore.ParseReencryptArgs(args)
	if err != nil {
		return err
	}
	if help {
		_, _ = fmt.Fprint(os.Stdout, authcore.ReencryptAuthSecretsUsage())
		return nil
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if cfg.DatabaseURL == "" {
		return errors.New("DATABASE_URL is not set")
	}
	if err := authcore.ValidateReencryptConfig(cfg); err != nil {
		return err
	}
	database, err := db.Open(ctx, cfg.DatabaseURL, cfg.Production)
	if err != nil {
		return err
	}
	defer database.Close()
	report, err := authcore.ReencryptAuthSecrets(ctx, database, cfg.AuthSecret, cfg.PreviousAuthSecret, opts, os.Stdout)
	if err != nil {
		return err
	}
	if !cfg.Production && strings.TrimSpace(cfg.Get("INTEGRATION_ENCRYPTION_KEY")) == "" {
		// integrationcrypto falls back to BETTER_AUTH_SECRET outside production.
		fmt.Fprintln(os.Stderr, "INTEGRATION_ENCRYPTION_KEY is not set, so stored integration credentials were encrypted with the earlier BETTER_AUTH_SECRET. This command does not change them. Set INTEGRATION_ENCRYPTION_KEY to that earlier secret, or enter the credentials again.")
	}
	if report.TotalFailed > 0 {
		return fmt.Errorf("reencrypt-auth-secrets failed on %d field(s), see failedRows and nextSteps in the report", report.TotalFailed)
	}
	return nil
}

func serve(ctx context.Context, licence *integrationsops.Licence) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if err := cfg.ValidateForServe(); err != nil {
		return err
	}
	for _, w := range cfg.ProductionWarnings() {
		logx.Warn(w.Event, w.Fields)
	}
	if !cfg.Production && cfg.PreviousAuthSecret != "" {
		logx.Warn("config.previous_auth_secret_configured", map[string]any{
			"detail": "BETTER_AUTH_PREVIOUS_SECRET is set for secret rotation; remove it once re-encryption is complete and old sessions have expired",
		})
	}
	database, err := db.Open(ctx, cfg.DatabaseURL, cfg.Production)
	if err != nil {
		return err
	}
	defer database.Close()
	if cfg.MigrateOnServe {
		migrationURL := strings.TrimSpace(cfg.Get("MIGRATION_DATABASE_URL"))
		if migrationURL != "" && migrationURL != cfg.DatabaseURL {
			migDB, err := db.Open(ctx, migrationURL, cfg.Production)
			if err != nil {
				return fmt.Errorf("migrate on serve (MIGRATION_DATABASE_URL): %w", err)
			}
			_, migErr := migrate.Run(ctx, migDB.Pool, migrations.FS)
			migDB.Close()
			if migErr != nil {
				return fmt.Errorf("migrate on serve: %w", migErr)
			}
		} else if _, err := migrate.Run(ctx, database.Pool, migrations.FS); err != nil {
			return fmt.Errorf("migrate on serve: %w", err)
		}
	}
	rlsCtx, cancelRLS := context.WithTimeout(ctx, 5*time.Second)
	rlsActive, rlsErr := database.TenantRoleAvailable(rlsCtx)
	cancelRLS()
	if rlsErr != nil {
		logx.Warn("db.tenant_rls.probe_failed", map[string]any{"errorType": fmt.Sprintf("%T", rlsErr)})
	} else if rlsActive {
		logx.Info("db.tenant_rls.active", map[string]any{"role": db.TenantRole})
	}
	if cfg.Production {
		privCtx, cancelPriv := context.WithTimeout(ctx, 5*time.Second)
		roleName, isSuper, isOwner, hasMutable, privErr := database.CheckAuditTablePrivilege(privCtx)
		cancelPriv()
		if privErr != nil {
			logx.Warn("db.audit_table_privilege_probe_failed", map[string]any{"errorType": fmt.Sprintf("%T", privErr)})
		} else if isSuper || isOwner || hasMutable {
			logx.Warn("db.audit_table_owner_warning", map[string]any{
				"role":                roleName,
				"isSuperuser":         isSuper,
				"isOwner":             isOwner,
				"hasMutablePrivilege": hasMutable,
				"detail":              "DATABASE_URL connects as a superuser, owns audit_events, or holds UPDATE/DELETE/TRUNCATE privileges on audit_events; use a non-owner runtime role with SELECT and INSERT only on audit_events and run migrations with MIGRATION_DATABASE_URL",
			})
		}
	}
	deps := server.NewDeps(ctx, cfg, database)
	if err := server.Provide(deps); err != nil {
		return err
	}
	handler, err := server.New(deps, server.Domains)
	if err != nil {
		return err
	}
	server.ApplySessionLimits(ctx, deps)
	addr := net.JoinHostPort(cfg.Host, cfg.Port)
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	logx.Info("server.listening", map[string]any{"address": addr})
	revalCtx, cancelReval := context.WithCancel(ctx)
	defer cancelReval()
	licence.StartRevalidation(revalCtx)
	if err := integrationsops.Start(ctx, deps); err != nil {
		_ = listener.Close()
		return err
	}
	defer integrationsops.Stop(deps, 15*time.Second)
	var siemWorker *audit.SIEMWorker
	if cfg.Get("JOB_RUNTIME") != "disabled" {
		siemWorker = deps.Audit.StartSIEMWorker(ctx)
		defer siemWorker.Stop(10 * time.Second)
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(listener) }()
	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		logx.Info("server.shutdown", map[string]any{"reason": "signal"})
		shutdown, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		return srv.Shutdown(shutdown)
	}
}
