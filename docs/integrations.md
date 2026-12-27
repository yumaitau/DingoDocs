# Integration operations

Set `INTEGRATION_ENCRYPTION_KEY` to a separately managed high-entropy secret before creating webhooks, notification channels, or AI provider configuration. Back up and rotate it through a planned re-encryption procedure; losing it makes encrypted configuration unusable. Never expose it to the browser or through a client `VITE_` build variable.

Use service accounts for unattended scanners and personal tokens for user-owned CLI agents. Review key scopes regularly and revoke unused keys. To rotate a service key, create another service credential with the same service account name, move the client to it, then revoke the old key; both keys work until then. During incident response, revoke every key that belongs to an affected service account; there is no separate control to disable the account. Audit events record creation, revocation, webhook rotation, AI configuration, scanner ingest, and AI drafts without plaintext secrets.

The MCP server is a first-class integration surface, not an add-on. Stdio (`pnpm mcp` with `DINGODOCS_URL` and `DINGODOCS_API_KEY`) and HTTP (`POST /api/mcp`) share one tool catalogue and always call `/api/v1`. Recommended scanner scopes: `engagements:read`, `findings:read`, `findings:write`, `evidence:write`, `notes:write`, `imports:write`. Add `engagements:write` only to personal keys: every operation that uses it (engagement and asset creation, runbook steps, and time entries) refuses service-account keys. Add `tasks:read` and `tasks:write` if the client should also list, create or update tasks. `ingest_scanner_results` parses the same 21 scanner and platform formats as the app, creates **draft** findings only, and writes a testing-journal note plus timeline entry. HTTP MCP rejects `filePath` so the application host is not used as a file oracle.

White-label report branding lives on the organisation and on the report template (`branding.whiteLabel`, colours, contact fields, and PNG/JPEG logo data URIs). Exports never fetch remote logo URLs.

Webhook receivers must read the raw request bytes before JSON parsing, enforce the timestamp window, compare HMAC signatures in constant time, and atomically claim the event ID before processing. Make handlers idempotent. Monitor retrying/failed delivery rows and dead-letter background jobs.

Notification provider credentials/URLs are encrypted. Templates intentionally omit domain payloads; recipients follow the relative link and authenticate to view authorised content. External webhook endpoints require HTTPS in production. SMTP requires TLS unless `SMTP_REQUIRE_TLS=false` is set for a trusted internal relay.

AI remains off unless `AI_ENABLED=true` and an organisation administrator enables one provider. External provider terms, retention, region, and training controls must be reviewed before opt-in. Users see the exact transfer confirmation and must treat generated text as an untrusted draft requiring human review.
