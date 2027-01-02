package authcore

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/chacha20poly1305"

	"dingodocs/internal/config"
	"dingodocs/internal/db"
)

// ReencryptOptions controls `dingodocs reencrypt-auth-secrets`.
type ReencryptOptions struct {
	DryRun bool
}

// ReencryptFieldReport tracks outcomes for one encrypted column.
type ReencryptFieldReport struct {
	AlreadyCurrent   int `json:"alreadyCurrent"`
	Reencrypted      int `json:"reencrypted"`
	SkippedPlaintext int `json:"skippedPlaintext,omitempty"`
	Failed           int `json:"failed"`
}

// ReencryptReport is the JSON summary emitted by `dingodocs reencrypt-auth-secrets`.
// It never contains secrets, ciphertexts, or personal details; failed rows are
// named by table, column and row ID only.
type ReencryptReport struct {
	DryRun               bool                 `json:"dryRun"`
	TwoFactorSecrets     ReencryptFieldReport `json:"twoFactorSecrets"`
	TwoFactorBackupCodes ReencryptFieldReport `json:"twoFactorBackupCodes"`
	AccountAccessTokens  ReencryptFieldReport `json:"accountAccessTokens"`
	AccountRefreshTokens ReencryptFieldReport `json:"accountRefreshTokens"`
	TotalFailed          int                  `json:"totalFailed"`
	FailedRows           []ReencryptFailedRow `json:"failedRows"`
	NextSteps            []string             `json:"nextSteps,omitempty"`
}

// ReencryptFailedRow names one value that could not be re-encrypted.
type ReencryptFailedRow struct {
	Table  string `json:"table"`
	Column string `json:"column"`
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

const (
	reencryptUnreadable = "neither secret can decrypt this value"
	reencryptInvalid    = "the decrypted value is not valid"
	reencryptBusy       = "the row kept changing, run the command again"
	reencryptDBError    = "database error"
)

// reencryptNextSteps says what to do about failed rows. Nothing here was made
// worse by the command: a value neither secret can read was already unusable.
func reencryptNextSteps(rep ReencryptReport) []string {
	if rep.TotalFailed == 0 {
		return nil
	}
	var steps []string
	read := rep.TwoFactorSecrets.AlreadyCurrent + rep.TwoFactorSecrets.Reencrypted + rep.TwoFactorBackupCodes.AlreadyCurrent + rep.TwoFactorBackupCodes.Reencrypted +
		rep.AccountAccessTokens.AlreadyCurrent + rep.AccountAccessTokens.Reencrypted + rep.AccountRefreshTokens.AlreadyCurrent + rep.AccountRefreshTokens.Reencrypted
	if read == 0 {
		steps = append(steps, "No value could be read. Check that BETTER_AUTH_SECRET and BETTER_AUTH_PREVIOUS_SECRET are the right two values before doing anything else.")
	}
	steps = append(steps, "Failed rows were left unchanged. Keep BETTER_AUTH_PREVIOUS_SECRET set until each one is dealt with.")
	tables := map[string]bool{}
	busy := false
	for _, f := range rep.FailedRows {
		tables[f.Table] = true
		busy = busy || f.Reason == reencryptBusy
	}
	if busy {
		steps = append(steps, "Run the command again for rows that kept changing.")
	}
	if tables["two_factor"] {
		steps = append(steps, "two_factor: find the person with: select u.id, u.email from two_factor t join users u on u.id = t.user_id where t.id = '<id>'. If the secret failed, their authenticator app does not work with either secret: a platform administrator resets their sign-in methods and they enrol again. If only backup_codes failed, they create new recovery codes in Account security.")
	}
	if tables["accounts"] {
		steps = append(steps, "accounts: the stored identity provider token can't be used. Sign-in is not affected. It is replaced the next time the person signs in through that provider, or clear it with: update accounts set access_token = null, refresh_token = null where id = '<id>'.")
	}
	return steps
}

// ReencryptAuthSecretsUsage returns CLI help for `dingodocs reencrypt-auth-secrets`.
func ReencryptAuthSecretsUsage() string {
	return `Usage: dingodocs reencrypt-auth-secrets [--dry-run]

Re-encrypts stored two-factor secrets, backup codes, and encrypted OAuth
tokens from BETTER_AUTH_PREVIOUS_SECRET to BETTER_AUTH_SECRET. Safe to run
online while both secrets are configured, and idempotent across repeated runs.
Run it once every server uses the new secret as BETTER_AUTH_SECRET.

Rows that can't be re-encrypted are left unchanged and listed by table, column
and row ID, with what to do about them. The exit code is then not zero.

Flags:
  --dry-run   Inspect rows and report counts without modifying the database
  -h, --help  Show this help message
`
}

// ParseReencryptArgs parses CLI arguments for `reencrypt-auth-secrets`.
func ParseReencryptArgs(args []string) (ReencryptOptions, bool, error) {
	var opts ReencryptOptions
	for _, a := range args {
		switch a {
		case "--dry-run":
			opts.DryRun = true
		case "-h", "--help":
			return opts, true, nil
		default:
			return opts, false, fmt.Errorf("unknown flag %q\n%s", a, ReencryptAuthSecretsUsage())
		}
	}
	return opts, false, nil
}

// ValidateReencryptConfig ensures primary and previous auth secrets are valid
// and distinct before touching stored ciphertext.
func ValidateReencryptConfig(cfg *config.Config) error {
	if cfg == nil {
		return errors.New("configuration is required")
	}
	if cfg.AuthSecret == "" {
		return errors.New("BETTER_AUTH_SECRET is required")
	}
	if cfg.PreviousAuthSecret == "" {
		return errors.New("BETTER_AUTH_PREVIOUS_SECRET must be set to the previous secret during rotation")
	}
	if cfg.PreviousAuthSecret == cfg.AuthSecret {
		return errors.New("BETTER_AUTH_PREVIOUS_SECRET must differ from BETTER_AUTH_SECRET")
	}
	if cfg.Production {
		if config.IsPlaceholderAuthSecret(cfg.AuthSecret) {
			return errors.New("BETTER_AUTH_SECRET must not use a placeholder value in production")
		}
		if len(cfg.AuthSecret) < config.MinProductionSecretLen {
			return fmt.Errorf("BETTER_AUTH_SECRET must be at least %d characters in production", config.MinProductionSecretLen)
		}
		if config.IsPlaceholderAuthSecret(cfg.PreviousAuthSecret) {
			return errors.New("BETTER_AUTH_PREVIOUS_SECRET must not use a placeholder value in production")
		}
		if len(cfg.PreviousAuthSecret) < config.MinProductionSecretLen {
			return fmt.Errorf("BETTER_AUTH_PREVIOUS_SECRET must be at least %d characters in production", config.MinProductionSecretLen)
		}
	}
	return nil
}

const (
	minEncryptedHexLen = (chacha20poly1305.NonceSizeX + chacha20poly1305.Overhead) * 2
	maxCASAttempts     = 3
)

// reencryptBatchSize bounds keyset-paginated scans in ReencryptAuthSecrets
// (overridable in white-box tests).
var reencryptBatchSize = 500

// reencryptBeforeUpdateHook is a test-only seam invoked immediately before the
// optimistic CAS UPDATE so tests can simulate concurrent updates deterministically.
var reencryptBeforeUpdateHook func(table, col, id string)

func isLikelyEncryptedOAuthToken(v string) bool {
	if v == "" {
		return false
	}
	if strings.HasPrefix(v, "$ba$") {
		return true
	}
	if len(v) < minEncryptedHexLen || len(v)%2 != 0 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func validateTOTPSecretPlaintext(plain string) error {
	if plain == "" {
		return errors.New("empty TOTP secret")
	}
	if strings.HasPrefix(plain, "base32:") {
		encoded := strings.ToUpper(strings.TrimRight(plain[7:], "="))
		if encoded == "" {
			return errors.New("empty base32 TOTP secret")
		}
		key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(encoded)
		if err != nil || len(key) == 0 {
			return errors.New("invalid base32 TOTP secret")
		}
	}
	return nil
}

func validateBackupCodesPlaintext(plain string) error {
	var codes []string
	if err := json.Unmarshal([]byte(plain), &codes); err != nil || codes == nil {
		return errors.New("invalid backup codes JSON")
	}
	return nil
}

// ReencryptAuthSecrets re-encrypts two_factor.{secret,backup_codes} and
// encrypted accounts.{access_token,refresh_token} from previousSecret to
// primarySecret using optimistic compare-and-swap updates so it is safe to run
// online alongside live traffic. Legacy "$ba$<version>$<hex>" envelopes are
// decrypted and normalised to canonical bare hex under primarySecret.
func ReencryptAuthSecrets(ctx context.Context, database *db.DB, primarySecret, previousSecret string, opts ReencryptOptions, out io.Writer) (ReencryptReport, error) {
	rep := ReencryptReport{DryRun: opts.DryRun, FailedRows: []ReencryptFailedRow{}}
	if primarySecret == "" || previousSecret == "" || primarySecret == previousSecret {
		return rep, errors.New("primary and previous auth secrets must both be set and distinct")
	}
	secrets := []string{primarySecret, previousSecret}

	batchSize := reencryptBatchSize
	if batchSize <= 0 {
		batchSize = 500
	}

	fail := func(table, col, id, reason string) {
		rep.FailedRows = append(rep.FailedRows, ReencryptFailedRow{Table: table, Column: col, ID: id, Reason: reason})
	}
	reencryptColumn := func(table, col, id, current string, checkPlain func(string) bool, validatePlain func(string) error) (already, reenc, skipped, failed bool, err error) {
		for attempt := 0; attempt < maxCASAttempts; attempt++ {
			if current == "" {
				return false, false, false, false, nil
			}
			if checkPlain != nil && !checkPlain(current) {
				return false, false, true, false, nil
			}
			plain, idx, versioned, decErr := symmetricDecryptAnyWithMeta(secrets, current)
			if decErr != nil {
				fail(table, col, id, reencryptUnreadable)
				return false, false, false, true, nil
			}
			if validatePlain != nil {
				if verr := validatePlain(plain); verr != nil {
					fail(table, col, id, reencryptInvalid)
					return false, false, false, true, nil
				}
			}
			if idx == 0 && !versioned {
				return true, false, false, false, nil
			}
			if opts.DryRun {
				return false, true, false, false, nil
			}
			nextCipher, encErr := symmetricEncrypt(primarySecret, plain)
			if encErr != nil {
				return false, false, false, true, encErr
			}
			query := fmt.Sprintf(`update %s set %s = $3 where id = $1 and %s = $2`, table, col, col)
			if table == "accounts" {
				query = fmt.Sprintf(`update accounts set %s = $3, updated_at = now() where id = $1 and %s = $2`, col, col)
			}
			if reencryptBeforeUpdateHook != nil {
				reencryptBeforeUpdateHook(table, col, id)
			}
			tag, execErr := database.System().Exec(ctx, query, id, current, nextCipher)
			if execErr != nil {
				fail(table, col, id, reencryptDBError)
				return false, false, false, true, execErr
			}
			if tag.RowsAffected() == 1 {
				return false, true, false, false, nil
			}
			// Row changed concurrently; re-read to determine whether it was
			// deleted/cleared, upgraded to primarySecret, or updated with
			// another value still requiring re-encryption.
			var latest *string
			rerr := database.System().QueryRow(ctx, fmt.Sprintf(`select %s from %s where id = $1`, col, table), id).Scan(&latest)
			if db.IsNoRows(rerr) || latest == nil || *latest == "" {
				return false, false, false, false, nil
			}
			if rerr != nil {
				fail(table, col, id, reencryptDBError)
				return false, false, false, true, rerr
			}
			current = *latest
		}
		fail(table, col, id, reencryptBusy)
		return false, false, false, true, nil
	}

	apply := func(target *ReencryptFieldReport, already, reenc, skipped, failed bool) {
		switch {
		case already:
			target.AlreadyCurrent++
		case reenc:
			target.Reencrypted++
		case skipped:
			target.SkippedPlaintext++
		case failed:
			target.Failed++
		}
	}
	updateTotal := func() {
		rep.TotalFailed = rep.TwoFactorSecrets.Failed + rep.TwoFactorBackupCodes.Failed +
			rep.AccountAccessTokens.Failed + rep.AccountRefreshTokens.Failed
	}

	// 1. two_factor.{secret, backup_codes} (keyset pagination by id)
	type tfItem struct {
		id, secret, backupCodes string
	}
	lastTFID := ""
	for {
		var rows pgx.Rows
		var err error
		if lastTFID == "" {
			rows, err = database.System().Query(ctx, `select id::text, secret, backup_codes from two_factor order by id asc limit $1`, batchSize)
		} else {
			rows, err = database.System().Query(ctx, `select id::text, secret, backup_codes from two_factor where id > $1::uuid order by id asc limit $2`, lastTFID, batchSize)
		}
		if err != nil {
			updateTotal()
			return rep, err
		}
		tfBatch := make([]tfItem, 0, batchSize)
		for rows.Next() {
			var it tfItem
			if err := rows.Scan(&it.id, &it.secret, &it.backupCodes); err != nil {
				rows.Close()
				updateTotal()
				return rep, err
			}
			tfBatch = append(tfBatch, it)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			updateTotal()
			return rep, err
		}
		if len(tfBatch) == 0 {
			break
		}
		for _, it := range tfBatch {
			a, re, sk, fa, err := reencryptColumn("two_factor", "secret", it.id, it.secret, nil, validateTOTPSecretPlaintext)
			apply(&rep.TwoFactorSecrets, a, re, sk, fa)
			if err != nil {
				updateTotal()
				return rep, err
			}

			a, re, sk, fa, err = reencryptColumn("two_factor", "backup_codes", it.id, it.backupCodes, nil, validateBackupCodesPlaintext)
			apply(&rep.TwoFactorBackupCodes, a, re, sk, fa)
			if err != nil {
				updateTotal()
				return rep, err
			}
		}
		lastTFID = tfBatch[len(tfBatch)-1].id
	}

	// 2. accounts.{access_token, refresh_token} (keyset pagination by id)
	type acctItem struct {
		id           string
		accessToken  *string
		refreshToken *string
	}
	lastAcctID := ""
	for {
		var arows pgx.Rows
		var err error
		if lastAcctID == "" {
			arows, err = database.System().Query(ctx, `select id::text, access_token, refresh_token from accounts where access_token is not null or refresh_token is not null order by id asc limit $1`, batchSize)
		} else {
			arows, err = database.System().Query(ctx, `select id::text, access_token, refresh_token from accounts where id > $1::uuid and (access_token is not null or refresh_token is not null) order by id asc limit $2`, lastAcctID, batchSize)
		}
		if err != nil {
			updateTotal()
			return rep, err
		}
		acctBatch := make([]acctItem, 0, batchSize)
		for arows.Next() {
			var it acctItem
			if err := arows.Scan(&it.id, &it.accessToken, &it.refreshToken); err != nil {
				arows.Close()
				updateTotal()
				return rep, err
			}
			acctBatch = append(acctBatch, it)
		}
		arows.Close()
		if err := arows.Err(); err != nil {
			updateTotal()
			return rep, err
		}
		if len(acctBatch) == 0 {
			break
		}
		for _, it := range acctBatch {
			if it.accessToken != nil && *it.accessToken != "" {
				a, re, sk, fa, err := reencryptColumn("accounts", "access_token", it.id, *it.accessToken, isLikelyEncryptedOAuthToken, nil)
				apply(&rep.AccountAccessTokens, a, re, sk, fa)
				if err != nil {
					updateTotal()
					return rep, err
				}
			}
			if it.refreshToken != nil && *it.refreshToken != "" {
				a, re, sk, fa, err := reencryptColumn("accounts", "refresh_token", it.id, *it.refreshToken, isLikelyEncryptedOAuthToken, nil)
				apply(&rep.AccountRefreshTokens, a, re, sk, fa)
				if err != nil {
					updateTotal()
					return rep, err
				}
			}
		}
		lastAcctID = acctBatch[len(acctBatch)-1].id
	}

	updateTotal()
	rep.NextSteps = reencryptNextSteps(rep)

	if out != nil {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	}
	return rep, nil
}
