# Parity inventory: auth-core

GENERATED skeleton (`python3 -I tools/rewrite/ownership.py`). Regenerating
overwrites everything ABOVE the `<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/app/authcore`
- Web: `web/src/routes/authcore.tsx, web/src/domains/authcore/`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## Pages

| Route | Source | Title/heading hint |
| --- | --- | --- |
| `/account/security` | `src/app/(app)/account/security/page.tsx` | Account security |
| `/forgot-password` | `src/app/(auth)/forgot-password/page.tsx` |  |
| `/reset-password` | `src/app/(auth)/reset-password/page.tsx` |  |
| `/sign-in` | `src/app/(auth)/sign-in/page.tsx` | Sign in |
| `/sign-in/two-factor` | `src/app/(auth)/sign-in/two-factor/page.tsx` | Two-factor verification |
| `/sign-up` | `src/app/(auth)/sign-up/page.tsx` | Create account |
| `/invite/:token` | `src/app/invite/[token]/page.tsx` |  |
| `/onboarding` | `src/app/onboarding/page.tsx` |  |

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| GET, POST | `/api/auth/*` | `src/app/api/auth/[...all]/route.ts` |

## Better Auth endpoints

- [ ] `GET /api/auth/admin/get-user -> getUser`
- [ ] `GET /api/auth/admin/list-users -> listUsers`
- [ ] `GET /api/auth/delete-user/callback -> deleteUserCallback`
- [ ] `GET /api/auth/error -> error`
- [ ] `GET /api/auth/list-sessions -> listSessions`
- [ ] `GET /api/auth/magic-link/verify -> magicLinkVerify`
- [ ] `GET /api/auth/ok -> ok`
- [ ] `GET /api/auth/passkey/generate-authenticate-options -> generatePasskeyAuthenticationOptions`
- [ ] `GET /api/auth/passkey/generate-register-options -> generatePasskeyRegistrationOptions`
- [ ] `GET /api/auth/passkey/list-user-passkeys -> listPasskeys`
- [ ] `GET /api/auth/reset-password/:token -> requestPasswordResetCallback`
- [ ] `GET /api/auth/verify-email -> verifyEmail`
- [ ] `GET|POST /api/auth/get-session -> getSession`
- [ ] `POST /api/auth/admin/ban-user -> banUser`
- [ ] `POST /api/auth/admin/create-user -> createUser`
- [ ] `POST /api/auth/admin/has-permission -> userHasPermission`
- [ ] `POST /api/auth/admin/impersonate-user -> impersonateUser`
- [ ] `POST /api/auth/admin/list-user-sessions -> listUserSessions`
- [ ] `POST /api/auth/admin/remove-user -> removeUser`
- [ ] `POST /api/auth/admin/revoke-user-session -> revokeUserSession`
- [ ] `POST /api/auth/admin/revoke-user-sessions -> revokeUserSessions`
- [ ] `POST /api/auth/admin/set-role -> setRole`
- [ ] `POST /api/auth/admin/set-user-password -> setUserPassword`
- [ ] `POST /api/auth/admin/stop-impersonating -> stopImpersonating`
- [ ] `POST /api/auth/admin/unban-user -> unbanUser`
- [ ] `POST /api/auth/admin/update-user -> adminUpdateUser`
- [ ] `POST /api/auth/change-email -> changeEmail`
- [ ] `POST /api/auth/change-password -> changePassword`
- [ ] `POST /api/auth/delete-user -> deleteUser`
- [ ] `POST /api/auth/passkey/delete-passkey -> deletePasskey`
- [ ] `POST /api/auth/passkey/update-passkey -> updatePasskey`
- [ ] `POST /api/auth/passkey/verify-authentication -> verifyPasskeyAuthentication`
- [ ] `POST /api/auth/passkey/verify-registration -> verifyPasskeyRegistration`
- [ ] `POST /api/auth/request-password-reset -> requestPasswordReset`
- [ ] `POST /api/auth/reset-password -> resetPassword`
- [ ] `POST /api/auth/revoke-other-sessions -> revokeOtherSessions`
- [ ] `POST /api/auth/revoke-session -> revokeSession`
- [ ] `POST /api/auth/revoke-sessions -> revokeSessions`
- [ ] `POST /api/auth/send-verification-email -> sendVerificationEmail`
- [ ] `POST /api/auth/sign-in/email -> signInEmail`
- [ ] `POST /api/auth/sign-in/magic-link -> signInMagicLink`
- [ ] `POST /api/auth/sign-out -> signOut`
- [ ] `POST /api/auth/sign-up/email -> signUpEmail`
- [ ] `POST /api/auth/two-factor/disable -> disableTwoFactor`
- [ ] `POST /api/auth/two-factor/enable -> enableTwoFactor`
- [ ] `POST /api/auth/two-factor/generate-backup-codes -> generateBackupCodes`
- [ ] `POST /api/auth/two-factor/get-totp-uri -> getTOTPURI`
- [ ] `POST /api/auth/two-factor/send-otp -> sendTwoFactorOTP`
- [ ] `POST /api/auth/two-factor/verify-backup-code -> verifyBackupCode`
- [ ] `POST /api/auth/two-factor/verify-otp -> verifyTwoFactorOTP`
- [ ] `POST /api/auth/two-factor/verify-totp -> verifyTOTP`
- [ ] `POST /api/auth/update-session -> updateSession`
- [ ] `POST /api/auth/update-user -> updateUser`
- [ ] `POST /api/auth/verify-password -> verifyPassword`

## Server actions (→ `/api/app/<domain>/...` JSON endpoints)

- `src/server/actions/organisations.ts`
  - [ ] `createOrganisation`

## Services and libraries (exports)

- `src/lib/auth/auth.ts`: `auth`, `Auth`
- `src/lib/auth/authentication-audit.ts`: `activeOrganisationIdsForUser`, `userIdForEmail`, `insertAuthenticationAudit`
- `src/lib/auth/client.ts`: `authClient`
- `src/lib/auth/invitation-token.ts`: `INVITATION_TOKEN_HEADER`, `invitationTokenFromPath`
- `src/lib/auth/rate-limit-headers.ts`: `withStandardRetryAfter`
- `src/lib/auth/revoked-session-guard.ts`: `SESSION_REVOKED_CODE`, `SESSION_REVOKED_MESSAGE`, `isAllowedForRevokedSession`, `createRevokedSessionGuard`, `revokedSessionCheck`
- `src/lib/auth/second-factor-session-guard.ts`: `SECOND_FACTOR_REQUIRED_ERROR`, `SECOND_FACTOR_REQUIRED_MESSAGE`, `SECOND_FACTOR_SESSION_PATHS`, `IDP_MFA_SESSION_PATHS`, `secondFactorRequiredUrl`, `createSecondFactorSessionGuard`
- `src/lib/auth/sign-in-identifier.ts`: `isEmailSignInPath`, `emailIdentifier`
- `src/lib/auth/sign-up-policy.ts`: `SignUpMode`, `SIGN_UP_DISABLED_CODE`, `SIGN_UP_DISABLED_MESSAGE`, `SIGN_UP_EXEMPT_PATHS`, `signUpMode`, `createSignUpGuard`, `INVITATION_TOKEN_HEADER`, `invitationTokenFromPath`
- `src/lib/auth/two-factor.ts`: `TWO_FACTOR_PAGE_PATH`, `totpSecretFromUri`, `formatTotpSecret`, `normaliseOtpCode`, `twoFactorChallengePath`
- `src/server/services/account-security.ts`: `SecurityActor`, `listUserDevices`, `revokeOwnSession`, `revokeOrganisationUserSessions`, `listOrganisationUsers`, `createSecureInvitation`, `listPendingInvitations`, `acceptSecureInvitation`, `revokeSecureInvitation`, `updateOrganisationMemberRole`

## UI components

- `src/app/(app)/account/security/security-controls.tsx`
- `src/app/(auth)/layout.tsx`
- `src/app/(auth)/sign-in/sign-in-form.tsx`
- `src/app/(auth)/sign-in/two-factor/two-factor-form.tsx`
- `src/app/(auth)/sign-up/sign-up-form.tsx`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/lib/auth/client.test.ts` (0 cases)
- `src/lib/auth/rate-limit-headers.test.ts` (4 cases)
  - [ ] copies X-Retry-After into standard Retry-After on 429 responses
  - [ ] clamps a zero X-Retry-After value to 1 second
  - [ ] preserves an existing Retry-After header such as the 900s account lockout
  - [ ] leaves non-429 responses and malformed headers untouched
- `src/lib/auth/revoked-session-guard.test.ts` (1 cases)
  - [ ] allows sessions that are not revoked and requests without a cookie
- `src/lib/auth/second-factor-session-guard.test.ts` (6 cases)
  - [ ] allows email-only sign-in for users without a second factor
  - [ ] allows OAuth callbacks for users without a second factor
  - [ ] blocks an endpoint context with no path for a TOTP-enrolled user
  - [ ] does not block sessions created outside an endpoint
  - [ ] blocks the SAML ACS for a TOTP-enrolled user by default
  - [ ] allows the SAML ACS only when the organisation trusts IdP MFA
- `src/lib/auth/second-factor-session.integration.test.ts` (6 cases)
  - [ ] magic-link verify issues no session to a TOTP-enrolled user
  - [ ] magic-link verify still signs in a user without TOTP
  - [ ] verify-email verifies a TOTP-enrolled user but creates no session
  - [ ] verify-email still auto signs in a user without TOTP
  - [ ] an OAuth callback issues no session to a TOTP-enrolled user
  - [ ] an OAuth callback still signs in a user without TOTP
- `src/lib/auth/session-revocation.integration.test.ts` (4 cases)
  - [ ] stops a revoked session minting a replacement to regain tenant access
  - [ ] revokes the member
  - [ ] rejects a session past its absolute expiry and deletes the row
  - [ ] writes authentication audit rows per organisation membership
- `src/lib/auth/sign-in-identifier.test.ts` (6 cases)
  - [ ] ignores endpoints other than email sign-in
  - [ ] reads a JSON body
  - [ ] reads a form-encoded body so the lockout cannot be bypassed
  - [ ] reads a multipart body
  - [ ] leaves the original body readable
  - [ ] returns null when the identifier cannot be extracted
- `src/lib/auth/sign-up-policy.integration.test.ts` (3 cases)
  - [ ] open mode creates any account
  - [ ] invite mode admits only the invited email with its token
  - [ ] closed mode refuses email sign-up
- `src/lib/auth/sign-up-policy.test.ts` (8 cases)
  - [ ] defaults to open
  - [ ] rejects unknown values instead of failing open
  - [ ] allows every path when open
  - [ ] allows server-side creation without an endpoint context
  - [ ] allows an invited email with its token in invite mode
  - [ ] refuses an invited email without the token in invite mode
  - [ ] refuses a token that does not match the email in invite mode
  - [ ] refuses an email without a pending invitation in invite mode
- `src/lib/auth/two-factor.test.ts` (4 cases)
  - [ ] extracts the base32 secret from an otpauth URI
  - [ ] groups the secret into blocks of four
  - [ ] removes spaces and dashes
  - [ ] preserves a same-origin next path
- `src/test/e2e-rate-limit.test.ts` (5 cases)
  - [ ] returns null for non-429 responses
  - [ ] never treats the 900s account lockout as an IP rate-limit cooldown
  - [ ] reads standard Retry-After and falls back to Better Auth X-Retry-After
  - [ ] defaults to 60s when both retry headers are omitted on a 429
  - [ ] rejects malformed or out-of-range header values

## Acceptance suites primarily exercising this domain

(ALL suites must pass against the Go server; these are the ones to watch.)

- `tests/e2e/auth.spec.ts` (10 tests)
  - [ ] sign-in is keyboard accessible
  - [ ] sign-in failures are audited and locked out without account enumeration
  - [ ] cross-origin authentication posts are rejected by CSRF origin checks
  - [ ] demo user reaches the tenant-scoped dashboard and command palette
  - [ ] scanner exchange workspace exposes staged imports and checksummed exports
  - [ ] signed-in users can review account devices and administrators can open retention controls
  - [ ] administrators create a one-time scoped API key that authenticates REST resources
  - [ ] engagement workspace tabs remain keyboard accessible
  - [ ] evidence and finding workspaces expose their secure core flows
  - [ ] report workspace and live preview share the seeded report model
- `tests/e2e/mfa.spec.ts` (2 tests)
  - [ ] admin enrols TOTP, then signs in through the two-factor challenge
  - [ ] sign-in explains when an email link needs the second factor
- `tests/e2e/account-security.spec.ts` (2 tests)
  - [ ] signed-in user changes their password from account security
  - [ ] revoking a device asks for confirmation first
- `tests/testerarmy/auth.setup.e2e.ts` (0 tests)
- `tests/testerarmy/accounts.e2e.ts` (1 tests)
  - [ ] new signup creates isolated workspace and persists time zone

## Other files

- `src/test/e2e-rate-limit.ts`

<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/app/authcore`
- Web: `web/src/routes/authcore.tsx, web/src/domains/authcore/`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## Pages

| Route | Source | Title/heading hint |
| --- | --- | --- |
| `/account/security` | `src/app/(app)/account/security/page.tsx` | Account security |
| `/forgot-password` | `src/app/(auth)/forgot-password/page.tsx` |  |
| `/reset-password` | `src/app/(auth)/reset-password/page.tsx` |  |
| `/sign-in` | `src/app/(auth)/sign-in/page.tsx` | Sign in |
| `/sign-in/two-factor` | `src/app/(auth)/sign-in/two-factor/page.tsx` | Two-factor verification |
| `/sign-up` | `src/app/(auth)/sign-up/page.tsx` | Create account |
| `/invite/:token` | `src/app/invite/[token]/page.tsx` |  |
| `/onboarding` | `src/app/onboarding/page.tsx` |  |

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| GET, POST | `/api/auth/*` | `src/app/api/auth/[...all]/route.ts` |

## Better Auth endpoints

- [ ] `GET /api/auth/admin/get-user -> getUser`
- [ ] `GET /api/auth/admin/list-users -> listUsers`
- [ ] `GET /api/auth/delete-user/callback -> deleteUserCallback`
- [ ] `GET /api/auth/error -> error`
- [ ] `GET /api/auth/list-sessions -> listSessions`
- [ ] `GET /api/auth/magic-link/verify -> magicLinkVerify`
- [ ] `GET /api/auth/ok -> ok`
- [ ] `GET /api/auth/passkey/generate-authenticate-options -> generatePasskeyAuthenticationOptions`
- [ ] `GET /api/auth/passkey/generate-register-options -> generatePasskeyRegistrationOptions`
- [ ] `GET /api/auth/passkey/list-user-passkeys -> listPasskeys`
- [ ] `GET /api/auth/reset-password/:token -> requestPasswordResetCallback`
- [ ] `GET /api/auth/verify-email -> verifyEmail`
- [ ] `GET|POST /api/auth/get-session -> getSession`
- [ ] `POST /api/auth/admin/ban-user -> banUser`
- [ ] `POST /api/auth/admin/create-user -> createUser`
- [ ] `POST /api/auth/admin/has-permission -> userHasPermission`
- [ ] `POST /api/auth/admin/impersonate-user -> impersonateUser`
- [ ] `POST /api/auth/admin/list-user-sessions -> listUserSessions`
- [ ] `POST /api/auth/admin/remove-user -> removeUser`
- [ ] `POST /api/auth/admin/revoke-user-session -> revokeUserSession`
- [ ] `POST /api/auth/admin/revoke-user-sessions -> revokeUserSessions`
- [ ] `POST /api/auth/admin/set-role -> setRole`
- [ ] `POST /api/auth/admin/set-user-password -> setUserPassword`
- [ ] `POST /api/auth/admin/stop-impersonating -> stopImpersonating`
- [ ] `POST /api/auth/admin/unban-user -> unbanUser`
- [ ] `POST /api/auth/admin/update-user -> adminUpdateUser`
- [ ] `POST /api/auth/change-email -> changeEmail`
- [ ] `POST /api/auth/change-password -> changePassword`
- [ ] `POST /api/auth/delete-user -> deleteUser`
- [ ] `POST /api/auth/passkey/delete-passkey -> deletePasskey`
- [ ] `POST /api/auth/passkey/update-passkey -> updatePasskey`
- [ ] `POST /api/auth/passkey/verify-authentication -> verifyPasskeyAuthentication`
- [ ] `POST /api/auth/passkey/verify-registration -> verifyPasskeyRegistration`
- [ ] `POST /api/auth/request-password-reset -> requestPasswordReset`
- [ ] `POST /api/auth/reset-password -> resetPassword`
- [ ] `POST /api/auth/revoke-other-sessions -> revokeOtherSessions`
- [ ] `POST /api/auth/revoke-session -> revokeSession`
- [ ] `POST /api/auth/revoke-sessions -> revokeSessions`
- [ ] `POST /api/auth/send-verification-email -> sendVerificationEmail`
- [ ] `POST /api/auth/sign-in/email -> signInEmail`
- [ ] `POST /api/auth/sign-in/magic-link -> signInMagicLink`
- [ ] `POST /api/auth/sign-out -> signOut`
- [ ] `POST /api/auth/sign-up/email -> signUpEmail`
- [ ] `POST /api/auth/two-factor/disable -> disableTwoFactor`
- [ ] `POST /api/auth/two-factor/enable -> enableTwoFactor`
- [ ] `POST /api/auth/two-factor/generate-backup-codes -> generateBackupCodes`
- [ ] `POST /api/auth/two-factor/get-totp-uri -> getTOTPURI`
- [ ] `POST /api/auth/two-factor/send-otp -> sendTwoFactorOTP`
- [ ] `POST /api/auth/two-factor/verify-backup-code -> verifyBackupCode`
- [ ] `POST /api/auth/two-factor/verify-otp -> verifyTwoFactorOTP`
- [ ] `POST /api/auth/two-factor/verify-totp -> verifyTOTP`
- [ ] `POST /api/auth/update-session -> updateSession`
- [ ] `POST /api/auth/update-user -> updateUser`
- [ ] `POST /api/auth/verify-password -> verifyPassword`

## Server actions (→ `/api/app/<domain>/...` JSON endpoints)

- `src/server/actions/organisations.ts`
  - [ ] `createOrganisation`

## Services and libraries (exports)

- `src/lib/auth/auth.ts`: `auth`, `Auth`
- `src/lib/auth/authentication-audit.ts`: `activeOrganisationIdsForUser`, `userIdForEmail`, `insertAuthenticationAudit`
- `src/lib/auth/client.ts`: `authClient`
- `src/lib/auth/invitation-token.ts`: `INVITATION_TOKEN_HEADER`, `invitationTokenFromPath`
- `src/lib/auth/rate-limit-headers.ts`: `withStandardRetryAfter`
- `src/lib/auth/revoked-session-guard.ts`: `SESSION_REVOKED_CODE`, `SESSION_REVOKED_MESSAGE`, `isAllowedForRevokedSession`, `createRevokedSessionGuard`, `revokedSessionCheck`
- `src/lib/auth/second-factor-session-guard.ts`: `SECOND_FACTOR_REQUIRED_ERROR`, `SECOND_FACTOR_REQUIRED_MESSAGE`, `SECOND_FACTOR_SESSION_PATHS`, `IDP_MFA_SESSION_PATHS`, `secondFactorRequiredUrl`, `createSecondFactorSessionGuard`
- `src/lib/auth/sign-in-identifier.ts`: `isEmailSignInPath`, `emailIdentifier`
- `src/lib/auth/sign-up-policy.ts`: `SignUpMode`, `SIGN_UP_DISABLED_CODE`, `SIGN_UP_DISABLED_MESSAGE`, `SIGN_UP_EXEMPT_PATHS`, `signUpMode`, `createSignUpGuard`, `INVITATION_TOKEN_HEADER`, `invitationTokenFromPath`
- `src/lib/auth/two-factor.ts`: `TWO_FACTOR_PAGE_PATH`, `totpSecretFromUri`, `formatTotpSecret`, `normaliseOtpCode`, `twoFactorChallengePath`
- `src/server/services/account-security.ts`: `SecurityActor`, `listUserDevices`, `revokeOwnSession`, `revokeOrganisationUserSessions`, `listOrganisationUsers`, `createSecureInvitation`, `listPendingInvitations`, `acceptSecureInvitation`, `revokeSecureInvitation`, `updateOrganisationMemberRole`

## UI components

- `src/app/(app)/account/security/security-controls.tsx`
- `src/app/(auth)/layout.tsx`
- `src/app/(auth)/sign-in/sign-in-form.tsx`
- `src/app/(auth)/sign-in/two-factor/two-factor-form.tsx`
- `src/app/(auth)/sign-up/sign-up-form.tsx`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/lib/auth/client.test.ts` (0 cases)
- `src/lib/auth/rate-limit-headers.test.ts` (4 cases)
  - [ ] copies X-Retry-After into standard Retry-After on 429 responses
  - [ ] clamps a zero X-Retry-After value to 1 second
  - [ ] preserves an existing Retry-After header such as the 900s account lockout
  - [ ] leaves non-429 responses and malformed headers untouched
- `src/lib/auth/revoked-session-guard.test.ts` (1 cases)
  - [ ] allows sessions that are not revoked and requests without a cookie
- `src/lib/auth/second-factor-session-guard.test.ts` (6 cases)
  - [ ] allows email-only sign-in for users without a second factor
  - [ ] allows OAuth callbacks for users without a second factor
  - [ ] blocks an endpoint context with no path for a TOTP-enrolled user
  - [ ] does not block sessions created outside an endpoint
  - [ ] blocks the SAML ACS for a TOTP-enrolled user by default
  - [ ] allows the SAML ACS only when the organisation trusts IdP MFA
- `src/lib/auth/second-factor-session.integration.test.ts` (6 cases)
  - [ ] magic-link verify issues no session to a TOTP-enrolled user
  - [ ] magic-link verify still signs in a user without TOTP
  - [ ] verify-email verifies a TOTP-enrolled user but creates no session
  - [ ] verify-email still auto signs in a user without TOTP
  - [ ] an OAuth callback issues no session to a TOTP-enrolled user
  - [ ] an OAuth callback still signs in a user without TOTP
- `src/lib/auth/session-revocation.integration.test.ts` (4 cases)
  - [ ] stops a revoked session minting a replacement to regain tenant access
  - [ ] revokes the member
  - [ ] rejects a session past its absolute expiry and deletes the row
  - [ ] writes authentication audit rows per organisation membership
- `src/lib/auth/sign-in-identifier.test.ts` (6 cases)
  - [ ] ignores endpoints other than email sign-in
  - [ ] reads a JSON body
  - [ ] reads a form-encoded body so the lockout cannot be bypassed
  - [ ] reads a multipart body
  - [ ] leaves the original body readable
  - [ ] returns null when the identifier cannot be extracted
- `src/lib/auth/sign-up-policy.integration.test.ts` (3 cases)
  - [ ] open mode creates any account
  - [ ] invite mode admits only the invited email with its token
  - [ ] closed mode refuses email sign-up
- `src/lib/auth/sign-up-policy.test.ts` (8 cases)
  - [ ] defaults to open
  - [ ] rejects unknown values instead of failing open
  - [ ] allows every path when open
  - [ ] allows server-side creation without an endpoint context
  - [ ] allows an invited email with its token in invite mode
  - [ ] refuses an invited email without the token in invite mode
  - [ ] refuses a token that does not match the email in invite mode
  - [ ] refuses an email without a pending invitation in invite mode
- `src/lib/auth/two-factor.test.ts` (4 cases)
  - [ ] extracts the base32 secret from an otpauth URI
  - [ ] groups the secret into blocks of four
  - [ ] removes spaces and dashes
  - [ ] preserves a same-origin next path
- `src/test/e2e-rate-limit.test.ts` (5 cases)
  - [ ] returns null for non-429 responses
  - [ ] never treats the 900s account lockout as an IP rate-limit cooldown
  - [ ] reads standard Retry-After and falls back to Better Auth X-Retry-After
  - [ ] defaults to 60s when both retry headers are omitted on a 429
  - [ ] rejects malformed or out-of-range header values

## Acceptance suites primarily exercising this domain

(ALL suites must pass against the Go server; these are the ones to watch.)

- `tests/e2e/auth.spec.ts` (10 tests)
  - [ ] sign-in is keyboard accessible
  - [ ] sign-in failures are audited and locked out without account enumeration
  - [ ] cross-origin authentication posts are rejected by CSRF origin checks
  - [ ] demo user reaches the tenant-scoped dashboard and command palette
  - [ ] scanner exchange workspace exposes staged imports and checksummed exports
  - [ ] signed-in users can review account devices and administrators can open retention controls
  - [ ] administrators create a one-time scoped API key that authenticates REST resources
  - [ ] engagement workspace tabs remain keyboard accessible
  - [ ] evidence and finding workspaces expose their secure core flows
  - [ ] report workspace and live preview share the seeded report model
- `tests/e2e/mfa.spec.ts` (2 tests)
  - [ ] admin enrols TOTP, then signs in through the two-factor challenge
  - [ ] sign-in explains when an email link needs the second factor
- `tests/e2e/account-security.spec.ts` (2 tests)
  - [ ] signed-in user changes their password from account security
  - [ ] revoking a device asks for confirmation first
- `tests/testerarmy/auth.setup.e2e.ts` (0 tests)
- `tests/testerarmy/accounts.e2e.ts` (1 tests)
  - [ ] new signup creates isolated workspace and persists time zone

## Other files

- `src/test/e2e-rate-limit.ts`

<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/app/authcore`
- Web: `web/src/routes/authcore.tsx, web/src/domains/authcore/`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## Pages

| Route | Source | Title/heading hint |
| --- | --- | --- |
| `/account/security` | `src/app/(app)/account/security/page.tsx` | Account security |
| `/forgot-password` | `src/app/(auth)/forgot-password/page.tsx` |  |
| `/reset-password` | `src/app/(auth)/reset-password/page.tsx` |  |
| `/sign-in` | `src/app/(auth)/sign-in/page.tsx` | Sign in |
| `/sign-in/two-factor` | `src/app/(auth)/sign-in/two-factor/page.tsx` | Two-factor verification |
| `/sign-up` | `src/app/(auth)/sign-up/page.tsx` | Create account |
| `/invite/:token` | `src/app/invite/[token]/page.tsx` |  |
| `/onboarding` | `src/app/onboarding/page.tsx` |  |

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| GET, POST | `/api/auth/*` | `src/app/api/auth/[...all]/route.ts` |

## Better Auth endpoints

- [ ] `GET /api/auth/admin/get-user -> getUser`
- [ ] `GET /api/auth/admin/list-users -> listUsers`
- [ ] `GET /api/auth/delete-user/callback -> deleteUserCallback`
- [ ] `GET /api/auth/error -> error`
- [ ] `GET /api/auth/list-sessions -> listSessions`
- [ ] `GET /api/auth/magic-link/verify -> magicLinkVerify`
- [ ] `GET /api/auth/ok -> ok`
- [ ] `GET /api/auth/passkey/generate-authenticate-options -> generatePasskeyAuthenticationOptions`
- [ ] `GET /api/auth/passkey/generate-register-options -> generatePasskeyRegistrationOptions`
- [ ] `GET /api/auth/passkey/list-user-passkeys -> listPasskeys`
- [ ] `GET /api/auth/reset-password/:token -> requestPasswordResetCallback`
- [ ] `GET /api/auth/verify-email -> verifyEmail`
- [ ] `GET|POST /api/auth/get-session -> getSession`
- [ ] `POST /api/auth/admin/ban-user -> banUser`
- [ ] `POST /api/auth/admin/create-user -> createUser`
- [ ] `POST /api/auth/admin/has-permission -> userHasPermission`
- [ ] `POST /api/auth/admin/impersonate-user -> impersonateUser`
- [ ] `POST /api/auth/admin/list-user-sessions -> listUserSessions`
- [ ] `POST /api/auth/admin/remove-user -> removeUser`
- [ ] `POST /api/auth/admin/revoke-user-session -> revokeUserSession`
- [ ] `POST /api/auth/admin/revoke-user-sessions -> revokeUserSessions`
- [ ] `POST /api/auth/admin/set-role -> setRole`
- [ ] `POST /api/auth/admin/set-user-password -> setUserPassword`
- [ ] `POST /api/auth/admin/stop-impersonating -> stopImpersonating`
- [ ] `POST /api/auth/admin/unban-user -> unbanUser`
- [ ] `POST /api/auth/admin/update-user -> adminUpdateUser`
- [ ] `POST /api/auth/change-email -> changeEmail`
- [ ] `POST /api/auth/change-password -> changePassword`
- [ ] `POST /api/auth/delete-user -> deleteUser`
- [ ] `POST /api/auth/passkey/delete-passkey -> deletePasskey`
- [ ] `POST /api/auth/passkey/update-passkey -> updatePasskey`
- [ ] `POST /api/auth/passkey/verify-authentication -> verifyPasskeyAuthentication`
- [ ] `POST /api/auth/passkey/verify-registration -> verifyPasskeyRegistration`
- [ ] `POST /api/auth/request-password-reset -> requestPasswordReset`
- [ ] `POST /api/auth/reset-password -> resetPassword`
- [ ] `POST /api/auth/revoke-other-sessions -> revokeOtherSessions`
- [ ] `POST /api/auth/revoke-session -> revokeSession`
- [ ] `POST /api/auth/revoke-sessions -> revokeSessions`
- [ ] `POST /api/auth/send-verification-email -> sendVerificationEmail`
- [ ] `POST /api/auth/sign-in/email -> signInEmail`
- [ ] `POST /api/auth/sign-in/magic-link -> signInMagicLink`
- [ ] `POST /api/auth/sign-out -> signOut`
- [ ] `POST /api/auth/sign-up/email -> signUpEmail`
- [ ] `POST /api/auth/two-factor/disable -> disableTwoFactor`
- [ ] `POST /api/auth/two-factor/enable -> enableTwoFactor`
- [ ] `POST /api/auth/two-factor/generate-backup-codes -> generateBackupCodes`
- [ ] `POST /api/auth/two-factor/get-totp-uri -> getTOTPURI`
- [ ] `POST /api/auth/two-factor/send-otp -> sendTwoFactorOTP`
- [ ] `POST /api/auth/two-factor/verify-backup-code -> verifyBackupCode`
- [ ] `POST /api/auth/two-factor/verify-otp -> verifyTwoFactorOTP`
- [ ] `POST /api/auth/two-factor/verify-totp -> verifyTOTP`
- [ ] `POST /api/auth/update-session -> updateSession`
- [ ] `POST /api/auth/update-user -> updateUser`
- [ ] `POST /api/auth/verify-password -> verifyPassword`

## Server actions (→ `/api/app/<domain>/...` JSON endpoints)

- `src/server/actions/organisations.ts`
  - [ ] `createOrganisation`

## Services and libraries (exports)

- `src/lib/auth/auth.ts`: `auth`, `Auth`
- `src/lib/auth/authentication-audit.ts`: `activeOrganisationIdsForUser`, `userIdForEmail`, `insertAuthenticationAudit`
- `src/lib/auth/client.ts`: `authClient`
- `src/lib/auth/invitation-token.ts`: `INVITATION_TOKEN_HEADER`, `invitationTokenFromPath`
- `src/lib/auth/rate-limit-headers.ts`: `withStandardRetryAfter`
- `src/lib/auth/revoked-session-guard.ts`: `SESSION_REVOKED_CODE`, `SESSION_REVOKED_MESSAGE`, `isAllowedForRevokedSession`, `createRevokedSessionGuard`, `revokedSessionCheck`
- `src/lib/auth/second-factor-session-guard.ts`: `SECOND_FACTOR_REQUIRED_ERROR`, `SECOND_FACTOR_REQUIRED_MESSAGE`, `SECOND_FACTOR_SESSION_PATHS`, `IDP_MFA_SESSION_PATHS`, `secondFactorRequiredUrl`, `createSecondFactorSessionGuard`
- `src/lib/auth/sign-in-identifier.ts`: `isEmailSignInPath`, `emailIdentifier`
- `src/lib/auth/sign-up-policy.ts`: `SignUpMode`, `SIGN_UP_DISABLED_CODE`, `SIGN_UP_DISABLED_MESSAGE`, `SIGN_UP_EXEMPT_PATHS`, `signUpMode`, `createSignUpGuard`, `INVITATION_TOKEN_HEADER`, `invitationTokenFromPath`
- `src/lib/auth/two-factor.ts`: `TWO_FACTOR_PAGE_PATH`, `totpSecretFromUri`, `formatTotpSecret`, `normaliseOtpCode`, `twoFactorChallengePath`
- `src/server/services/account-security.ts`: `SecurityActor`, `listUserDevices`, `revokeOwnSession`, `revokeOrganisationUserSessions`, `listOrganisationUsers`, `createSecureInvitation`, `listPendingInvitations`, `acceptSecureInvitation`, `revokeSecureInvitation`, `updateOrganisationMemberRole`

## UI components

- `src/app/(app)/account/security/security-controls.tsx`
- `src/app/(auth)/layout.tsx`
- `src/app/(auth)/sign-in/sign-in-form.tsx`
- `src/app/(auth)/sign-in/two-factor/two-factor-form.tsx`
- `src/app/(auth)/sign-up/sign-up-form.tsx`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/lib/auth/client.test.ts` (0 cases)
- `src/lib/auth/rate-limit-headers.test.ts` (4 cases)
  - [ ] copies X-Retry-After into standard Retry-After on 429 responses
  - [ ] clamps a zero X-Retry-After value to 1 second
  - [ ] preserves an existing Retry-After header such as the 900s account lockout
  - [ ] leaves non-429 responses and malformed headers untouched
- `src/lib/auth/revoked-session-guard.test.ts` (1 cases)
  - [ ] allows sessions that are not revoked and requests without a cookie
- `src/lib/auth/second-factor-session-guard.test.ts` (6 cases)
  - [ ] allows email-only sign-in for users without a second factor
  - [ ] allows OAuth callbacks for users without a second factor
  - [ ] blocks an endpoint context with no path for a TOTP-enrolled user
  - [ ] does not block sessions created outside an endpoint
  - [ ] blocks the SAML ACS for a TOTP-enrolled user by default
  - [ ] allows the SAML ACS only when the organisation trusts IdP MFA
- `src/lib/auth/second-factor-session.integration.test.ts` (6 cases)
  - [ ] magic-link verify issues no session to a TOTP-enrolled user
  - [ ] magic-link verify still signs in a user without TOTP
  - [ ] verify-email verifies a TOTP-enrolled user but creates no session
  - [ ] verify-email still auto signs in a user without TOTP
  - [ ] an OAuth callback issues no session to a TOTP-enrolled user
  - [ ] an OAuth callback still signs in a user without TOTP
- `src/lib/auth/session-revocation.integration.test.ts` (4 cases)
  - [ ] stops a revoked session minting a replacement to regain tenant access
  - [ ] revokes the member
  - [ ] rejects a session past its absolute expiry and deletes the row
  - [ ] writes authentication audit rows per organisation membership
- `src/lib/auth/sign-in-identifier.test.ts` (6 cases)
  - [ ] ignores endpoints other than email sign-in
  - [ ] reads a JSON body
  - [ ] reads a form-encoded body so the lockout cannot be bypassed
  - [ ] reads a multipart body
  - [ ] leaves the original body readable
  - [ ] returns null when the identifier cannot be extracted
- `src/lib/auth/sign-up-policy.integration.test.ts` (3 cases)
  - [ ] open mode creates any account
  - [ ] invite mode admits only the invited email with its token
  - [ ] closed mode refuses email sign-up
- `src/lib/auth/sign-up-policy.test.ts` (8 cases)
  - [ ] defaults to open
  - [ ] rejects unknown values instead of failing open
  - [ ] allows every path when open
  - [ ] allows server-side creation without an endpoint context
  - [ ] allows an invited email with its token in invite mode
  - [ ] refuses an invited email without the token in invite mode
  - [ ] refuses a token that does not match the email in invite mode
  - [ ] refuses an email without a pending invitation in invite mode
- `src/lib/auth/two-factor.test.ts` (4 cases)
  - [ ] extracts the base32 secret from an otpauth URI
  - [ ] groups the secret into blocks of four
  - [ ] removes spaces and dashes
  - [ ] preserves a same-origin next path
- `src/test/e2e-rate-limit.test.ts` (5 cases)
  - [ ] returns null for non-429 responses
  - [ ] never treats the 900s account lockout as an IP rate-limit cooldown
  - [ ] reads standard Retry-After and falls back to Better Auth X-Retry-After
  - [ ] defaults to 60s when both retry headers are omitted on a 429
  - [ ] rejects malformed or out-of-range header values

## Acceptance suites primarily exercising this domain

(ALL suites must pass against the Go server; these are the ones to watch.)

- `tests/e2e/auth.spec.ts` (10 tests)
  - [ ] sign-in is keyboard accessible
  - [ ] sign-in failures are audited and locked out without account enumeration
  - [ ] cross-origin authentication posts are rejected by CSRF origin checks
  - [ ] demo user reaches the tenant-scoped dashboard and command palette
  - [ ] scanner exchange workspace exposes staged imports and checksummed exports
  - [ ] signed-in users can review account devices and administrators can open retention controls
  - [ ] administrators create a one-time scoped API key that authenticates REST resources
  - [ ] engagement workspace tabs remain keyboard accessible
  - [ ] evidence and finding workspaces expose their secure core flows
  - [ ] report workspace and live preview share the seeded report model
- `tests/e2e/mfa.spec.ts` (2 tests)
  - [ ] admin enrols TOTP, then signs in through the two-factor challenge
  - [ ] sign-in explains when an email link needs the second factor
- `tests/e2e/account-security.spec.ts` (2 tests)
  - [ ] signed-in user changes their password from account security
  - [ ] revoking a device asks for confirmation first
- `tests/testerarmy/auth.setup.e2e.ts` (0 tests)
- `tests/testerarmy/accounts.e2e.ts` (1 tests)
  - [ ] new signup creates isolated workspace and persists time zone

## Other files

- `src/test/e2e-rate-limit.ts`

<!-- domain notes -->

## Notes and progress

_Domain agent: record decisions, deviations and verification here._
