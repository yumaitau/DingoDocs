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

Branch `rewrite/auth-core`. Legend: `[x]` implemented **and** exercised by
a test or a recorded run; `[~]` implemented but not exercised; `[ ]` not
done. Evidence: **U** Go unit test, **I** Go DB integration test
(`internal/app/authcore/integration_test.go`, full HTTP stack through
`server.New`, against `dingodocs_authcore_e2e`), **W** web vitest, **E**
Playwright spec against the Go binary (TS-seeded DB), **M** manual curl.

The generated skeleton above repeats its sections three times (a generator
bug in `tools/rewrite/ownership.py`, foundation-owned). This section is the
source of truth for auth-core progress; the checkboxes above are not ticked.

### Architecture (as built)

- `internal/app/authcore/engine.go`: Better Auth router equivalent. Rate
  limit (memory store, key `ip|path`, getIP semantics) → route match (bare
  404 like better-call, trailing-slash parity) → body parsing (media-type
  allow-list, 415 `UNSUPPORTED_MEDIA_TYPE`, "Invalid JSON in request body")
  → `originCheckMiddleware` (cookie-gated origin check + callbackURL /
  redirectTo / errorCallbackURL / newUserCallbackURL) → revoked-session
  before-hook → endpoint. Errors are `{"message","code"}` with better-auth
  statuses; redirects are 302 with no body.
- `route.ts` wrapper (`servePost`): sign-in identifier extraction
  (JSON/urlencoded/multipart; 400 "Send the sign-in email as JSON or form
  data."), 5-failure/15-minute lockout (429 `retry-after: 900`),
  `login_attempts` rows (successes and 400/401 only), audit
  `authentication.succeeded|failed|rejected|locked_out` and
  `authentication.mfa.<last segment>` (session user resolved before the
  request rotates it), `X-Retry-After` → `Retry-After`.
- Session create/delete hooks: second-factor guard (302 to
  `<origin>/sign-in?error=two_factor_required`), admin-plugin ban check,
  `authentication.session.created|ended` audit per active membership. Every
  delete path (sign-out, revoke*, reset, change-password, 2FA rotation,
  admin ban/remove) emits `session.ended`.
- Hashes, cookies and session lookup use foundation `internal/auth/session`,
  so absolute expiry and the inactive-user rule also apply to
  `/api/auth/get-session`.
- Verification values use `storeIdentifier: "hashed"`
  (base64url(SHA-256(identifier))) with the plain fallback, so rows written
  by the Node app stay readable.
- TOTP secrets and backup codes: `symmetricEncrypt` (XChaCha20-Poly1305, key
  SHA-256(secret), hex nonce‖ct), verified both ways against real
  better-auth 1.7.25 (`testdata/fixtures.json` from
  `testdata/gen-fixtures.mjs`; `TestSymmetricEncryptRoundTripAndJS` shells
  out to node to decrypt a Go ciphertext; set `AUTHCORE_NODE_ROOT` when
  running from a worktree without node_modules). HOTP codes, otpauth URI
  and trust-device HMAC also match the JS fixtures.
- Passkeys: options JSON shaped like @simplewebauthn/server 13; challenge
  stored as a verification value (`type: registration|authentication`)
  behind the signed `better-auth-passkey` cookie (300s); attestation and
  assertion verified with go-webauthn v0.18.2 `protocol`. Stored as
  credential_id = base64url, public_key = base64(COSE), aaguid UUID,
  counter (regression check).
- HIBP wraps hashing on `/sign-up/email`, `/change-password`,
  `/reset-password`, `/admin/create-user`, `/admin/set-user-password` with
  the custom message. The Go client also trusts `NODE_EXTRA_CA_CERTS` (what
  Node did). Without it, the TLS-intercepting egress proxy on this host made
  every password change fail with 500. Verification is never disabled.
- Port: `d.Services.SetAccountSecurity(*AccountSecurity)`. The
  `app.AccountSecurity` interface in `internal/app/services.go` now lists all
  of account-security.ts (ListUserDevices, RevokeOwnSession,
  RevokeOrganisationUserSessions[Count], ListOrganisationUsers,
  Create/List/Accept/RevokeSecureInvitation, UpdateOrganisationMemberRole)
  with the row types `app.SecurityDevice`, `app.OrganisationUser`,
  `app.PendingInvitation`. Platform and portal call it without importing
  authcore or type-asserting. `authcore.AccountSecurityPort` is kept as an
  alias.
- Port: `d.Services.SetAuthSessions(...)` (`app.AuthSessions`, new). It
  exposes the auth.ts hooks/guards for /api/auth routes another domain
  serves: `CreateSession` (admin ban check, second-factor guard incl.
  `TrustsIdPMFA` for the SAML ACS, insert, `authentication.session.created`
  audit), `DeleteSessionByToken` (`session.ended` audit), `CheckSignUp`
  (SIGN_UP_MODE + `x-dingodocs-invitation` lookup), `RateLimit` (the single
  shared memory limiter, so `/sso/` 60/60 is live), `RevokedSessionGuard`,
  `IsTrustedOrigin` (wildcard patterns). Refusals are `*app.AuthHookError`
  (status/code/message, or `Location` for the 302). Hook order follows
  better-auth `runPluginInit`: plugin databaseHooks (admin ban check)
  before the user's (second-factor guard). auth-federation's `ba.go`
  comment claims the opposite order; its copy should switch to this port.

### `/api/app` endpoints (auth-core)

| Endpoint | Replaces | Evidence |
| --- | --- | --- |
| `GET /api/app/session` | layout session/org/MFA resolution | I, E |
| `GET /api/app/authcore/account-security` | AccountSecurityPage data (allowed for MFA-blocked users) | I, E |
| `POST /api/app/authcore/revoke-own-session` `{sessionId}` | revokeOwnSessionAction | I, E |
| `GET /api/app/authcore/onboarding` → `{redirect}` | OnboardingPage redirects | I, E |
| `POST /api/app/authcore/create-organisation` `{name}` | createOrganisation (cookie + redirect) | I, E |
| `GET /api/app/authcore/invite/{token}` → `{email}` | InvitationPage data | I |
| `POST /api/app/authcore/invite/{token}/accept` | acceptInvitationAction | I |
| `GET /api/app/authcore/auth-config` → `{signUpMode, providers}` | SIGN_UP_MODE + publicAuthProviders() (startup fails on an unsafe OIDC_PROVIDER_ID / non-GUID ENTRA_TENANT_ID, like providers.ts) | U, I |

### Better Auth endpoints

- [x] `POST /sign-in/email` (JSON + urlencoded, formCsrf, rememberMe, callbackURL Location, twoFactorRedirect) — I, E, M
- [x] `POST /sign-up/email` (sign-up policy, generic duplicate response when verification is required, 422 otherwise, verification email; HIBP error/outage is returned for existing emails too, so there is no enumeration) — I (`TestSignUpNoEnumerationThroughHIBP`), E
- [x] `POST /sign-out` (body `callbackURL`/`disableRedirect`/`state`; RP-initiated logout for genericOAuth Entra/OIDC accounts via discovery `end_session_endpoint`: `{success,url,redirect}` + `Location`; web `signOut()` follows the URL like redirectPlugin) — I (`TestSignOutProviderLogout`), U, W
- [x] `GET /get-session` (no-store, `null` when signed out; POST → 405 since deferSessionRefresh is off) — I
- [x] `POST /change-password` (revokeOtherSessions rotation, HIBP) — I, E, M
- [x] `POST /request-password-reset`, `GET /reset-password/:token`, `POST /reset-password` — I
- [x] `GET /verify-email` (auto sign-in + second-factor guard) — I
- [x] `POST /sign-in/magic-link`, `GET /magic-link/verify` — I
- [x] `POST /two-factor/enable|verify-totp|verify-backup-code|generate-backup-codes|disable` (attempt counter, 10-failure lock, trust device) — I, E
- [x] `POST /two-factor/get-totp-uri`, `/two-factor/send-otp` (400 OTP_NOT_CONFIGURED: no sendOTP in auth.ts), `/two-factor/verify-otp` (no challenge → 401 INVALID_TWO_FACTOR_COOKIE) — I (`TestUserEndpoints`)
- [x] `GET /passkey/generate-register-options` (fresh session, revoked guard) — I
- [x] `POST /passkey/verify-registration`, `GET /passkey/generate-authenticate-options`, `POST /passkey/verify-authentication`, `GET /passkey/list-user-passkeys`, `POST /passkey/delete-passkey|update-passkey` — I (`TestPasskeyCeremonies`: software ES256 authenticator using the SPA's JSON shape; wrong origin, single-use challenge, counter regression, bad signature, unknown credential, a Node-format row signs in, ownership 401s, JSON key order). Not run with a browser virtual authenticator.
- [x] `GET /list-sessions` (fresh-session 403), `POST /revoke-session` (other users' tokens ignored, `session.ended` audit), `/revoke-sessions`, `/revoke-other-sessions` (current token kept), `/update-session`, `/update-user` (FIELD_NOT_ALLOWED / EMAIL_CAN_NOT_BE_UPDATED), `/verify-password` — I (`TestSessionEndpoints`, `TestUserEndpoints`)
- [x] `POST /change-email` (400 CHANGE_EMAIL_DISABLED), `/delete-user` (404), `GET /delete-user/callback` (404): disabled in auth.ts — I
- [x] `GET /ok` — I; [x] `GET /error`: the development HTML is better-auth's page byte for byte (`errorpage_template.go` generated from error.mjs; `TestErrorPageMatchesBetterAuth` against `testdata/error-page.json` rendered by the real endpoint); production 302 with URLSearchParams encoding — U
- [x] Admin plugin: get-user, list-users, create-user (`data` spread: additional + ban fields, role from `data.role`, ban permission check, INVALID_ROLE_TYPE), update-user (per-field set-role / ban / set-email / set-phone permission checks like routes.mjs), set-role, ban/unban (+ expired-ban lift on session create), impersonate/stop (impersonation hidden from list-sessions, YOU_CANNOT_IMPERSONATE_ADMINS), list-user-sessions, revoke-user-session(s), remove-user, set-user-password, has-permission (default roles + BETTER_AUTH_ADMIN_USER_IDS) — I (`TestAdminPluginEndpoints`, `TestAdminUserIDsGrantAllPermissions`). Note: remove-user of a user with audit history fails in Postgres (audit_events.actor_id `ON DELETE SET NULL` vs the append-only trigger); the Node app hits the same constraint.

### Cross-cutting behaviours

- [x] scrypt hash compatibility (the TS seed password signs in on Go) — E, M
- [x] Signed session cookie, 8h Max-Age, attributes — I (`__Secure-` naming is covered by foundation tests)
- [x] Rate limits: global 30/60; `/sign-in/*` 30/60; `/sign-up`, `/change-password` 3/10; `/two-factor/*` 3/10; magic link 5/60; reset and verification-email 5/300; `/sso/` 60/60; 429 + `X-Retry-After` + `Retry-After` — U, I
- [x] Lockout 5/15 min, 429 `retry-after: 900`, no enumeration — I, E
- [x] CSRF / trusted origins (INVALID_ORIGIN, cross-site navigate block, callbackURL validation) — I, E. Origin and callback matching is a port of `matchesOriginPattern` + `wildcardMatch` (wildcard `https://*.example.com`, host-only `*.example.com`, IPv4 wildcard guard, custom schemes), checked against 440 cases from the real module (`TestMatchesOriginPatternFixtures`, `testdata/gen-origin-fixtures.mjs`) and end to end (`TestWildcardTrustedOrigins`). `BETTER_AUTH_TRUSTED_ORIGINS` entries are split on "," and not trimmed (better-auth does not trim them); `TRUSTED_ORIGINS` is trimmed (auth.ts does).
- [x] Revoked-session guard (401 SESSION_REVOKED) — I
- [x] Second-factor session guard for magic link, verify-email and passkey — I. OAuth callback and SAML ACS cases run through `app.AuthSessions.CreateSession` — I (`TestAuthSessionsPort`)
- [x] Membership session revocation, other tenants keep working, absolute expiry — I
- [x] MFA policy in `/api/app/session`; blocked users can load account security and use `/api/auth/*`; `/api/app` actions get 403 `mfa_required` — I
- [x] Sign-up policy open/invite/closed + `x-dingodocs-invitation` — U, I
- [x] Authentication audit rows per membership — I
- [x] Active organisation cookie on create-organisation — I

### Pages (SPA)

- [x] `/sign-in` — E (keyboard access, two_factor_required alert), W
- [x] `/sign-in/two-factor` — E (scratch MFA run, see below)
- [x] `/sign-up` → `/onboarding` → `/dashboard` — E (scratch journey spec, deleted after the run)
- [x] `/forgot-password`, `/reset-password` — E (scratch)
- [x] `/account/security` — E
- [x] `/onboarding` — E (scratch)
- [~] `/invite/:token` (page untested; the accept backend is I)
- The `(auth)` layout is ported in `AuthLayout`, with the banner bundled from `web/src/domains/authcore/assets/`.
- `web/src/domains/authcore/auth-client.ts` replaces `src/lib/auth/client.ts` (`authClient`, `signIn`, `signUp`, `signOut`, twoFactor, passkey via `navigator.credentials`, `$fetch`). It is exported from `@/domains/authcore`.

### Ported tests

- rate-limit-headers (4) → `TestWithStandardRetryAfter`
- revoked-session-guard (1) → `TestIsAllowedForRevokedSession` + I `TestSessionRevocation`, `TestAuthSessionsPort`
- second-factor-session-guard (6) → `TestSecondFactorGuard`
- second-factor-session.integration (6 of 6): magic link ×2, verify-email ×2 → `TestSecondFactorSessionBlocks`; OAuth callback ×2 → `TestAuthSessionsPort` (through the port federation calls)
- session-revocation.integration (4) → `TestSessionRevocation`, `TestSignInSessionAndSignOut`
- sign-in-identifier (6) → `TestEmailIdentifier`
- sign-up-policy (8) → `TestSignUpPolicy`; sign-up-policy.integration (3) → `TestSignUpPolicyModes`
- two-factor (4) → web `authcore.test.ts` + Go `TestTwoFactorHelpers`
- client.test.ts → web `authcore.test.ts` (+ signOut provider redirect)
- security-retention.integration account-security cases (3) + updateOrganisationMemberRole / revokeSecureInvitation scoping / listOrganisationUsers / listPendingInvitations / revokeOwnSession → `TestAccountSecurityPermissions`
- e2e-rate-limit (5): `src/test/e2e-rate-limit.ts` is a Playwright helper and stays TS (its vitest passes unchanged). `TestRateLimitHeadersForE2EHelper` checks the Go server emits what it reads (IP 429: `Retry-After` = `X-Retry-After` ≤ 60; lockout: `Retry-After: 900` without `X-Retry-After`).
- providers.ts → `TestAuthProviderConfiguration`, `TestEndSessionURL`
- SecurityControls portal reuse → web `security-controls.test.tsx`

### E2E runs (Go `dingodocs serve`, embedded SPA, TS-seeded `dingodocs_authcore_e2e`, PLAYWRIGHT_BASE_URL=http://127.0.0.1:3311)

- `account-security.spec.ts` (chromium): 2/2 pass.
- `mfa.spec.ts` (chromium): "sign-in explains…" passes. "admin enrols TOTP…" fails only at the shell's `Sign out` button (platform placeholder). It passed in a scratch copy that replaced that click with `POST /api/auth/sign-out`.
- `auth.spec.ts` (chromium): the 3 auth-core tests pass (keyboard access, lockout, CSRF). The other 7 fail on pages owned by other domains (dashboard, imports, settings, integrations, engagements, reports).
- mobile-chrome: the 5 auth-core tests pass.
- Tester Army `accounts.e2e.ts` was **not** run (its harness still starts Next; tooling owns the wiring). A scratch Playwright copy of its auth-core part (sign-up → onboarding → dashboard) passed. The time-zone steps belong to platform.

### Review fixes (round 2)

- Sign-up enumeration (blocker): the HIBP-wrapped hash error is returned
  for existing emails too.
- `/api/auth/*` catch-all: unknown paths reach the engine, are rate
  limited and get better-call's bare 404. Federation's specific chi routes
  still win.
- Body cap for `/api/auth` POSTs raised from 1 MiB to 16 MiB (route.ts had
  none; 16 MiB matches next.config.ts `proxyClientMaxBodySize`). Over the
  cap → bare 413 (memory guard; not reachable by real clients).
- Magic-link delivery failure now fails the request (better-auth awaits
  `sendMagicLink` without `runInBackgroundOrAwait`); verification and reset
  mail failures stay logged-and-swallowed like better-auth.
- `Register` logs `auth.email.noop_sender` when `d.Email` is still the Noop
  and REQUIRE_EMAIL_VERIFICATION is on.
- Passkey expected origin: auth.ts sets `passkey({ origin: new
  URL(baseURL).origin })`, so better-auth's `getExpectedOrigins` returns
  that single origin and never adds a trusted clientData origin. The review
  gap ("second trusted origin fails") describes the no-`origin` branch;
  DingoDocs' Node app also rejects it, so Go keeps `[BETTER_AUTH_URL origin]`.
- `SecurityControls` takes an optional `twoFactorEnabled` and falls back to
  the session; it is exported from `@/domains/authcore` for the portal.
- Sign-in page: the sign-up prompt waits for `/auth-config` instead of
  showing open-mode text in closed/invite mode (the email form renders
  immediately, as the E2E specs need).

### E2E runs, round 2 (Go `dingodocs serve`, embedded SPA, `dingodocs_authcore_e2e`, PLAYWRIGHT_BASE_URL=http://127.0.0.1:3311, chromium)

- `account-security.spec.ts` 2/2, `auth.spec.ts` keyboard / lockout / CSRF 3/3, `mfa.spec.ts` "sign-in explains…" pass.
- `mfa.spec.ts` "admin enrols TOTP…" still fails at the platform placeholder
  shell (no `Sign out` button on rewrite/auth-core). A scratch copy that
  replaced only that click with `POST /api/auth/sign-out` passed (2/2) and
  was deleted. The rewrite/platform branch already calls
  `/api/auth/sign-out`; it should call `signOut()` from `@/domains/authcore`
  so IdP logout URLs are followed.
- The grep also matched `auth.spec.ts` "engagement workspace tabs…"
  (engagements domain), which fails on this branch.

### Gaps / follow-ups

- Acceptance suites are not green on this branch alone: mfa.spec test 1
  needs platform's shell, 7 auth.spec tests need other domains' pages, and
  the Tester Army suites (`accounts.e2e.ts`, `auth.setup.e2e.ts`) were not
  run: their harness (`e2e.config.ts`, tooling-owned) still starts Next.
- auth-federation must switch its own session/user creation, limiter,
  revoked guard and origin check (`ba.go`) to `d.Services.AuthSessions()`.
  Until then federation keeps its separate copies and a separate limiter.
  Platform can drop its local account-security fallbacks and use
  `d.Services.AccountSecurity()` directly.
- Email: delivery depends on integrations-ops' `Provide` replacing the
  Noop (rewrite/integrations-ops has `mail.NewSender`). Nothing on this
  branch exercises the real sender; tests use a capturing fake.
- Passkeys are tested with a Go software authenticator, not a browser
  virtual authenticator (CDP); the SPA's navigator.credentials conversion
  is only unit-tested for base64url.
- The rate limiter is per process, the same as Better Auth's memory store.
- `services.go` is foundation-owned; this branch adds methods and the
  `AuthSessions` port there (additive, no existing signature changed), as
  the review asked. The integrator should accept or move it.
- The generated skeleton above repeats each section three times (bug in
  foundation's `tools/rewrite/ownership.py`); this section is the source of
  truth.
