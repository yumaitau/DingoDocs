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
- Port: `d.Services.SetAccountSecurity(*AccountSecurity)`. The extended
  interface `authcore.AccountSecurityPort` (type-assert) exposes all of
  account-security.ts for platform/portal: ListUserDevices,
  RevokeOwnSession, RevokeOrganisationUserSessionsCount,
  ListOrganisationUsers, Create/List/Accept/RevokeSecureInvitation and
  UpdateOrganisationMemberRole.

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
| `GET /api/app/authcore/auth-config` → `{signUpMode, providers}` | SIGN_UP_MODE + publicAuthProviders() | ~ |

### Better Auth endpoints

- [x] `POST /sign-in/email` (JSON + urlencoded, formCsrf, rememberMe, callbackURL Location, twoFactorRedirect) — I, E, M
- [x] `POST /sign-up/email` (sign-up policy, generic duplicate response when verification is required, 422 otherwise, verification email) — I, E
- [x] `POST /sign-out` — I
- [x] `GET /get-session` (no-store, `null` when signed out; POST → 405 since deferSessionRefresh is off) — I
- [x] `POST /change-password` (revokeOtherSessions rotation, HIBP) — I, E, M
- [x] `POST /request-password-reset`, `GET /reset-password/:token`, `POST /reset-password` — I
- [x] `GET /verify-email` (auto sign-in + second-factor guard) — I
- [x] `POST /sign-in/magic-link`, `GET /magic-link/verify` — I
- [x] `POST /two-factor/enable|verify-totp|verify-backup-code|generate-backup-codes|disable` (attempt counter, 10-failure lock, trust device) — I, E
- [~] `POST /two-factor/get-totp-uri`, `/two-factor/send-otp` (400 OTP_NOT_CONFIGURED: no sendOTP in auth.ts), `/two-factor/verify-otp`
- [x] `GET /passkey/generate-register-options` (fresh session, revoked guard) — I
- [~] `POST /passkey/verify-registration`, `GET /passkey/generate-authenticate-options`, `POST /passkey/verify-authentication`, `GET /passkey/list-user-passkeys`, `POST /passkey/delete-passkey|update-passkey` (no authenticator test yet)
- [~] `GET /list-sessions`, `POST /revoke-session|revoke-sessions|revoke-other-sessions|update-session|update-user|verify-password`
- [~] `POST /change-email` (400 CHANGE_EMAIL_DISABLED), `/delete-user` (404), `GET /delete-user/callback` (404): disabled in auth.ts
- [x] `GET /ok` — I; [~] `GET /error` (production 302 matches; dev HTML simplified)
- [~] Admin plugin: get-user, list-users, create-user, update-user, set-role, ban/unban, impersonate/stop, list-user-sessions, revoke-user-session(s), remove-user, set-user-password, has-permission (default roles + BETTER_AUTH_ADMIN_USER_IDS). Not covered by any test.

### Cross-cutting behaviours

- [x] scrypt hash compatibility (the TS seed password signs in on Go) — E, M
- [x] Signed session cookie, 8h Max-Age, attributes — I (`__Secure-` naming is covered by foundation tests)
- [x] Rate limits: global 30/60; `/sign-in/*` 30/60; `/sign-up`, `/change-password` 3/10; `/two-factor/*` 3/10; magic link 5/60; reset and verification-email 5/300; `/sso/` 60/60; 429 + `X-Retry-After` + `Retry-After` — U, I
- [x] Lockout 5/15 min, 429 `retry-after: 900`, no enumeration — I, E
- [x] CSRF / trusted origins (INVALID_ORIGIN, cross-site navigate block, callbackURL validation) — I, E
- [x] Revoked-session guard (401 SESSION_REVOKED) — I
- [x] Second-factor session guard for magic link and verify-email — I. The SAML/OAuth decisions run through the exported `DecideSecondFactorSession` — U (callers are in auth-federation)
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
- revoked-session-guard (1) → `TestIsAllowedForRevokedSession` + I `TestSessionRevocation`
- second-factor-session-guard (6) → `TestSecondFactorGuard`
- second-factor-session.integration (4 of 6: magic link ×2, verify-email ×2) → `TestSecondFactorSessionBlocks`. The two OAuth-callback cases belong to auth-federation.
- session-revocation.integration (4) → `TestSessionRevocation`, `TestSignInSessionAndSignOut`
- sign-in-identifier (6) → `TestEmailIdentifier`
- sign-up-policy (8) → `TestSignUpPolicy`; sign-up-policy.integration (3) → `TestSignUpPolicyModes`
- two-factor (4) → web `authcore.test.ts` + Go `TestTwoFactorHelpers`
- client.test.ts → web `authcore.test.ts`
- e2e-rate-limit (5): harness code used by tests/e2e/support (tooling). Not re-ported; the Go server emits the headers it reads.

### E2E runs (Go `dingodocs serve`, embedded SPA, TS-seeded `dingodocs_authcore_e2e`, PLAYWRIGHT_BASE_URL=http://127.0.0.1:3311)

- `account-security.spec.ts` (chromium): 2/2 pass.
- `mfa.spec.ts` (chromium): "sign-in explains…" passes. "admin enrols TOTP…" fails only at the shell's `Sign out` button (platform placeholder). It passed in a scratch copy that replaced that click with `POST /api/auth/sign-out`.
- `auth.spec.ts` (chromium): the 3 auth-core tests pass (keyboard access, lockout, CSRF). The other 7 fail on pages owned by other domains (dashboard, imports, settings, integrations, engagements, reports).
- mobile-chrome: the 5 auth-core tests pass.
- Tester Army `accounts.e2e.ts` was **not** run (its harness still starts Next; tooling owns the wiring). A scratch Playwright copy of its auth-core part (sign-up → onboarding → dashboard) passed. The time-zone steps belong to platform.

### Gaps / follow-ups

- Passkey ceremonies are not exercised end to end (needs a CDP virtual-authenticator test).
- Admin plugin, list/revoke-session, update-user and verify-password endpoints have no tests.
- The `/error` dev HTML is simplified.
- The rate limiter is per process, like Better Auth's memory store.
- The SAML ACS `trustsIdpMfa` callback is wired in auth-federation, via `DecideSecondFactorSession`.
- Email goes through `d.Email`, a Noop until integrations-ops provides a sender.
- Platform must render `Sign out` (call `signOut()` from `@/domains/authcore`, then navigate to `/sign-in`) for mfa.spec, and must port `/account/preferences`.
