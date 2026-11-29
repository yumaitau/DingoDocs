// Shared by auth.ts and the proxy pathname signature so both resolve the
// same secret, including the non-production fallback.
export const DEVELOPMENT_AUTH_SECRET =
  "development-secret-change-before-production";

const PLACEHOLDER_AUTH_SECRETS = new Set([
  DEVELOPMENT_AUTH_SECRET,
  "replace-with-at-least-32-random-bytes",
]);

export function isPlaceholderAuthSecret(value: string) {
  return PLACEHOLDER_AUTH_SECRETS.has(value.trim().toLowerCase());
}

export function resolveAuthSecret(
  env: Partial<Record<"BETTER_AUTH_SECRET" | "NODE_ENV", string>> = process.env,
): string | null {
  const configured = env.BETTER_AUTH_SECRET?.trim();
  if (configured) {
    if (env.NODE_ENV === "production" && isPlaceholderAuthSecret(configured)) {
      return null;
    }
    return configured;
  }
  return env.NODE_ENV === "production" ? null : DEVELOPMENT_AUTH_SECRET;
}
