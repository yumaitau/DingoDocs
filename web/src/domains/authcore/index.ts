// Domain-owned UI for authcore. Only the authcore agent edits files in this directory.
// Public surface for other domains:
// - the SPA replacement for src/lib/auth/client.ts (the platform and portal
//   shells' "Sign out" button calls signOut(), then navigates to /sign-in;
//   signOut follows an identity-provider logout URL itself when one is
//   returned, like better-auth's redirectPlugin);
// - SecurityControls (src/app/(app)/account/security/security-controls.tsx),
//   reused by the portal security page as `<SecurityControls />`.
export { authClient, signIn, signOut, signUp } from "./auth-client";
export { SecurityControls, type PasskeySummary } from "./account-security-page";
