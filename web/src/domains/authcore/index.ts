// Domain-owned UI for authcore. Only the authcore agent edits files in this directory.
// The SPA replacement for src/lib/auth/client.ts (signOut is used by the
// platform shells' "Sign out" button).
export { authClient, signIn, signOut, signUp } from "./auth-client";
