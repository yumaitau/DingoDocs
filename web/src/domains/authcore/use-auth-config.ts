import { useQuery } from "@tanstack/react-query";
import { api } from "@/lib/api";

export type PublicAuthProvider = {
  id: string;
  label: string;
  protocol: "social" | "oauth2";
};

export type AuthConfig = {
  signUpMode: "open" | "invite" | "closed";
  providers: PublicAuthProvider[];
};

/** SIGN_UP_MODE + publicAuthProviders(), which the Next pages read per request. */
export function useAuthConfig() {
  return useQuery({
    queryKey: ["authcore", "auth-config"],
    queryFn: () => api<AuthConfig>("/api/app/authcore/auth-config"),
    staleTime: 60_000,
  });
}
