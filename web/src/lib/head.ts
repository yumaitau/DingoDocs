import { useEffect } from "react";

/**
 * Replaces Next `metadata`. Root template was "%s · DingoDocs" with default
 * "DingoDocs"; usePageTitle("Sign in") -> "Sign in · DingoDocs".
 */
export function formatTitle(title?: string | null) {
  return title ? `${title} · DingoDocs` : "DingoDocs";
}

export function usePageTitle(title?: string | null, description?: string) {
  useEffect(() => {
    document.title = formatTitle(title);
    if (description) {
      document
        .querySelector('meta[name="description"]')
        ?.setAttribute("content", description);
    }
  }, [title, description]);
}
