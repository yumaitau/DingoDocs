import { ApiError } from "./api";

// Keep unsent files mounted during a temporary outage, never after an
// authorisation failure or a missing engagement.
export function isTransientRefreshError(error: unknown) {
  return (
    error instanceof TypeError ||
    (error instanceof ApiError &&
      (error.status === 408 || error.status === 429 || error.status >= 500))
  );
}

/**
 * Props every engagement-workspace section receives (see
 * docs/rewrite/ARCHITECTURE.md §9.2). The engagements page lazily imports
 * sections owned by other domains from web/src/domains/<owner>/workspace.tsx.
 */
export type WorkspaceSectionProps = {
  engagementId: string;
  organisationId: string;
  userId: string;
  timeZone: string;
};
