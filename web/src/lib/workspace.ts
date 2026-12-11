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
