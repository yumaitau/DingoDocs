// JSON shapes returned by internal/app/portal (see handlers.go / types.go).
import type { PortalCleanupItem } from "./cleanup";

export type EngagementFindingSummary = {
  total: number;
  open: number;
  criticalHighOpen: number;
  riskAccepted: number;
  resolved: number;
};

export type PortalFindingOccurrence = {
  engagementId: string;
  engagementName: string;
  engagementReference: string | null;
  findingId: string;
  identifier: string;
  status: string;
  severity: string;
  failedRetests: number;
};

export type PortalRecurringFinding = {
  title: string;
  severity: string;
  reason: string;
  assessmentCount: number;
  failedRetestCount: number;
  occurrences: PortalFindingOccurrence[];
};

export type PortalRiskAcceptedItem = {
  findingId: string;
  engagementId: string;
  engagementName: string;
  engagementReference: string | null;
  identifier: string;
  title: string;
  severity: string;
  clientOwner: string | null;
  acceptedBy: string | null;
  rationale: string | null;
  acceptedAt: string | null;
};

export type PortalPosture = {
  sharedEngagements: number;
  totalFindings: number;
  openFindings: number;
  resolvedFindings: number;
  riskAcceptedCount: number;
  openBySeverity: Record<string, number>;
  openDefinition: string;
  recurringTotal: number;
  recurringFindings: PortalRecurringFinding[];
  riskAcceptedItems: PortalRiskAcceptedItem[];
};

export type PortalEngagement = {
  id: string;
  organisationId: string;
  clientId: string;
  name: string;
  reference: string | null;
  type: string;
  status: string;
  startDate: string | null;
  endDate: string | null;
  objectives: string | null;
  securityClassification: string | null;
  clientName: string;
  contactId: string;
  accessLevel: string;
  findingSummary?: EngagementFindingSummary;
};

export type SearchResult = {
  type: string;
  id: string;
  title: string;
  subtitle: string | null;
  href: string;
  rank: number;
};

export type PortalListData = {
  query: string;
  engagements: PortalEngagement[];
  results: SearchResult[];
  posture?: PortalPosture;
};

export type PortalFinding = {
  id: string;
  identifier: string;
  title: string;
  status: string;
  severity: string;
  executiveSummary: string | null;
  businessImpact: string | null;
  remediation: string | null;
  verificationGuidance: string | null;
  evidenceIds?: string[];
  affectedAssets?: string[];
  clientOwner: string | null;
  dueAt: string | null;
  retestStatus: string | null;
  version: number;
  publishedAt: string | null;
};

export type PortalReport = {
  id: string;
  title: string;
  reportStatus: string;
  versionId: string;
  version: number;
  versionStatus: string;
  reviewRevision: string;
  publishedAt: string | null;
  clientApprovedAt: string | null;
};

export type PortalComment = {
  id: string;
  targetType: string;
  targetId: string;
  body: string;
  parentId: string | null;
  /** Set for portal contacts; staff are shown as the assessment team. */
  contactName: string | null;
  createdAt: string;
  editedAt: string | null;
  canEdit?: boolean;
  canRemove?: boolean;
};

export type RemediationUpdate = {
  id: string;
  findingId: string;
  status: string;
  owner: string | null;
  note: string | null;
  createdAt: string;
};

/** Client-safe retest attempt (no snapshots, comparison, notes or assignee). */
export type PortalRetestAttempt = {
  id: string;
  findingId: string;
  status: string;
  outcome: string | null;
  scheduledFor: string | null;
  requestedAt: string;
  completedAt: string | null;
};

/** Internal (workspace) retest attempt. */
export type RetestAttempt = {
  id: string;
  findingId: string;
  assignedTo: string | null;
  status: string;
  outcome: string | null;
  notes: string | null;
  scheduledFor: string | null;
  originalFindingVersion: number;
  requestedAt: string;
  completedAt: string | null;
};

export type RetestNote = {
  id: string;
  retestAttemptId: string;
  visibility: string;
  body: string;
  createdAt: string;
};

export type PortalEngagementData = {
  engagement: PortalEngagement;
  approvedScope: { version: number; approvedAt: string | null } | null;
  scope: Array<{
    id: string;
    name: string;
    value: string;
    scopeStatus: string;
    testingRestrictions: string | null;
  }>;
  findings: PortalFinding[];
  reports: PortalReport[];
  evidence: Array<{
    id: string;
    originalFilename: string;
    mediaType: string;
    sha256: string;
    version: number;
    createdAt: string;
  }>;
  comments: PortalComment[];
  remediationUpdates: RemediationUpdate[];
  retestAttempts: PortalRetestAttempt[];
  retestNotes: RetestNote[];
  /** Items released by the assessment team; absent or empty by default. */
  cleanup?: PortalCleanupItem[];
  jiraConnected?: boolean;
  analytics: {
    openBySeverity: Record<string, number>;
    remediationStatusCounts: Record<string, number>;
    retestOutcomeCounts: Record<string, number>;
    overdueCount: number;
    openCount: number;
  };
};

export type Device = {
  id: string;
  userAgent: string | null;
  ipAddress: string | null;
  createdAt: string;
  updatedAt: string;
  expiresAt: string;
};

export type EngagementRetests = {
  attempts: Array<{
    attempt: RetestAttempt;
    finding: { id: string; identifier: string; title: string; status?: string };
  }>;
  notes: RetestNote[];
  attachments: Array<{
    retestAttemptId: string;
    evidenceId: string;
    filename: string;
    classification: string;
  }>;
  availableEvidence: Array<{ id: string; filename: string }>;
  members: Array<{ userId: string; name: string }>;
  canManageRetests?: boolean;
};

export type PortalAdministration = {
  clientId: string;
  contacts: Array<{ id: string; name: string; email: string }>;
  grants: Array<{
    id: string;
    contactId: string;
    accessLevel: string;
    name: string;
    email: string;
  }>;
  findings: Array<{
    id: string;
    identifier: string;
    title: string;
    status: string;
    publishedAt: string | null;
    clientVisible: boolean;
  }>;
  reports: Array<{
    reportId: string;
    title: string;
    reportStatus?: string;
    version: number;
    versionId: string;
    versionStatus: string;
    clientVisible: boolean;
  }>;
  availableMemberCount: number;
  canManageAccess?: boolean;
  canManageVisibility?: boolean;
};
