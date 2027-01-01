// JSON shapes returned by internal/app/engagements (Drizzle row parity).

export type Client = {
  id: string;
  organisationId: string;
  name: string;
  legalName: string | null;
  tradingName: string | null;
  industry: string | null;
  address: string | null;
  notes: string | null;
  securityClassification: string;
  branding: Record<string, unknown> | null;
  reportPreferences: Record<string, unknown> | null;
  retentionPolicy: Record<string, unknown> | null;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
};

export type EngagementStatus =
  | "proposed"
  | "scoping"
  | "scheduled"
  | "ready"
  | "testing"
  | "reporting"
  | "peer_review"
  | "quality_assurance"
  | "client_review"
  | "retesting"
  | "complete"
  | "archived"
  | "cancelled";

export type Pagination = {
  page: number;
  pageSize: number;
  total: number;
};

export type Engagement = {
  id: string;
  organisationId: string;
  clientId: string;
  clientName?: string;
  name: string;
  reference: string;
  type: string;
  status: EngagementStatus;
  startDate: string | null;
  endDate: string | null;
  reportingDeadline: string | null;
  objectives: string | null;
  assumptions?: string | null;
  constraints?: string | null;
  dependencies?: string | null;
  version?: number;
  securityClassification: string;
  health: string;
  progress: number;
  programId: string | null;
  recurrence: string | null;
  createdAt: string;
  updatedAt: string;
  archivedAt: string | null;
};

export type ScopeVersion = {
  id: string;
  version: number;
  status: string;
  changeSummary: string | null;
  createdBy: string;
};

export type ScopeItem = {
  id: string;
  name: string;
  type: string;
  value: string;
  environment?: string | null;
  scopeStatus: string;
  exclusionReason: string | null;
  testingRestrictions: string | null;
  approvedMethods?: string[];
};

export type Asset = {
  id: string;
  name: string;
  type: string;
  identifier: string;
  environment?: string | null;
  owner?: string | null;
  criticality: string | null;
  updatedAt?: string;
};

export type Rules = {
  id: string;
  version: number;
  permittedTestTimes: string | null;
  sourceIpAddresses: string[];
  approvedTooling: string[];
  prohibitedTechniques: string[];
  stopTestingProcedure: string | null;
  escalationProcedure: string | null;
  evidenceHandling?: string | null;
  dataDestruction?: string | null;
  approvedAt: string | null;
};

export type Member = {
  id: string;
  userId: string;
  role: string;
  name: string;
  email: string;
};

export type AvailableMember = {
  userId: string;
  role: string;
  name: string;
  email: string;
};

export type Note = {
  id: string;
  title: string;
  kind: string;
  visibility: string;
  authorId?: string | null;
  updatedAt?: string;
  content: Record<string, unknown>;
};

export type TimelineEvent = {
  id: string;
  occurredAt: string;
  endedAt?: string | null;
  phase: string;
  operator?: string | null;
  sourceHost?: string | null;
  destinationHost?: string | null;
  tool?: string | null;
  description: string;
  commands: string | null;
  commandOutput?: string | null;
  consultantId?: string | null;
  attackMappings: string[];
  detectionStatus?: string | null;
  detectionNotes?: string | null;
  timeToDetectSeconds?: number | null;
  clientVisible: boolean;
  version?: number;
  /** Linked files this person may open; the others are only counted. */
  evidence?: Array<{ id: string; filename: string; mediaType: string }>;
  unavailableEvidence?: number;
  rulesCheck?: RulesCheck;
};

export type DetectionCounts = Record<
  "missed" | "detected" | "alerted" | "blocked" | "notTested" | "notRecorded",
  number
>;
type DetectionGroup = { entries: number; outcomes: DetectionCounts };

/** The whole log counted by detection outcome and ATT&CK technique. */
export type DetectionSummary = DetectionGroup & {
  medianSeconds: number | null;
  medianTime: string;
  timedEntries: number;
  unusedTimes: number;
  techniques: Array<DetectionGroup & { id: string }>;
  withoutTechnique: DetectionGroup;
};

/** One log entry compared with the approved rules of engagement. */
export type RulesCheck = {
  result: "outside" | "not_checked" | "within";
  rulesVersion: number | null;
  approvedLater?: boolean;
  source: "listed" | "unlisted" | "not_checked";
  sourceReason: string;
  time: "within" | "outside" | "not_checked";
  timeReason: string;
};

export type Task = {
  id: string;
  engagementId: string | null;
  engagementName?: string | null;
  title: string;
  description: string | null;
  status: string;
  priority: string;
  assigneeId: string | null;
  dueAt: string | null;
  canEdit?: boolean;
};

export type TimeEntry = {
  id: string;
  userId?: string;
  category: string;
  hours: string;
  billable: boolean;
  description: string | null;
  startedAt: string;
};

export type Workspace = {
  engagement: Engagement;
  scopeVersions: ScopeVersion[];
  currentScope: ScopeVersion | null;
  currentScopeItems: ScopeItem[];
  assets: Asset[];
  rules: Rules[];
  members: Member[];
  availableMembers: AvailableMember[];
  formerMembers?: Array<{ userId: string; name: string }>;
  ruleAcknowledgements: Array<{ rulesId: string; userId: string }>;
  notes: Note[];
  timeline: TimelineEvent[];
  detection?: DetectionSummary;
  evidenceOptions?: LinkOption[];
  tasks: Task[];
  timeEntries: TimeEntry[];
  canManageMembers?: boolean;
  canManageScope?: boolean;
  canEditEngagement?: boolean;
  canApproveFindings?: boolean;
};

export type RunbookStep = {
  id: string;
  position: number;
  title: string;
  objective: string | null;
  procedure: string;
  expectedEvidence: string | null;
  status: string;
  notes: string | null;
  findingId: string | null;
  evidenceId: string | null;
  taskId: string | null;
  completedBy?: string | null;
  completedAt?: string | null;
};

export type EngagementRunbook = {
  id: string;
  templateName: string;
  templateVersion: number;
  status: string;
  steps: RunbookStep[];
};

export type RunbookTemplate = {
  id: string;
  name: string;
  description: string | null;
  assessmentTypes: string[];
  tags?: string[];
  version: number;
  status: string;
  steps: Array<{
    id: string;
    position: number;
    title: string;
    procedure: string;
    objective?: string | null;
    expectedEvidence?: string | null;
    required?: boolean;
  }>;
};

export type LinkOption = { id: string; label: string; title?: string };
