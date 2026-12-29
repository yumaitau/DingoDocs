// Data contracts of internal/app/importsexchange (handlers.go).
export type ImportSummary = {
  total: number;
  new: number;
  duplicate: number;
  selected: number;
  /** Set when records were combined into fewer findings. */
  findings?: number;
  /** Existing findings that gained assets. */
  updated?: number;
};

export type RecentImportRun = {
  id: string;
  engagementId: string;
  engagementName: string;
  engagementReference: string;
  adapter: string;
  sourceFilename: string;
  status: string;
  summary: ImportSummary;
  createdAt: string;
  appliedAt: string | null;
  canManage?: boolean;
};

export type ImportsPageData = {
  engagements: Array<{ id: string; name: string; reference: string }>;
  adapters: string[];
  canExport: boolean;
  recentRuns?: RecentImportRun[];
  timeZone?: string;
};

export type ImportRun = {
  id: string;
  engagementId: string;
  adapter: string;
  sourceFilename: string;
  sourceSha256: string;
  status: string;
  summary: ImportSummary;
};

export type ImportItem = {
  id: string;
  title: string;
  severity: string;
  assetIdentifier: string | null;
  action: string;
  selected: boolean;
};

export type ImportPreviewData = {
  run: ImportRun;
  items: ImportItem[];
  engagement?: { id: string; name: string; reference: string };
  canManage?: boolean;
  /** By item id, the open finding a record joins when combining. */
  existing?: Record<string, { id: string; identifier: string }>;
  /** Findings this applied import created that can still be removed. */
  removable?: string[];
};

export type OrganisationImportState = { message?: string; error?: string };

export const importsKey = ["importsexchange", "imports"] as const;
export const importPreviewKey = (id: string) =>
  ["importsexchange", "imports", id] as const;

export const endpoints = {
  importsPage: "/api/app/importsexchange/imports",
  importPreview: (id: string) =>
    `/api/app/importsexchange/imports/${encodeURIComponent(id)}`,
  previewScannerImport: "/api/app/importsexchange/preview-scanner-import",
  removeFindings: (engagementId: string) =>
    `/api/app/findings/engagements/${encodeURIComponent(engagementId)}/remove-findings`,
  applyScannerImport: (id: string) =>
    `/api/app/importsexchange/imports/${encodeURIComponent(id)}/apply`,
  discardScannerImport: (id: string) =>
    `/api/app/importsexchange/imports/${encodeURIComponent(id)}/discard`,
  undoScannerImport: (id: string) =>
    `/api/app/importsexchange/imports/${encodeURIComponent(id)}/undo`,
  importOrganisationBundle:
    "/api/app/importsexchange/import-organisation-bundle",
  organisationExport: (mode: "data" | "migration") =>
    `/api/exports/organisation?mode=${encodeURIComponent(mode)}`,
};

/** Builds the apply payload from the preview form: checked itemIds only. */
export function selectedItemIds(form: HTMLFormElement | FormData) {
  const data = form instanceof FormData ? form : new FormData(form);
  return data.getAll("itemIds").map(String);
}
