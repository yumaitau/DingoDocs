import { NextResponse } from "next/server";
import { apiScopes } from "@/lib/api/scopes";
import { importAdapterNames } from "@/lib/imports/adapters";

const paginationParameters = [
  {
    name: "page",
    in: "query",
    schema: { type: "integer", minimum: 1, default: 1 },
  },
  {
    name: "pageSize",
    in: "query",
    schema: { type: "integer", minimum: 1, maximum: 100, default: 25 },
  },
];
const standardResponses = {
  "400": { $ref: "#/components/responses/ValidationError" },
  "401": { $ref: "#/components/responses/AuthenticationError" },
  "403": { $ref: "#/components/responses/PermissionError" },
};
const paginated = (
  resource: string,
  scope: string,
  parameters: object[] = [],
) => ({
  summary: `List ${resource}`,
  security: [{ bearerAuth: [scope] }, { cookieAuth: [] }],
  parameters: [...paginationParameters, ...parameters],
  responses: {
    "200": {
      description: `Tenant-scoped paginated ${resource} list`,
      content: {
        "application/json": {
          schema: { $ref: "#/components/schemas/PaginatedResponse" },
        },
      },
    },
    ...standardResponses,
  },
});

export function GET() {
  return NextResponse.json({
    openapi: "3.1.0",
    info: {
      title: "DingoDocs API",
      version: "1.0.0",
      description:
        "Versioned, tenant-scoped API. Bearer credentials are shown once, hashed at rest, and restricted to explicit scopes.",
    },
    servers: [{ url: "/api/v1" }],
    paths: {
      "/clients": {
        get: paginated("clients", "clients:read", [
          {
            name: "q",
            in: "query",
            schema: { type: "string", maxLength: 100 },
          },
          {
            name: "sort",
            in: "query",
            schema: { enum: ["name", "createdAt"] },
          },
          { name: "order", in: "query", schema: { enum: ["asc", "desc"] } },
        ]),
      },
      "/engagements": {
        get: paginated("engagements", "engagements:read", [
          { name: "status", in: "query", schema: { type: "string" } },
          {
            name: "sort",
            in: "query",
            schema: { enum: ["name", "createdAt"] },
          },
          { name: "order", in: "query", schema: { enum: ["asc", "desc"] } },
        ]),
        post: {
          summary: "Create an engagement",
          security: [{ bearerAuth: ["engagements:write"] }, { cookieAuth: [] }],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/CreateEngagement" },
              },
            },
          },
          responses: {
            "201": { description: "Engagement created" },
            "404": { description: "Client not found in the active tenant" },
            ...standardResponses,
          },
        },
      },
      "/findings": {
        get: paginated("findings", "findings:read", [
          {
            name: "engagementId",
            in: "query",
            schema: { type: "string", format: "uuid" },
          },
          { name: "status", in: "query", schema: { type: "string" } },
          {
            name: "severity",
            in: "query",
            schema: {
              enum: ["informational", "low", "medium", "high", "critical"],
            },
          },
        ]),
        post: {
          summary: "Create a draft finding write-up",
          security: [{ bearerAuth: ["findings:write"] }, { cookieAuth: [] }],
          responses: {
            "201": { description: "Draft finding created" },
            ...standardResponses,
          },
        },
      },
      "/reports": {
        get: paginated("reports", "reports:read", [
          {
            name: "engagementId",
            in: "query",
            schema: { type: "string", format: "uuid" },
          },
          { name: "status", in: "query", schema: { type: "string" } },
        ]),
        post: {
          summary: "Create a draft report",
          security: [{ bearerAuth: ["findings:write"] }, { cookieAuth: [] }],
          responses: {
            "201": { description: "Report created" },
            ...standardResponses,
          },
        },
      },
      "/reports/{id}/transition": {
        post: {
          summary: "Transition a report workflow status",
          description:
            "Publishing, superseding and archiving require report:publish; review gates require finding:approve. Service-account (dd_svc) keys are always refused these transitions with 403 service_account_forbidden.",
          security: [{ bearerAuth: ["findings:write"] }, { cookieAuth: [] }],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
          ],
          responses: {
            "200": { description: "Report transitioned" },
            ...standardResponses,
          },
        },
      },
      "/reports/{id}/export": {
        post: {
          summary:
            "Return report export metadata or queue generation (requires data:export; service-account keys are denied)",
          security: [{ bearerAuth: ["findings:write"] }, { cookieAuth: [] }],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
          ],
          responses: {
            "200": { description: "Export metadata" },
            ...standardResponses,
          },
        },
      },
      "/reports/{id}/exports/{format}": {
        post: {
          summary:
            "Download a rendered report export (PDF, DOCX, HTML, Markdown)",
          security: [{ cookieAuth: [] }],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
            {
              name: "format",
              in: "path",
              required: true,
              schema: { enum: ["pdf", "docx", "html", "markdown"] },
            },
          ],
          responses: {
            "200": { description: "Rendered report artifact" },
            "303": {
              description: "Redirect to short-lived signed download URL",
            },
            "404": { description: "Report export not found" },
            ...standardResponses,
          },
        },
      },
      "/reports/{id}/preview": {
        get: {
          summary: "Preview sandboxed HTML for the current report version",
          security: [{ cookieAuth: [] }],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
          ],
          responses: {
            "200": { description: "Sandboxed HTML report preview" },
            "404": { description: "Report not found" },
            ...standardResponses,
          },
        },
      },
      "/tasks": {
        get: paginated("tasks", "tasks:read", [
          {
            name: "engagementId",
            in: "query",
            schema: { type: "string", format: "uuid" },
          },
          { name: "status", in: "query", schema: { type: "string" } },
          {
            name: "sort",
            in: "query",
            schema: { enum: ["createdAt", "dueAt", "priority"] },
          },
        ]),
        post: {
          summary: "Create an engagement task",
          security: [{ bearerAuth: ["tasks:write"] }, { cookieAuth: [] }],
          responses: {
            "201": { description: "Task created" },
            ...standardResponses,
          },
        },
      },
      "/templates": {
        get: {
          summary: "List finding templates",
          security: [{ bearerAuth: ["findings:read"] }, { cookieAuth: [] }],
          parameters: [
            { name: "q", in: "query", schema: { type: "string" } },
            {
              name: "approvedOnly",
              in: "query",
              schema: { enum: ["true", "false"] },
            },
          ],
          responses: {
            "200": { description: "Finding templates" },
            ...standardResponses,
          },
        },
        post: {
          summary: "Create a finding template",
          security: [{ bearerAuth: ["findings:write"] }, { cookieAuth: [] }],
          responses: {
            "201": { description: "Template created" },
            ...standardResponses,
          },
        },
      },
      "/templates/{id}": {
        get: {
          summary: "Get a finding template",
          security: [{ bearerAuth: ["findings:read"] }, { cookieAuth: [] }],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
          ],
          responses: {
            "200": { description: "Finding template" },
            "404": { description: "Template not found" },
            ...standardResponses,
          },
        },
        post: {
          summary: "Create a new version of a finding template",
          security: [{ bearerAuth: ["findings:write"] }, { cookieAuth: [] }],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
          ],
          responses: {
            "201": { description: "Template version created" },
            "404": { description: "Template not found" },
            ...standardResponses,
          },
        },
      },
      "/findings/{id}/transition": {
        post: {
          summary: "Transition a finding workflow status",
          description:
            "Review, approval, publication and closure targets (changes_requested, peer_reviewed, qa_approved, published, retested, resolved, risk_accepted, closed) require finding:approve. Service-account (dd_svc) keys are always refused these transitions with 403 service_account_forbidden; agents stay on drafts.",
          security: [{ bearerAuth: ["findings:write"] }, { cookieAuth: [] }],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
          ],
          responses: {
            "200": { description: "Finding transitioned" },
            ...standardResponses,
          },
        },
      },
      "/findings/{id}/retest": {
        post: {
          summary: "Request a retest for a finding",
          security: [{ bearerAuth: ["findings:write"] }, { cookieAuth: [] }],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
          ],
          responses: {
            "201": { description: "Retest requested" },
            ...standardResponses,
          },
        },
      },
      "/findings/from-template": {
        post: {
          summary: "Create a draft finding from an approved template",
          security: [{ bearerAuth: ["findings:write"] }, { cookieAuth: [] }],
          responses: {
            "201": { description: "Finding created from template" },
            ...standardResponses,
          },
        },
      },
      "/engagements/{id}/time": {
        post: {
          summary: "Log time against an engagement",
          security: [{ bearerAuth: ["engagements:write"] }, { cookieAuth: [] }],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
          ],
          responses: {
            "201": { description: "Time entry created" },
            ...standardResponses,
          },
        },
      },
      "/engagements/{id}/runbook-steps/{stepId}": {
        post: {
          summary: "Update an engagement runbook step",
          security: [{ bearerAuth: ["engagements:write"] }, { cookieAuth: [] }],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
            {
              name: "stepId",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
          ],
          responses: {
            "200": { description: "Runbook step updated" },
            ...standardResponses,
          },
        },
      },
      "/engagements/{id}": {
        get: {
          summary: "Get an engagement",
          security: [{ bearerAuth: ["engagements:read"] }, { cookieAuth: [] }],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
          ],
          responses: {
            "200": { description: "Engagement" },
            "404": { description: "Engagement not found in the active tenant" },
            ...standardResponses,
          },
        },
      },
      "/engagements/{id}/notes": {
        get: {
          summary: "List engagement notes",
          security: [{ bearerAuth: ["engagements:read"] }, { cookieAuth: [] }],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
          ],
          responses: { "200": { description: "Notes" }, ...standardResponses },
        },
        post: {
          summary: "Create a testing-journal note",
          security: [{ bearerAuth: ["notes:write"] }, { cookieAuth: [] }],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
          ],
          responses: {
            "201": { description: "Note created" },
            ...standardResponses,
          },
        },
      },
      "/engagements/{id}/timeline": {
        get: {
          summary: "List testing timeline events",
          security: [{ bearerAuth: ["engagements:read"] }, { cookieAuth: [] }],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
          ],
          responses: {
            "200": { description: "Timeline" },
            ...standardResponses,
          },
        },
        post: {
          summary: "Record a testing timeline event",
          security: [{ bearerAuth: ["notes:write"] }, { cookieAuth: [] }],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
          ],
          responses: {
            "201": { description: "Timeline entry created" },
            ...standardResponses,
          },
        },
      },
      "/engagements/{id}/assets": {
        get: {
          summary: "List engagement assets",
          security: [{ bearerAuth: ["engagements:read"] }, { cookieAuth: [] }],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
          ],
          responses: { "200": { description: "Assets" }, ...standardResponses },
        },
        post: {
          summary: "Create an engagement asset",
          security: [{ bearerAuth: ["engagements:write"] }, { cookieAuth: [] }],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
          ],
          responses: {
            "201": { description: "Asset created" },
            ...standardResponses,
          },
        },
      },
      "/engagements/{id}/scope": {
        get: {
          summary: "Read the current scope version and items",
          security: [{ bearerAuth: ["engagements:read"] }, { cookieAuth: [] }],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
          ],
          responses: { "200": { description: "Scope" }, ...standardResponses },
        },
      },
      "/engagements/{id}/imports": {
        post: {
          summary:
            "Preview or ingest scanner output as draft findings, a testing-journal note, and a timeline event",
          security: [{ bearerAuth: ["imports:write"] }, { cookieAuth: [] }],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
          ],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/ScannerIngest" },
              },
            },
          },
          responses: {
            "201": { description: "Scanner output ingested as drafts" },
            ...standardResponses,
          },
        },
      },
      "/findings/{id}": {
        get: {
          summary: "Get a finding",
          security: [{ bearerAuth: ["findings:read"] }, { cookieAuth: [] }],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
          ],
          responses: {
            "200": { description: "Finding" },
            "404": { description: "Finding not found in the active tenant" },
            ...standardResponses,
          },
        },
        patch: {
          summary: "Update a finding write-up",
          security: [{ bearerAuth: ["findings:write"] }, { cookieAuth: [] }],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
          ],
          responses: {
            "200": { description: "Finding updated" },
            "404": { description: "Finding not found in the active tenant" },
            ...standardResponses,
          },
        },
      },
      "/findings/{id}/evidence": {
        post: {
          summary: "Attach uploaded evidence records to a finding",
          security: [{ bearerAuth: ["findings:write"] }, { cookieAuth: [] }],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
          ],
          responses: {
            "200": { description: "Evidence linked to finding" },
            ...standardResponses,
          },
        },
      },
      "/evidence/{id}/download": {
        post: {
          summary: "Download an authorised evidence object",
          security: [{ cookieAuth: [] }],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
          ],
          responses: {
            "200": { description: "Evidence attachment stream" },
            "303": {
              description: "Redirect to short-lived signed download URL",
            },
            "404": { description: "Evidence not found" },
            ...standardResponses,
          },
        },
      },
      "/evidence/{id}/preview": {
        get: {
          summary:
            "Preview an authorised evidence object under a sandboxed CSP",
          security: [{ cookieAuth: [] }],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
          ],
          responses: {
            "200": { description: "Sandboxed inline evidence preview" },
            "404": { description: "Evidence not found" },
            ...standardResponses,
          },
        },
      },
      "/imports/{id}": {
        get: {
          summary: "Read a scanner import batch and its parsed items",
          security: [{ bearerAuth: ["imports:write"] }, { cookieAuth: [] }],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
          ],
          responses: {
            "200": { description: "Scanner import batch" },
            "404": { description: "Import batch not found" },
            ...standardResponses,
          },
        },
      },
      "/webhooks": {
        get: {
          summary: "List configured outbound webhooks",
          security: [{ bearerAuth: ["webhooks:manage"] }, { cookieAuth: [] }],
          responses: {
            "200": { description: "Webhook configurations" },
            ...standardResponses,
          },
        },
        post: {
          summary: "Create a signed outbound webhook",
          security: [{ bearerAuth: ["webhooks:manage"] }, { cookieAuth: [] }],
          responses: {
            "201": {
              description: "Webhook created (signing secret shown once)",
            },
            ...standardResponses,
          },
        },
      },
      "/webhooks/{id}/rotate": {
        post: {
          summary: "Rotate an outbound webhook signing secret",
          security: [{ bearerAuth: ["webhooks:manage"] }, { cookieAuth: [] }],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
          ],
          responses: {
            "200": { description: "Webhook secret rotated" },
            "404": { description: "Webhook not found" },
            ...standardResponses,
          },
        },
      },
      "/notification-channels": {
        get: {
          summary: "List configured chat notification channels",
          security: [{ bearerAuth: ["webhooks:manage"] }, { cookieAuth: [] }],
          responses: {
            "200": { description: "Notification channels" },
            ...standardResponses,
          },
        },
        post: {
          summary:
            "Create a Slack, Microsoft Teams, or generic webhook channel",
          security: [{ bearerAuth: ["webhooks:manage"] }, { cookieAuth: [] }],
          responses: {
            "201": { description: "Notification channel created" },
            ...standardResponses,
          },
        },
      },
      "/engagements/{id}/evidence": {
        post: {
          summary: "Upload validated evidence",
          security: [{ bearerAuth: ["evidence:write"] }, { cookieAuth: [] }],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              schema: { type: "string", format: "uuid" },
            },
          ],
          requestBody: {
            required: true,
            content: {
              "multipart/form-data": {
                schema: {
                  type: "object",
                  required: ["files"],
                  properties: {
                    files: {
                      type: "array",
                      maxItems: 25,
                      items: { type: "string", format: "binary" },
                    },
                    classification: {
                      enum: ["internal", "restricted", "client_visible"],
                    },
                    retentionUntil: { type: "string", format: "date" },
                  },
                },
              },
            },
          },
          responses: {
            "201": { description: "Evidence created" },
            "207": { description: "Partial batch success" },
            ...standardResponses,
          },
        },
      },
    },
    components: {
      securitySchemes: {
        bearerAuth: {
          type: "http",
          scheme: "bearer",
          bearerFormat: "dd_pat or dd_svc",
          description: `Available scopes: ${apiScopes.join(", ")}`,
        },
        cookieAuth: {
          type: "apiKey",
          in: "cookie",
          name: "better-auth.session_token",
        },
      },
      schemas: {
        CreateEngagement: {
          type: "object",
          additionalProperties: false,
          required: ["clientId", "name", "reference", "type"],
          properties: {
            clientId: { type: "string", format: "uuid" },
            name: { type: "string", minLength: 2, maxLength: 200 },
            reference: { type: "string", minLength: 2, maxLength: 80 },
            type: { type: "string", minLength: 2, maxLength: 120 },
            startDate: { type: "string", format: "date" },
            endDate: { type: "string", format: "date" },
            objectives: { type: "string", maxLength: 10000 },
          },
        },
        ScannerIngest: {
          type: "object",
          additionalProperties: false,
          required: ["adapter", "content"],
          properties: {
            adapter: {
              enum: [...importAdapterNames],
            },
            filename: { type: "string", maxLength: 240 },
            content: { type: "string", maxLength: 2000000 },
            mode: { enum: ["preview", "ingest"], default: "ingest" },
          },
        },
        PaginatedResponse: {
          type: "object",
          required: ["data", "pagination"],
          properties: {
            data: { type: "array", items: { type: "object" } },
            pagination: {
              type: "object",
              required: ["page", "pageSize", "total"],
              properties: {
                page: { type: "integer" },
                pageSize: { type: "integer" },
                total: { type: "integer" },
              },
            },
            requestId: { type: ["string", "null"] },
          },
        },
        Error: {
          type: "object",
          properties: {
            error: {
              type: "object",
              required: ["code", "message"],
              properties: {
                code: { type: "string" },
                message: { type: "string" },
                details: { type: "array" },
              },
            },
            requestId: { type: ["string", "null"] },
          },
        },
      },
      responses: {
        ValidationError: {
          description: "Zod validation failed",
          content: {
            "application/json": {
              schema: { $ref: "#/components/schemas/Error" },
            },
          },
        },
        AuthenticationError: {
          description: "Session or API key required",
          content: {
            "application/json": {
              schema: { $ref: "#/components/schemas/Error" },
            },
          },
        },
        PermissionError: {
          description: "Permission or API scope denied",
          content: {
            "application/json": {
              schema: { $ref: "#/components/schemas/Error" },
            },
          },
        },
      },
    },
  });
}
