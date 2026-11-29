import {
  authenticateScimRequest,
  createScimUser,
  listScimUsers,
  ScimAuthError,
  scimError,
  ScimRequestError,
} from "@/server/services/scim";
import { runInOrganisation } from "@/lib/permissions/require";
import {
  InvalidJsonBodyError,
  jsonWithLimit,
  RequestBodyTooLargeError,
} from "@/lib/security/request-body";

export const runtime = "nodejs";

export async function GET(request: Request) {
  try {
    const context = await authenticateScimRequest(request);
    const params = new URL(request.url).searchParams;
    const startIndex = params.get("startIndex");
    const count = params.get("count");
    const body = await runInOrganisation(context, () =>
      listScimUsers(context.organisationId, {
        filter: params.get("filter"),
        startIndex: startIndex ? Number(startIndex) : undefined,
        count: count ? Number(count) : undefined,
      }),
    );
    return Response.json(body, {
      headers: { "content-type": "application/scim+json" },
    });
  } catch (error) {
    if (error instanceof ScimAuthError) return scimError(401, error.message);
    if (error instanceof ScimRequestError)
      return scimError(error.status, error.message, error.scimType);
    return scimError(500, "SCIM list failed");
  }
}

export async function POST(request: Request) {
  try {
    const context = await authenticateScimRequest(request);
    const payload = (await jsonWithLimit(request)) as {
      userName?: string;
      name?: { formatted?: string };
      active?: boolean;
      password?: string;
    };
    if (!payload || typeof payload !== "object" || !payload.userName)
      return scimError(400, "userName is required");
    const userName = payload.userName;
    const resource = await runInOrganisation(context, () =>
      createScimUser(context.organisationId, {
        userName,
        name: payload.name?.formatted,
        active: payload.active,
      }),
    );
    // Never echo password even if supplied.
    return Response.json(resource, {
      status: 201,
      headers: { "content-type": "application/scim+json" },
    });
  } catch (error) {
    if (error instanceof ScimAuthError) return scimError(401, error.message);
    if (error instanceof ScimRequestError)
      return scimError(error.status, error.message, error.scimType);
    if (error instanceof RequestBodyTooLargeError)
      return scimError(413, error.message);
    if (error instanceof InvalidJsonBodyError)
      return scimError(400, error.message);
    return scimError(400, "SCIM create failed");
  }
}
