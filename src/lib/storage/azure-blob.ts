import { createHash } from "node:crypto";
import { Readable, Transform } from "node:stream";
import { DefaultAzureCredential } from "@azure/identity";
import {
  BlobSASPermissions,
  BlobServiceClient,
  ContainerClient,
  SASProtocol,
  StorageSharedKeyCredential,
  generateBlobSASQueryParameters,
} from "@azure/storage-blob";
import { attachmentDisposition, downloadContentType } from "./s3";
import type {
  DownloadUrlOptions,
  PutObjectInput,
  StorageProvider,
} from "./types";

type AzureBlobAuth =
  | {
      mode: "shared-key";
      accountName: string;
      credential: StorageSharedKeyCredential;
    }
  | {
      mode: "managed-identity";
      accountName: string;
    };

export type AzureBlobProviderDeps = {
  serviceClient?: BlobServiceClient;
  containerClient?: ContainerClient;
  auth?: AzureBlobAuth;
  endpoint?: string;
};

/**
 * Azure Blob Storage provider for DingoDocs evidence and generated reports.
 *
 * Authentication precedence:
 * 1. AZURE_STORAGE_CONNECTION_STRING (local Azurite or shared-key environments)
 * 2. AZURE_STORAGE_ACCOUNT + AZURE_STORAGE_ACCOUNT_KEY (explicit shared key)
 * 3. AZURE_STORAGE_ACCOUNT (or AZURE_STORAGE_ENDPOINT) + DefaultAzureCredential
 *    (recommended for Azure Container Apps and AKS Workload Identity; zero static keys)
 *
 * Presigned downloads use User Delegation SAS when running under Managed Identity
 * and Account SharedKey SAS otherwise, enforcing attachment disposition and passive
 * Content-Type overrides identical to S3StorageProvider.
 */
export class AzureBlobStorageProvider implements StorageProvider {
  readonly name: string;
  private readonly containerName: string;
  private readonly serviceClient: BlobServiceClient;
  private readonly containerClient: ContainerClient;
  private readonly auth: AzureBlobAuth;
  private readonly isHttpEndpoint: boolean;

  constructor(
    name: "azure" | "azure-blob" = "azure",
    deps: AzureBlobProviderDeps = {},
  ) {
    this.name = name;
    this.containerName = required("AZURE_STORAGE_CONTAINER");

    if (deps.serviceClient && deps.containerClient && deps.auth) {
      this.serviceClient = deps.serviceClient;
      this.containerClient = deps.containerClient;
      this.auth = deps.auth;
      this.isHttpEndpoint = Boolean(deps.endpoint?.startsWith("http://"));
      return;
    }

    const connectionString =
      process.env.AZURE_STORAGE_CONNECTION_STRING?.trim();
    const accountName = process.env.AZURE_STORAGE_ACCOUNT?.trim();
    const accountKey = process.env.AZURE_STORAGE_ACCOUNT_KEY?.trim();
    const customEndpoint = process.env.AZURE_STORAGE_ENDPOINT?.trim();

    if (connectionString) {
      this.serviceClient =
        BlobServiceClient.fromConnectionString(connectionString);
      const parsed = parseConnectionStringAuth(connectionString);
      this.auth = parsed.auth;
      this.isHttpEndpoint = parsed.isHttp;
    } else if (accountName && accountKey) {
      const endpoint =
        customEndpoint || `https://${accountName}.blob.core.windows.net`;
      const credential = new StorageSharedKeyCredential(
        accountName,
        accountKey,
      );
      this.serviceClient = new BlobServiceClient(endpoint, credential);
      this.auth = { mode: "shared-key", accountName, credential };
      this.isHttpEndpoint = endpoint.startsWith("http://");
    } else if (accountName || customEndpoint) {
      const resolvedAccount =
        accountName || extractAccountNameFromEndpoint(customEndpoint!);
      const endpoint =
        customEndpoint || `https://${resolvedAccount}.blob.core.windows.net`;
      const managedIdentityClientId = process.env.AZURE_CLIENT_ID?.trim();
      const credential = new DefaultAzureCredential(
        managedIdentityClientId ? { managedIdentityClientId } : undefined,
      );
      this.serviceClient = new BlobServiceClient(endpoint, credential);
      this.auth = { mode: "managed-identity", accountName: resolvedAccount };
      this.isHttpEndpoint = endpoint.startsWith("http://");
    } else {
      throw new Error(
        "Azure Blob Storage requires AZURE_STORAGE_ACCOUNT (for Managed Identity / Workload Identity) or AZURE_STORAGE_CONNECTION_STRING",
      );
    }

    this.containerClient = this.serviceClient.getContainerClient(
      this.containerName,
    );
  }

  async put(input: PutObjectInput) {
    const hash = createHash("sha256");
    let size = 0;
    const source =
      input.body instanceof Uint8Array
        ? Readable.from([Buffer.from(input.body)])
        : Readable.from(input.body as unknown as AsyncIterable<Uint8Array>);
    const meter = new Transform({
      transform(chunk: Buffer, _encoding, callback) {
        size += chunk.length;
        hash.update(chunk);
        callback(null, chunk);
      },
    });
    const stream = source.pipe(meter);
    const blockBlob = this.containerClient.getBlockBlobClient(input.key);

    await blockBlob.uploadStream(stream, undefined, undefined, {
      blobHTTPHeaders: {
        blobContentType: input.mediaType,
        // Direct container reads download rather than render inline.
        blobContentDisposition: "attachment",
      },
    });

    if (input.expectedSize !== undefined && size !== input.expectedSize) {
      await this.delete(input.key);
      throw new Error("Uploaded size does not match declared size");
    }

    return {
      key: input.key,
      size,
      sha256: hash.digest("hex"),
      mediaType: input.mediaType,
      encryptionMetadata: { sse: "AzureStorageServiceEncryption" },
    };
  }

  async get(key: string) {
    const blockBlob = this.containerClient.getBlockBlobClient(key);
    const response = await blockBlob.download();
    if (!response.readableStreamBody) {
      throw new Error("Object body is unavailable");
    }
    return Readable.toWeb(
      response.readableStreamBody as Readable,
    ) as unknown as ReadableStream<Uint8Array>;
  }

  async delete(key: string) {
    const blockBlob = this.containerClient.getBlockBlobClient(key);
    await blockBlob.deleteIfExists({ deleteSnapshots: "include" });
  }

  async destroy(key: string) {
    const blockBlob = this.containerClient.getBlockBlobClient(key);
    await blockBlob.deleteIfExists({ deleteSnapshots: "include" });

    // When Blob Versioning or snapshots are enabled, purge every version and
    // snapshot matching the exact key so deleted evidence cannot be recovered.
    const versions: Array<{ versionId?: string; snapshot?: string }> = [];
    for await (const item of this.containerClient.listBlobsFlat({
      prefix: key,
      includeVersions: true,
      includeSnapshots: true,
    })) {
      if (item.name !== key) continue;
      if (item.versionId || item.snapshot) {
        versions.push({ versionId: item.versionId, snapshot: item.snapshot });
      }
    }

    for (const entry of versions) {
      if (entry.versionId) {
        await blockBlob.withVersion(entry.versionId).deleteIfExists();
      } else if (entry.snapshot) {
        await blockBlob.withSnapshot(entry.snapshot).deleteIfExists();
      }
    }

    for await (const item of this.containerClient.listBlobsFlat({
      prefix: key,
      includeVersions: true,
      includeSnapshots: true,
    })) {
      if (item.name === key) {
        throw new Error("Evidence versions remain after deletion");
      }
    }
  }

  async exists(key: string) {
    const blockBlob = this.containerClient.getBlockBlobClient(key);
    return blockBlob.exists();
  }

  async createDownloadUrl(
    key: string,
    expiresInSeconds: number,
    options: DownloadUrlOptions = {},
  ) {
    const clampedSeconds = Math.min(900, Math.max(30, expiresInSeconds));
    const now = Date.now();
    // Allow 60 seconds of clock skew on startsOn while keeping expiresOn strict.
    const startsOn = new Date(now - 60_000);
    const expiresOn = new Date(now + clampedSeconds * 1000);
    const blockBlob = this.containerClient.getBlockBlobClient(key);

    const sasOptions = {
      containerName: this.containerName,
      blobName: key,
      permissions: BlobSASPermissions.parse("r"),
      startsOn,
      expiresOn,
      protocol: this.isHttpEndpoint
        ? SASProtocol.HttpsAndHttp
        : SASProtocol.Https,
      contentDisposition: attachmentDisposition(options.filename),
      contentType: downloadContentType(options.contentType),
    };

    const sas =
      this.auth.mode === "shared-key"
        ? generateBlobSASQueryParameters(sasOptions, this.auth.credential)
        : generateBlobSASQueryParameters(
            sasOptions,
            await this.serviceClient.getUserDelegationKey(startsOn, expiresOn),
            this.auth.accountName,
          );

    const separator = blockBlob.url.includes("?") ? "&" : "?";
    return `${blockBlob.url}${separator}${sas.toString()}`;
  }

  async healthCheck() {
    await this.containerClient.getProperties();
  }
}

function required(name: string) {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`${name} is required`);
  return value;
}

function extractAccountNameFromEndpoint(endpoint: string) {
  let parsed: URL;
  try {
    parsed = new URL(endpoint);
  } catch {
    throw new Error("AZURE_STORAGE_ENDPOINT must be a valid URL");
  }
  const hostAccount = parsed.hostname.split(".")[0];
  if (hostAccount && hostAccount !== "localhost" && hostAccount !== "127") {
    return hostAccount;
  }
  const pathAccount = parsed.pathname.split("/").filter(Boolean)[0];
  if (pathAccount) return pathAccount;
  throw new Error(
    "AZURE_STORAGE_ACCOUNT is required when using a custom endpoint without an account subdomain",
  );
}

function parseConnectionStringAuth(connectionString: string): {
  auth: AzureBlobAuth;
  isHttp: boolean;
} {
  const pairs = new Map<string, string>();
  for (const segment of connectionString.split(";")) {
    const idx = segment.indexOf("=");
    if (idx <= 0) continue;
    pairs.set(
      segment.slice(0, idx).trim().toLowerCase(),
      segment.slice(idx + 1).trim(),
    );
  }
  const accountName = pairs.get("accountname");
  const accountKey = pairs.get("accountkey");
  const protocol = pairs.get("defaultendpointsprotocol")?.toLowerCase();
  const blobEndpoint = pairs.get("blobendpoint")?.toLowerCase();
  const isHttp =
    protocol === "http" || Boolean(blobEndpoint?.startsWith("http://"));

  if (accountName && accountKey) {
    return {
      auth: {
        mode: "shared-key",
        accountName,
        credential: new StorageSharedKeyCredential(accountName, accountKey),
      },
      isHttp,
    };
  }
  throw new Error(
    "AZURE_STORAGE_CONNECTION_STRING must include AccountName and AccountKey; for Managed Identity use AZURE_STORAGE_ACCOUNT instead",
  );
}
