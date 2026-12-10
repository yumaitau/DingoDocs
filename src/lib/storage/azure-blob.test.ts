import { createHash } from "node:crypto";
import type {
  BlobServiceClient,
  ContainerClient,
  UserDelegationKey,
} from "@azure/storage-blob";
import { StorageSharedKeyCredential } from "@azure/storage-blob";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AzureBlobStorageProvider } from "./azure-blob";

const DEMO_ACCOUNT_KEY = Buffer.from(
  "0123456789abcdef0123456789abcdef",
).toString("base64");

async function* asyncItems<T>(items: T[]) {
  for (const item of items) yield item;
}

describe("AzureBlobStorageProvider", () => {
  beforeEach(() => {
    vi.stubEnv("AZURE_STORAGE_CONTAINER", "dingodocs-evidence");
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
  });

  it("requires AZURE_STORAGE_CONTAINER and account or connection string", () => {
    vi.stubEnv("AZURE_STORAGE_CONTAINER", "");
    expect(() => new AzureBlobStorageProvider()).toThrow(
      "AZURE_STORAGE_CONTAINER is required",
    );

    vi.stubEnv("AZURE_STORAGE_CONTAINER", "dingodocs-evidence");
    expect(() => new AzureBlobStorageProvider()).toThrow(
      /AZURE_STORAGE_ACCOUNT/,
    );
  });

  it("presigns downloads with SharedKey SAS using safe content type and attachment disposition", async () => {
    vi.stubEnv("AZURE_STORAGE_ACCOUNT", "stdingodocsprod");
    vi.stubEnv("AZURE_STORAGE_ACCOUNT_KEY", DEMO_ACCOUNT_KEY);

    const provider = new AzureBlobStorageProvider("azure");
    const signed = new URL(
      await provider.createDownloadUrl("org-1/evidence/report.pdf", 120, {
        filename: "report.pdf",
        contentType: "application/pdf",
      }),
    );

    expect(signed.origin).toBe("https://stdingodocsprod.blob.core.windows.net");
    expect(signed.pathname).toBe(
      "/dingodocs-evidence/org-1/evidence/report.pdf",
    );
    expect(signed.searchParams.get("sp")).toBe("r");
    expect(signed.searchParams.get("spr")).toBe("https");
    expect(signed.searchParams.get("rscd")).toBe(
      `attachment; filename="report.pdf"; filename*=UTF-8''report.pdf`,
    );
    expect(signed.searchParams.get("rsct")).toBe("application/octet-stream");
    expect(signed.searchParams.get("sig")).toBeTruthy();
  });

  it("presigns passive images with their stored content type using User Delegation SAS for Managed Identity", async () => {
    const delegationKey: UserDelegationKey = {
      signedObjectId: "11111111-2222-3333-4444-555555555555",
      signedTenantId: "66666666-7777-8888-9999-aaaaaaaaaaaa",
      signedStartsOn: new Date(Date.now() - 60_000),
      signedExpiresOn: new Date(Date.now() + 600_000),
      signedService: "b",
      signedVersion: "2024-11-04",
      value: DEMO_ACCOUNT_KEY,
    };
    const getUserDelegationKey = vi.fn(async () => delegationKey);
    const serviceClient = {
      getUserDelegationKey,
    } as unknown as BlobServiceClient;
    const containerClient = {
      getBlockBlobClient: (key: string) => ({
        url: `https://stdingodocsmi.blob.core.windows.net/dingodocs-evidence/${key}`,
      }),
    } as unknown as ContainerClient;

    const provider = new AzureBlobStorageProvider("azure", {
      serviceClient,
      containerClient,
      auth: { mode: "managed-identity", accountName: "stdingodocsmi" },
    });

    const signed = new URL(
      await provider.createDownloadUrl("org-1/shot.png", 3600, {
        filename: "shot.png",
        contentType: "image/png",
      }),
    );

    expect(getUserDelegationKey).toHaveBeenCalledTimes(1);
    expect(signed.searchParams.get("skoid")).toBe(delegationKey.signedObjectId);
    expect(signed.searchParams.get("rsct")).toBe("image/png");
    expect(signed.searchParams.get("rscd")).toBe(
      `attachment; filename="shot.png"; filename*=UTF-8''shot.png`,
    );
    // Clamped to 900 seconds max TTL
    const expiresOn = Date.parse(signed.searchParams.get("se")!);
    expect(expiresOn - Date.now()).toBeLessThanOrEqual(905_000);
  });

  it("meters SHA-256 and size on put, and deletes on expectedSize mismatch", async () => {
    const payload = Buffer.from("dingodocs evidence payload");
    const deleteIfExists = vi.fn(async () => ({ succeeded: true }));
    const uploadStream = vi.fn(async (stream: NodeJS.ReadableStream) => {
      for await (const chunk of stream) {
        void chunk;
      }
      return {};
    });
    const containerClient = {
      getBlockBlobClient: () => ({ uploadStream, deleteIfExists }),
    } as unknown as ContainerClient;

    const provider = new AzureBlobStorageProvider("azure", {
      serviceClient: {} as BlobServiceClient,
      containerClient,
      auth: {
        mode: "shared-key",
        accountName: "stdingodocs",
        credential: new StorageSharedKeyCredential(
          "stdingodocs",
          DEMO_ACCOUNT_KEY,
        ),
      },
    });

    const stored = await provider.put({
      key: "org-1/e1",
      body: payload,
      mediaType: "text/plain",
      expectedSize: payload.length,
    });

    expect(stored.size).toBe(payload.length);
    expect(stored.sha256).toBe(
      createHash("sha256").update(payload).digest("hex"),
    );
    expect(stored.encryptionMetadata).toEqual({
      sse: "AzureStorageServiceEncryption",
    });

    await expect(
      provider.put({
        key: "org-1/e2",
        body: payload,
        mediaType: "text/plain",
        expectedSize: payload.length + 10,
      }),
    ).rejects.toThrow("Uploaded size does not match declared size");
    expect(deleteIfExists).toHaveBeenCalledWith({
      deleteSnapshots: "include",
    });
  });

  it("purges every version and snapshot of the exact key without touching siblings", async () => {
    const key = "org/evidence";
    const deletedVersions: string[] = [];
    const deletedSnapshots: string[] = [];
    const deleteIfExists = vi.fn(async () => ({ succeeded: true }));

    const listBlobsFlat = vi
      .fn()
      .mockImplementationOnce(() =>
        asyncItems([
          { name: key, versionId: "2026-12-01T00:00:00Z" },
          { name: key, snapshot: "2026-12-02T00:00:00Z" },
          { name: `${key}-other`, versionId: "sibling-v1" },
        ]),
      )
      .mockImplementationOnce(() =>
        asyncItems([{ name: `${key}-other`, versionId: "sibling-v1" }]),
      );

    const containerClient = {
      listBlobsFlat,
      getBlockBlobClient: () => ({
        deleteIfExists,
        withVersion: (v: string) => ({
          deleteIfExists: async () => {
            deletedVersions.push(v);
            return { succeeded: true };
          },
        }),
        withSnapshot: (s: string) => ({
          deleteIfExists: async () => {
            deletedSnapshots.push(s);
            return { succeeded: true };
          },
        }),
      }),
    } as unknown as ContainerClient;

    const provider = new AzureBlobStorageProvider("azure", {
      serviceClient: {} as BlobServiceClient,
      containerClient,
      auth: { mode: "managed-identity", accountName: "stdingodocs" },
    });

    await provider.destroy(key);
    expect(deletedVersions).toEqual(["2026-12-01T00:00:00Z"]);
    expect(deletedSnapshots).toEqual(["2026-12-02T00:00:00Z"]);
  });

  it("checks container properties in healthCheck", async () => {
    const getProperties = vi.fn(async () => ({}));
    const provider = new AzureBlobStorageProvider("azure", {
      serviceClient: {} as BlobServiceClient,
      containerClient: { getProperties } as unknown as ContainerClient,
      auth: { mode: "managed-identity", accountName: "stdingodocs" },
    });

    await provider.healthCheck();
    expect(getProperties).toHaveBeenCalledTimes(1);
  });
});
