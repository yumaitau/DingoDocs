// Types for echo-server.mjs (imported by gen-fixtures.ts).
import type { Server } from "node:http";
export function startEcho(): Promise<{ server: Server; url: string }>;
