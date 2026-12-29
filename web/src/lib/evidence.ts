// Media types that are safe to render inline inside a sandboxed preview tab.
// Active document formats (PDF, DOCX), video (MP4), and binary archives
// (ZIP, PCAP, octet-stream) always download as attachments instead.
const SAFE_INLINE_PREVIEW_MEDIA_TYPES = new Set([
  "image/png",
  "image/jpeg",
  "image/webp",
  "text/plain",
  "text/csv",
  "application/json",
  "application/xml",
  "application/yaml",
]);

export function canInlinePreviewEvidence(mediaType: string): boolean {
  return SAFE_INLINE_PREVIEW_MEDIA_TYPES.has(mediaType.toLowerCase());
}
