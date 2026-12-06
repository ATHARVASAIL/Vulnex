import type { EvidenceKind, EvidenceLimits, EvidenceType } from "../../api/types";

export const EVIDENCE_TYPES: EvidenceType[] = [
  "http_request",
  "http_response",
  "screenshot",
  "note",
  "log",
  "scanner_output",
  "reproduction_steps",
  "document",
];

export const KIND_LABEL: Record<EvidenceKind, string> = { text: "Text", image: "Image", pdf: "PDF" };

/** What each type may hold. The server's list (from /evidence/limits) wins when loaded. */
export const DEFAULT_TYPE_KINDS: Record<EvidenceType, EvidenceKind[]> = {
  http_request: ["text"],
  http_response: ["text"],
  screenshot: ["image"],
  note: ["text"],
  log: ["text"],
  scanner_output: ["text"],
  reproduction_steps: ["text"],
  document: ["pdf", "image", "text"],
};

export function kindsFor(type: EvidenceType, limits?: EvidenceLimits): EvidenceKind[] {
  return (limits?.type_kinds[type] as EvidenceKind[] | undefined) ?? DEFAULT_TYPE_KINDS[type];
}

/** File extensions a type accepts, for the file picker and the client-side check. */
export function extensionsFor(type: EvidenceType, limits?: EvidenceLimits): string[] {
  if (!limits) return [];
  return kindsFor(type, limits).flatMap((k) => limits.kind_extensions[k] ?? []);
}

export function extensionOf(name: string): string {
  const i = name.lastIndexOf(".");
  return i > 0 ? name.slice(i).toLowerCase() : "";
}

/**
 * Checks a chosen file before uploading, so obvious mistakes don't cost a
 * round trip. The server repeats every check (and checks the content's
 * signature, which the browser can't be trusted to report).
 */
export function checkFile(file: File, type: EvidenceType, limits?: EvidenceLimits): string | undefined {
  if (file.size === 0) return "The file is empty.";
  if (limits && file.size > limits.max_bytes) return `The file is larger than ${formatLimit(limits.max_bytes)}.`;
  const allowed = extensionsFor(type, limits);
  const ext = extensionOf(file.name);
  if (allowed.length && !allowed.includes(ext)) {
    return `${ext || "Files without an extension"} can't be uploaded as this type. Allowed: ${allowed.join(", ")}.`;
  }
  return undefined;
}

export function formatLimit(n: number): string {
  if (n >= 1_000_000_000) return `${Number((n / 1_000_000_000).toPrecision(3))} GB`;
  if (n >= 1_000_000) return `${Number((n / 1_000_000).toPrecision(3))} MB`;
  return `${Math.max(1, Math.floor(n / 1000))} KB`;
}

/** `<input type="datetime-local">` value → ISO string (local time), or null. */
export function localToIso(v: string): string | null {
  if (!v) return null;
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

/** ISO string → `<input type="datetime-local">` value in local time. */
export function isoToLocal(iso: string | null | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export const nowLocal = () => isoToLocal(new Date().toISOString());
