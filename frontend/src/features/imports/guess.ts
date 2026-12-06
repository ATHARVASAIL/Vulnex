import type { ImporterKind } from "../../api/types";

/** Suggest an importer from the file name and its first bytes. The user can
 *  always change it; the server validates the file against the chosen one. */
export function guessImporter(name: string, head: string): ImporterKind | undefined {
  const lower = name.toLowerCase();
  const text = head.replace(/^\uFEFF/, "").trimStart();
  if (lower.endsWith(".csv")) return "csv";
  if (lower.endsWith(".jsonl")) return "nuclei_json";
  if (lower.endsWith(".yaml") || lower.endsWith(".yml")) return "openapi";
  if (lower.endsWith(".xml")) {
    if (/<nmaprun[\s>]/.test(text)) return "nmap_xml";
    if (/<issues[\s>]/.test(text)) return "burp_xml";
    return undefined;
  }
  if (lower.endsWith(".json")) {
    if (/"(openapi|swagger)"\s*:/.test(text)) return "openapi";
    if (/"template-id"\s*:/.test(text)) return "nuclei_json";
    if (/"issue_events"\s*:|"issues"\s*:|"type_index"\s*:/.test(text)) return "burp_json";
    return undefined;
  }
  return undefined;
}

/** Decimal units, matching how the server states its limits (25 MB = 25,000,000 bytes). */
export function formatBytes(n: number): string {
  if (n < 1000) return `${n} B`;
  const one = (x: number) => Number(x.toFixed(1)); // 25 MB, 23.8 MB
  if (n < 1_000_000) return `${one(n / 1000)} KB`;
  return `${one(n / 1_000_000)} MB`;
}

/** The first bytes of a file as text, for format detection. */
export function readHead(file: Blob, bytes = 16_384): Promise<string> {
  const part = file.slice(0, bytes);
  if (typeof part.text === "function") return part.text();
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result ?? ""));
    reader.onerror = () => reject(reader.error);
    reader.readAsText(part);
  });
}
