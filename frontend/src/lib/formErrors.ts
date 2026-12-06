/** Server field errors → form fields, without losing any message.
 *
 *  Pydantic reports list items by index ("0", "1", …); those belong to the form's
 *  list field (references, technology). Errors on fields the form does not show
 *  are listed in the banner instead of a "fix the highlighted fields" message
 *  that highlights nothing. */
export function mapListErrors(server: Record<string, string>, listField: string, itemLabel: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, msg] of Object.entries(server)) {
    if (/^\d+$/.test(k)) out[listField] ??= `${itemLabel} ${Number(k) + 1}: ${msg}`;
    else out[k] = msg;
  }
  return out;
}

export function bannerMessage(fallback: string, server: Record<string, string>, shown: readonly string[]): string {
  const keys = Object.keys(server);
  if (!keys.length) return fallback;
  const stray = keys.filter((k) => !shown.includes(k));
  if (!stray.length) return "Please fix the highlighted fields.";
  return stray.map((k) => `${k.replace(/_/g, " ")}: ${server[k]}`).join(" · ");
}
