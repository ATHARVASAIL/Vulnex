const nf = new Intl.NumberFormat("en-US");

export const fmtNumber = (n: number) => nf.format(n);

export function fmtDate(iso: string, opts: Intl.DateTimeFormatOptions = { month: "short", day: "numeric" }) {
  // Date-only strings are calendar dates; render them in UTC so they don't shift a day.
  const isDateOnly = /^\d{4}-\d{2}-\d{2}$/.test(iso);
  const d = new Date(isDateOnly ? `${iso}T00:00:00Z` : iso);
  return new Intl.DateTimeFormat("en-US", { ...opts, timeZone: isDateOnly ? "UTC" : undefined }).format(d);
}

export function fmtRelative(iso: string, now: Date = new Date()): string {
  const diff = (now.getTime() - new Date(iso).getTime()) / 1000;
  if (diff < 60) return "just now";
  const units: [number, string][] = [
    [60, "minute"],
    [3600, "hour"],
    [86400, "day"],
    [604800, "week"],
  ];
  let label = "";
  for (let i = units.length - 1; i >= 0; i--) {
    const [secs, name] = units[i]!;
    if (diff >= secs) {
      const n = Math.floor(diff / secs);
      label = `${n} ${name}${n === 1 ? "" : "s"} ago`;
      break;
    }
  }
  return diff > 30 * 86400 ? fmtDate(iso, { month: "short", day: "numeric", year: "numeric" }) : label;
}

/** ISO yyyy-mm-dd for a local calendar date. */
export function isoDate(d: Date): string {
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return `${y}-${m}-${day}`;
}

export function daysAgo(n: number, from: Date = new Date()): string {
  const d = new Date(from);
  d.setDate(d.getDate() - n);
  return isoDate(d);
}

export const humanize = (s: string) =>
  s
    .replace(/_/g, " ")
    .replace(/\b(api|ip|ai|url)\b/gi, (m) => m.toUpperCase())
    .replace(/^\w/, (c) => c.toUpperCase());
