/** Only same-app relative paths are allowed as post-login redirects
 *  (blocks open redirects such as `//evil.example` or `/\evil.example`). */
export function safeNext(next: string | null): string {
  if (!next || !next.startsWith("/") || next.startsWith("//") || next.startsWith("/\\")) return "/";
  if (next.startsWith("/login")) return "/";
  return next;
}
