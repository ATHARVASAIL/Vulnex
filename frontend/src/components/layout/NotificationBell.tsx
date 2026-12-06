import clsx from "clsx";
import { Bell, CheckCheck } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router";

import { notifications } from "../../api/endpoints";
import type { AppNotification, NotificationKind } from "../../api/types";
import { fmtRelative } from "../../lib/format";
import { Button } from "../ui";

const POLL_MS = 60_000;
const KIND_LABEL: Record<NotificationKind, string> = {
  finding_assigned: "Assigned to you",
  comment: "New comment",
  mention: "Asked for your attention",
  assessment_assigned: "Added to an assessment",
  report_review: "Report to review",
  report_approved: "Report approved",
};

function linkOf(n: AppNotification): string | null {
  // Several findings assigned at once: open those findings, not the assessment.
  if (n.kind === "finding_assigned" && n.entity_type === "assessment" && n.assessment_id)
    return `/vulnerabilities?assessment=${encodeURIComponent(n.assessment_id)}&mine=1&sort=due`;
  if (!n.entity_id) return null;
  if (n.entity_type === "vulnerability") return `/vulnerabilities/${n.entity_id}`;
  if (n.entity_type === "report") return `/reports/${n.entity_id}`;
  if (n.entity_type === "assessment") return `/assessments/${n.entity_id}`;
  return null;
}

/** In-app notifications (Phase 11): checked every minute while the tab is visible. */
export function NotificationBell() {
  const navigate = useNavigate();
  const [unread, setUnread] = useState(0);
  const [open, setOpen] = useState(false);
  const [items, setItems] = useState<AppNotification[]>();
  const [error, setError] = useState<string>();
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const ref = useRef<HTMLDivElement>(null);

  const poll = useCallback(() => {
    notifications
      .unread()
      .then((r) => setUnread(r.unread))
      .catch(() => {
        /* the bell is a convenience: a failed check simply keeps the last count */
      });
  }, []);

  useEffect(() => {
    poll();
    const t = window.setInterval(() => {
      if (document.visibilityState === "visible") poll();
    }, POLL_MS);
    const onFocus = () => poll();
    window.addEventListener("focus", onFocus);
    return () => {
      window.clearInterval(t);
      window.removeEventListener("focus", onFocus);
    };
  }, [poll]);

  const load = useCallback(async (p: number) => {
    setError(undefined);
    try {
      const r = await notifications.list({ page: p, page_size: 15 });
      setItems((x) => (p === 1 ? r.items : [...(x ?? []), ...r.items]));
      setTotal(r.total);
      setUnread(r.unread);
      setPage(p);
    } catch {
      setError("Notifications couldn't be loaded.");
    }
  }, []);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    window.addEventListener("mousedown", onDown);
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("mousedown", onDown);
      window.removeEventListener("keydown", onKey);
    };
  }, [open]);

  const toggle = () => {
    const next = !open;
    setOpen(next);
    if (next) void load(1);
  };

  const openItem = async (n: AppNotification) => {
    if (!n.read) {
      setItems((x) => x?.map((i) => (i.id === n.id ? { ...i, read: true } : i)));
      setUnread((u) => Math.max(0, u - 1));
      notifications.markRead([n.id]).catch(() => undefined);
    }
    const to = linkOf(n);
    if (to) {
      setOpen(false);
      navigate(to);
    }
  };

  const markAll = async () => {
    try {
      const r = await notifications.markAll();
      setUnread(r.unread);
      setItems((x) => x?.map((i) => ({ ...i, read: true })));
    } catch {
      setError("Couldn't mark them as read.");
    }
  };

  return (
    <div className="relative" ref={ref}>
      <button
        type="button"
        onClick={toggle}
        aria-expanded={open}
        aria-haspopup="dialog"
        aria-label={unread ? `Notifications, ${unread} unread` : "Notifications"}
        className="relative rounded-md p-1.5 text-ink-muted hover:text-ink"
      >
        <Bell size={18} />
        {unread > 0 && (
          <span className="absolute -right-0.5 -top-0.5 min-w-[1.1rem] rounded-full bg-sev-critical px-1 text-center text-[10px] font-semibold leading-4 text-white">
            {unread > 99 ? "99+" : unread}
          </span>
        )}
      </button>
      {open && (
        <div
          role="dialog"
          aria-label="Notifications"
          className="absolute right-0 top-10 z-40 w-[22rem] max-w-[calc(100vw-2rem)] rounded-xl border border-line-strong bg-navy-900 shadow-card"
        >
          <div className="flex items-center justify-between border-b border-line px-3 py-2">
            <span className="text-sm font-medium text-ink">Notifications</span>
            <Button size="sm" variant="ghost" onClick={markAll} disabled={unread === 0}>
              <CheckCheck size={13} /> Mark all read
            </Button>
          </div>
          <div className="max-h-[26rem] overflow-y-auto">
            {error && (
              <p role="alert" className="px-3 py-3 text-xs text-sev-critical">
                {error}
              </p>
            )}
            {!items && !error && <p className="px-3 py-3 text-xs text-ink-faint">Loading…</p>}
            {items && items.length === 0 && <p className="px-3 py-6 text-center text-sm text-ink-muted">Nothing new for you.</p>}
            <ul className="divide-y divide-line/60">
              {items?.map((n) => (
                <li key={n.id}>
                  <button
                    type="button"
                    onClick={() => void openItem(n)}
                    className={clsx("block w-full px-3 py-2.5 text-left hover:bg-navy-850/70", !n.read && "bg-accent/5")}
                  >
                    <span className="flex items-center justify-between gap-2 text-[11px] text-ink-faint">
                      <span className={clsx(!n.read && "font-medium text-accent")}>
                        {!n.read && <span className="sr-only">Unread: </span>}
                        {KIND_LABEL[n.kind]}
                      </span>
                      <span>{fmtRelative(n.created_at)}</span>
                    </span>
                    <span className="mt-0.5 block text-sm text-ink">{n.title}</span>
                    {n.assessment_name && <span className="block text-[11px] text-ink-faint">{n.assessment_name}</span>}
                  </button>
                </li>
              ))}
            </ul>
            {items && items.length < total && (
              <div className="border-t border-line p-2 text-center">
                <Button size="sm" variant="ghost" onClick={() => void load(page + 1)}>
                  Show older
                </Button>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
