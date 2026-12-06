import clsx from "clsx";
import { AlertTriangle, Inbox, RotateCw } from "lucide-react";
import type { ButtonHTMLAttributes, ReactNode, SelectHTMLAttributes } from "react";

import { SEVERITY_CLASS, SEVERITY_LABEL, VALIDATION_META, type Severity, type ValidationStatus } from "../../lib/severity";

// ----------------------------------------------------------------- Card
export function Card({
  title,
  subtitle,
  actions,
  children,
  className,
  bodyClassName,
}: {
  title?: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  bodyClassName?: string;
}) {
  return (
    <section
      className={clsx(
        "animate-fade-up rounded-xl border border-line bg-gradient-to-b from-navy-900 to-navy-900/70 shadow-card",
        className,
      )}
    >
      {(title || actions) && (
        <header className="flex items-start justify-between gap-3 border-b border-line/70 px-5 py-3.5">
          <div className="min-w-0">
            {title && <h2 className="text-sm font-semibold text-ink">{title}</h2>}
            {subtitle && <p className="mt-0.5 text-xs text-ink-muted">{subtitle}</p>}
          </div>
          {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
        </header>
      )}
      {/* A padding class in bodyClassName replaces the default (with both, CSS order would decide). */}
      <div className={clsx(!/(^|\s)p-\S+/.test(bodyClassName ?? "") && "p-5", bodyClassName)}>{children}</div>
    </section>
  );
}

// --------------------------------------------------------------- Button
type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "ghost" | "subtle";
  size?: "sm" | "md";
};

export function Button({ variant = "subtle", size = "md", className, type = "button", ...rest }: ButtonProps) {
  return (
    <button
      type={type}
      className={clsx(
        "inline-flex items-center justify-center gap-1.5 rounded-lg font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-40",
        size === "sm" ? "h-8 px-2.5 text-xs" : "h-9 px-3.5 text-sm",
        variant === "primary" && "bg-accent text-navy-950 hover:bg-accent/90",
        variant === "subtle" && "border border-line bg-navy-850 text-ink hover:border-line-strong hover:bg-navy-800",
        variant === "ghost" && "text-ink-muted hover:bg-navy-850 hover:text-ink",
        className,
      )}
      {...rest}
    />
  );
}

// --------------------------------------------------------------- Select
export function Select({ className, children, ...rest }: SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select
      className={clsx(
        "h-9 rounded-lg border border-line bg-navy-850 px-2.5 text-sm text-ink hover:border-line-strong focus:border-accent/60",
        className,
      )}
      {...rest}
    >
      {children}
    </select>
  );
}

// --------------------------------------------------------------- Badges
export function SeverityBadge({ severity, count }: { severity: Severity; count?: number }) {
  const c = SEVERITY_CLASS[severity];
  return (
    <span className={clsx("inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-xs font-medium ring-1 ring-inset", c.bg, c.text, c.ring)}>
      <span className={clsx("h-1.5 w-1.5 rounded-full", c.dot)} />
      {SEVERITY_LABEL[severity]}
      {count !== undefined && <span className="tabular opacity-80">{count}</span>}
    </span>
  );
}

export function ValidationBadge({ status }: { status: ValidationStatus }) {
  const m = VALIDATION_META[status];
  return (
    <span
      title={m.hint}
      className={clsx("inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium", m.text, m.border)}
    >
      <span className={clsx("h-1.5 w-1.5 rounded-full", m.dot)} />
      {m.label}
    </span>
  );
}

export function Pill({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <span className={clsx("inline-flex items-center rounded-full border border-line px-2 py-0.5 text-[11px] font-medium text-ink-muted", className)}>
      {children}
    </span>
  );
}

// ------------------------------------------------------- Async states
export function Skeleton({ className }: { className?: string }) {
  return (
    <div className={clsx("relative overflow-hidden rounded-md bg-navy-850", className)} aria-hidden>
      <div className="absolute inset-0 -translate-x-full animate-shimmer bg-gradient-to-r from-transparent via-white/5 to-transparent" />
    </div>
  );
}

export function EmptyState({ title, children, icon }: { title: string; children?: ReactNode; icon?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 py-8 text-center">
      <div className="text-ink-faint">{icon ?? <Inbox size={22} />}</div>
      <p className="text-sm font-medium text-ink">{title}</p>
      {children && <div className="max-w-sm text-xs text-ink-muted">{children}</div>}
    </div>
  );
}

export function ErrorState({
  message,
  requestId,
  onRetry,
  actionLabel = "Retry",
}: {
  message: string;
  requestId?: string;
  onRetry?: () => void;
  actionLabel?: string;
}) {
  return (
    <div role="alert" className="flex flex-col items-start gap-3 rounded-xl border border-sev-critical/30 bg-sev-critical/5 p-4 sm:flex-row sm:items-center">
      <AlertTriangle className="shrink-0 text-sev-critical" size={18} />
      <div className="min-w-0 flex-1">
        <p className="text-sm font-medium text-ink">{message}</p>
        {requestId && <p className="mt-0.5 font-mono text-[11px] text-ink-faint">Request ID {requestId}</p>}
      </div>
      {onRetry && (
        <Button size="sm" onClick={onRetry}>
          {actionLabel === "Retry" && <RotateCw size={14} />} {actionLabel}
        </Button>
      )}
    </div>
  );
}
