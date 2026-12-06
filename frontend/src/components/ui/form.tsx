import clsx from "clsx";
import { X } from "lucide-react";
import { useEffect, useId, useRef, type InputHTMLAttributes, type ReactNode, type TextareaHTMLAttributes } from "react";
import { createPortal } from "react-dom";

const inputBase =
  "w-full rounded-lg border bg-navy-850 px-3 text-sm text-ink placeholder:text-ink-faint hover:border-line-strong focus:border-accent/60 disabled:opacity-50 [color-scheme:dark]";

export function Field({
  label,
  htmlFor,
  error,
  hint,
  required,
  children,
  className,
}: {
  label: string;
  htmlFor: string;
  error?: string;
  hint?: ReactNode;
  required?: boolean;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div className={className}>
      <label htmlFor={htmlFor} className="mb-1.5 block text-xs font-medium text-ink-muted">
        {label}
        {required && <span className="text-sev-critical"> *</span>}
      </label>
      {children}
      {error ? (
        <p id={`${htmlFor}-error`} className="mt-1 text-xs text-sev-critical" role="alert">
          {error}
        </p>
      ) : (
        hint && <p className="mt-1 text-xs text-ink-faint">{hint}</p>
      )}
    </div>
  );
}

export function TextInput({ className, invalid, ...props }: InputHTMLAttributes<HTMLInputElement> & { invalid?: boolean }) {
  return (
    <input
      aria-invalid={invalid || undefined}
      aria-describedby={invalid && props.id ? `${props.id}-error` : undefined}
      className={clsx(inputBase, "h-9", invalid ? "border-sev-critical/60" : "border-line", className)}
      {...props}
    />
  );
}

export function TextArea({ className, invalid, ...props }: TextareaHTMLAttributes<HTMLTextAreaElement> & { invalid?: boolean }) {
  return (
    <textarea
      aria-invalid={invalid || undefined}
      aria-describedby={invalid && props.id ? `${props.id}-error` : undefined}
      className={clsx(inputBase, "min-h-[5.5rem] py-2", invalid ? "border-sev-critical/60" : "border-line", className)}
      {...props}
    />
  );
}

/** Accessible modal dialog: Esc closes, focus moves in and returns on close. */
export function Dialog({
  open,
  title,
  onClose,
  children,
  wide = false,
}: {
  open: boolean;
  title: string;
  onClose: () => void;
  children: ReactNode;
  /** Wider panel for pickers and long text. */
  wide?: boolean;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const titleId = useId();
  useEffect(() => {
    if (!open) return;
    const previous = document.activeElement as HTMLElement | null;
    const root = ref.current;
    (root?.querySelector<HTMLElement>("input, select, textarea") ?? root?.querySelector<HTMLElement>("button"))?.focus();
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      previous?.focus();
    };
  }, [open, onClose]);
  if (!open) return null;
  // Rendered into <body>: a dialog opened from inside a card would otherwise be
  // trapped in that card's stacking context (its fade-in animation creates one)
  // and later cards could paint over it and swallow clicks.
  return createPortal(
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm" onMouseDown={onClose}>
      <div
        ref={ref}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        onMouseDown={(e) => e.stopPropagation()}
        className={clsx(
          "w-full animate-fade-up rounded-xl border border-line-strong bg-navy-900 shadow-card",
          wide ? "flex max-h-[90vh] max-w-3xl flex-col" : "max-w-md",
        )}
      >
        <div className="flex items-center justify-between border-b border-line px-5 py-3.5">
          <h2 id={titleId} className="text-sm font-semibold text-ink">
            {title}
          </h2>
          <button type="button" onClick={onClose} aria-label="Close" className="rounded p-1 text-ink-muted hover:text-ink">
            <X size={16} />
          </button>
        </div>
        <div className={clsx("p-5", wide && "overflow-y-auto")}>{children}</div>
      </div>
    </div>,
    document.body,
  );
}
