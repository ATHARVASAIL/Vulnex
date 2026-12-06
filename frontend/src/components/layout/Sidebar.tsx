import clsx from "clsx";
import { X } from "lucide-react";
import { NavLink } from "react-router";

import { BUILT_PHASE, MODULES } from "../../app/modules";

export function Logo() {
  return (
    <div className="flex items-center gap-2.5">
      <svg viewBox="0 0 32 32" className="h-8 w-8" aria-hidden>
        <rect width="32" height="32" rx="8" fill="rgb(var(--surface-3))" />
        <path d="M7 9l9 15 9-15" fill="none" stroke="rgb(var(--accent))" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
        <circle cx="16" cy="24" r="2.2" fill="rgb(var(--sev-critical))" />
      </svg>
      <div className="leading-tight">
        <div className="text-[15px] font-semibold tracking-[0.18em] text-ink">VULNEX</div>
        <div className="text-[10px] uppercase tracking-wider text-ink-faint">Security Intelligence</div>
      </div>
    </div>
  );
}

export function Sidebar({ open, onClose }: { open: boolean; onClose: () => void }) {
  return (
    <>
      <div
        className={clsx("fixed inset-0 z-30 bg-black/50 backdrop-blur-sm lg:hidden", open ? "block" : "hidden")}
        onClick={onClose}
        aria-hidden
      />
      <aside
        className={clsx(
          "fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-line bg-navy-900/95 backdrop-blur transition-transform lg:static lg:translate-x-0",
          open ? "translate-x-0" : "-translate-x-full",
        )}
      >
        <div className="flex h-16 items-center justify-between px-5">
          <Logo />
          <button className="rounded-md p-1 text-ink-muted hover:text-ink lg:hidden" onClick={onClose} aria-label="Close navigation">
            <X size={18} />
          </button>
        </div>
        <nav className="flex-1 overflow-y-auto px-3 py-2" aria-label="Main navigation">
          <ul className="space-y-0.5">
            {MODULES.map((m) => (
              <li key={m.key}>
                <NavLink
                  to={m.path}
                  end={m.path === "/"}
                  onClick={onClose}
                  className={({ isActive }) =>
                    clsx(
                      "group flex items-center gap-3 rounded-lg px-3 py-2 text-sm transition-colors",
                      isActive
                        ? "bg-accent/10 text-ink ring-1 ring-inset ring-accent/25"
                        : "text-ink-muted hover:bg-navy-850 hover:text-ink",
                    )
                  }
                >
                  {({ isActive }) => (
                    <>
                      <m.icon size={17} className={clsx(isActive ? "text-accent" : "text-ink-faint group-hover:text-ink-muted")} />
                      <span className="flex-1 truncate">{m.label}</span>
                      {m.phase > BUILT_PHASE && (
                        <span
                          className="rounded px-1.5 text-[10px] font-medium text-ink-faint ring-1 ring-inset ring-line"
                          title={`Arrives in Phase ${m.phase}`}
                        >
                          P{m.phase}
                        </span>
                      )}
                    </>
                  )}
                </NavLink>
              </li>
            ))}
          </ul>
        </nav>
        <div className="border-t border-line px-5 py-3 text-[11px] leading-relaxed text-ink-faint">
          VULNEX v{__APP_VERSION__}
          <br />
          Authorized testing data only.
        </div>
      </aside>
    </>
  );
}
