import { CheckCircle2, Clock } from "lucide-react";
import { Link } from "react-router";

import type { ModuleDef } from "../../app/modules";
import { Card } from "../../components/ui";

/**
 * Honest placeholder for modules that are not built yet: it says what is
 * coming and when, and deliberately contains no buttons that would do nothing.
 */
export function ModulePage({ module: m }: { module: ModuleDef }) {
  return (
    <div className="space-y-6">
      <div className="flex items-start gap-4">
        <div className="rounded-xl border border-line bg-navy-850 p-3 text-accent">
          <m.icon size={22} />
        </div>
        <div>
          <h1 className="text-xl font-semibold text-ink">{m.label}</h1>
          <p className="mt-1 max-w-2xl text-sm text-ink-muted">{m.summary}</p>
        </div>
      </div>

      <Card>
        <div className="flex flex-col gap-4 sm:flex-row sm:items-center">
          <div className="inline-flex shrink-0 items-center gap-2 whitespace-nowrap rounded-lg bg-sev-medium/10 px-3 py-2 text-sm font-medium text-sev-medium ring-1 ring-inset ring-sev-medium/30">
            <Clock size={16} /> Arrives in Phase {m.phase}
          </div>
          <p className="text-sm text-ink-muted">
            This module is not functional in the current build. The database tables it needs already exist; its API
            and screens are built in Phase {m.phase}. See <span className="font-mono text-xs">docs/ROADMAP.md</span>.
          </p>
        </div>
      </Card>

      {m.availableNow && (
        <p className="text-sm text-ink-muted">
          {m.availableNow.text}{" "}
          <Link to={m.availableNow.to} className="font-medium text-accent hover:underline">
            {m.availableNow.link}
          </Link>
          .
        </p>
      )}

      <Card title="Planned capabilities">
        <ul className="grid gap-3 sm:grid-cols-2">
          {m.capabilities.map((c) => (
            <li key={c} className="flex items-start gap-2.5 text-sm text-ink-muted">
              <CheckCircle2 size={16} className="mt-0.5 shrink-0 text-ink-faint" />
              {c}
            </li>
          ))}
        </ul>
      </Card>

      <p className="text-sm text-ink-muted">
        Meanwhile, the{" "}
        <Link to="/" className="font-medium text-accent hover:underline">
          Overview dashboard
        </Link>{" "}
        and the modules marked without a phase badge are live.
      </p>
    </div>
  );
}
