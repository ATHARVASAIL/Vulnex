import { FlaskConical, LogOut, Menu } from "lucide-react";

import { useAuth } from "../../app/AuthContext";
import { useWorkspace } from "../../app/WorkspaceContext";
import { USER_ROLE_LABEL } from "../../lib/labels";
import { Button, Select } from "../ui";
import { NotificationBell } from "./NotificationBell";

export function TopBar({ onMenu }: { onMenu: () => void }) {
  const { workspaces, current, select, loading } = useWorkspace();
  const { me, logout } = useAuth();

  return (
    <header className="sticky top-0 z-20 flex h-16 items-center gap-3 border-b border-line bg-navy-950/80 px-4 backdrop-blur sm:px-6">
      <button className="rounded-md p-1.5 text-ink-muted hover:text-ink lg:hidden" onClick={onMenu} aria-label="Open navigation">
        <Menu size={20} />
      </button>
      <div className="flex min-w-0 items-center gap-2">
        <label htmlFor="workspace" className="hidden text-xs font-medium uppercase tracking-wider text-ink-faint sm:block">
          Workspace
        </label>
        <Select
          id="workspace"
          aria-label="Workspace"
          value={current?.id ?? ""}
          disabled={loading || workspaces.length === 0}
          onChange={(e) => select(e.target.value)}
          className="max-w-[16rem]"
        >
          {workspaces.length === 0 && <option value="">{loading ? "Loading…" : "No workspaces"}</option>}
          {workspaces.map((w) => (
            <option key={w.id} value={w.id}>
              {w.name}
              {w.is_demo ? " — demo" : ""}
            </option>
          ))}
        </Select>
        {current?.is_demo && (
          <span className="hidden items-center gap-1 rounded-md bg-val-ai/10 px-2 py-1 text-xs font-medium text-val-ai ring-1 ring-inset ring-val-ai/30 sm:inline-flex">
            <FlaskConical size={13} /> Sample data
          </span>
        )}
      </div>
      {me && (
        <div className="ml-auto flex items-center gap-3">
          <NotificationBell />
          <div className="hidden text-right leading-tight md:block">
            <div className="text-sm text-ink">{me.user.full_name}</div>
            <div className="text-[11px] text-ink-faint">{USER_ROLE_LABEL[me.user.role]}</div>
          </div>
          <Button variant="ghost" size="sm" onClick={() => void logout()} aria-label="Sign out">
            <LogOut size={15} /> <span className="hidden sm:inline">Sign out</span>
          </Button>
        </div>
      )}
    </header>
  );
}
