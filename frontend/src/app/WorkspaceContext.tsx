import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";
import { useSearchParams } from "react-router";

import type { ApiError } from "../api/client";
import { getWorkspaces } from "../api/endpoints";
import type { Workspace } from "../api/types";
import { useApi } from "../hooks/useApi";

const STORAGE_KEY = "vulnex.workspace";

interface WorkspaceCtx {
  workspaces: Workspace[];
  current: Workspace | undefined;
  select: (id: string) => void;
  loading: boolean;
  error: ApiError | undefined;
  reload: () => void;
}

const Ctx = createContext<WorkspaceCtx | null>(null);

function readStored(): string | null {
  try {
    return window.localStorage.getItem(STORAGE_KEY);
  } catch {
    return null;
  }
}

export function WorkspaceProvider({ children }: { children: ReactNode }) {
  const { data, loading, error, reload } = useApi("workspaces", getWorkspaces);
  const [selectedId, setSelectedId] = useState<string | null>(readStored);
  const [, setSearchParams] = useSearchParams();

  const workspaces = useMemo(() => data ?? [], [data]);
  // Derived, not synced: stored choice → first real workspace → demo.
  const current = workspaces.find((w) => w.id === selectedId) ?? workspaces.find((w) => !w.is_demo) ?? workspaces[0];

  const select = useCallback(
    (id: string) => {
      setSelectedId(id);
      try {
        window.localStorage.setItem(STORAGE_KEY, id);
      } catch {
        /* storage unavailable — selection still works for this session */
      }
      // Assessment, asset and import filters belong to one workspace; carrying
      // them over would query another workspace's IDs (→ 404 or an empty list).
      setSearchParams(
        (prev) => {
          const scoped = ["assessment", "asset", "import"];
          if (!scoped.some((k) => prev.has(k))) return prev;
          const next = new URLSearchParams(prev);
          for (const k of scoped) next.delete(k);
          return next;
        },
        { replace: true },
      );
    },
    [setSearchParams],
  );

  return <Ctx.Provider value={{ workspaces, current, select, loading, error, reload }}>{children}</Ctx.Provider>;
}

// eslint-disable-next-line react-refresh/only-export-components -- hook lives beside its provider
export function useWorkspace(): WorkspaceCtx {
  const v = useContext(Ctx);
  if (!v) throw new Error("useWorkspace must be used inside <WorkspaceProvider>");
  return v;
}
