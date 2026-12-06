import { KeyRound, LogOut } from "lucide-react";

import { useAuth } from "../../app/AuthContext";
import { Button } from "../../components/ui";
import { PasswordForm } from "../settings/SettingsPage";

/** Shown instead of the app while the account has a temporary password from an
 * administrator. The API refuses everything else until it is changed. */
export function ForcedPasswordChange() {
  const { me, logout, refresh } = useAuth();
  return (
    <div className="flex min-h-full items-center justify-center p-6">
      <div className="w-full max-w-lg rounded-xl border border-line-strong bg-navy-900 p-6 shadow-card">
        <div className="mb-4 flex items-start gap-3">
          <span className="rounded-lg bg-accent/10 p-2 text-accent">
            <KeyRound size={18} />
          </span>
          <div>
            <h1 className="text-lg font-semibold text-ink">Choose your own password</h1>
            <p className="mt-1 text-sm text-ink-muted">
              {me?.user.full_name ? `${me.user.full_name}, an` : "An"} administrator set a temporary password for this account. Replace it
              with one only you know before continuing.
            </p>
          </div>
        </div>
        <PasswordForm currentLabel="Temporary password" onChanged={() => void refresh()} />
        <div className="mt-4 border-t border-line pt-3 text-right">
          <Button size="sm" variant="ghost" onClick={() => void logout()}>
            <LogOut size={14} /> Sign out
          </Button>
        </div>
      </div>
    </div>
  );
}
