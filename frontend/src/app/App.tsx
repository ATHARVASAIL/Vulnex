import { Route, Routes } from "react-router";

import { AIAnalystPage } from "../features/ai-analyst/AIAnalystPage";
import { AnalysisDetailPage } from "../features/ai-analyst/AnalysisDetailPage";
import { AssessmentDetailPage } from "../features/assessments/AssessmentDetailPage";
import { AssessmentFormPage } from "../features/assessments/AssessmentFormPage";
import { AssessmentsPage } from "../features/assessments/AssessmentsPage";
import { AssetDetailPage } from "../features/assets/AssetDetailPage";
import { AssetFormPage } from "../features/assets/AssetFormPage";
import { AssetsPage } from "../features/assets/AssetsPage";
import { AttackGraphPage } from "../features/attack-graph/AttackGraphPage";
import { EvidenceDetailPage } from "../features/evidence/EvidenceDetailPage";
import { EvidencePage } from "../features/evidence/EvidencePage";
import { ForcedPasswordChange } from "../features/auth/ForcedPasswordChange";
import { ForcedMfaSetup } from "../features/auth/MfaSetup";
import { LoginPage } from "../features/auth/LoginPage";
import { DashboardPage } from "../features/dashboard/DashboardPage";
import { DedupPage } from "../features/dedup/DedupPage";
import { ImportDetailPage } from "../features/imports/ImportDetailPage";
import { ImportPage } from "../features/imports/ImportPage";
import { IntegrationsPage } from "../features/integrations/IntegrationsPage";
import { ModulePage } from "../features/modules/ModulePage";
import { ReportEditorPage } from "../features/reportforge/ReportEditorPage";
import { ReportsPage } from "../features/reportforge/ReportsPage";
import { RiskPage } from "../features/risk/RiskPage";
import { SettingsPage } from "../features/settings/SettingsPage";
import { TeamPage } from "../features/team/TeamPage";
import { UserPage } from "../features/team/UserPage";
import { VulnerabilitiesPage } from "../features/vulnerabilities/VulnerabilitiesPage";
import { VulnerabilityDetailPage } from "../features/vulnerabilities/VulnerabilityDetailPage";
import { VulnerabilityFormPage } from "../features/vulnerabilities/VulnerabilityFormPage";
import { AppShell } from "./AppShell";
import { AuthProvider, RequireAuth, useAuth } from "./AuthContext";
import { BUILT_PHASE, MODULES } from "./modules";
import { WorkspaceProvider } from "./WorkspaceContext";

function NotFound() {
  return (
    <div className="py-20 text-center">
      <h1 className="text-lg font-semibold text-ink">Page not found</h1>
      <p className="mt-1 text-sm text-ink-muted">Use the navigation to pick a module.</p>
    </div>
  );
}

function Protected() {
  return (
    <RequireAuth>
      <SignedIn />
    </RequireAuth>
  );
}

function SignedIn() {
  const { me } = useAuth();
  // A temporary password from an administrator: nothing else until it's replaced
  // (the API enforces the same).
  if (me?.must_change_password) return <ForcedPasswordChange />;
  if (me?.mfa_setup_required) return <ForcedMfaSetup />;
  return (
    <WorkspaceProvider>
      <AppShell />
    </WorkspaceProvider>
  );
}

export function App() {
  return (
    <AuthProvider>
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route element={<Protected />}>
          <Route index element={<DashboardPage />} />
          <Route path="/assessments" element={<AssessmentsPage />} />
          <Route path="/assessments/new" element={<AssessmentFormPage />} />
          <Route path="/assessments/:id" element={<AssessmentDetailPage />} />
          <Route path="/assessments/:id/edit" element={<AssessmentFormPage />} />
          <Route path="/assets" element={<AssetsPage />} />
          <Route path="/assets/new" element={<AssetFormPage />} />
          <Route path="/assets/:id" element={<AssetDetailPage />} />
          <Route path="/assets/:id/edit" element={<AssetFormPage />} />
          <Route path="/vulnerabilities" element={<VulnerabilitiesPage />} />
          <Route path="/vulnerabilities/new" element={<VulnerabilityFormPage />} />
          <Route path="/vulnerabilities/import" element={<ImportPage />} />
          <Route path="/vulnerabilities/duplicates" element={<DedupPage />} />
          <Route path="/vulnerabilities/risk" element={<RiskPage />} />
          <Route path="/imports/:id" element={<ImportDetailPage />} />
          <Route path="/vulnerabilities/:id" element={<VulnerabilityDetailPage />} />
          <Route path="/vulnerabilities/:id/edit" element={<VulnerabilityFormPage />} />
          <Route path="/attack-graph" element={<AttackGraphPage />} />
          <Route path="/evidence" element={<EvidencePage />} />
          <Route path="/evidence/:id" element={<EvidenceDetailPage />} />
          <Route path="/ai-analyst" element={<AIAnalystPage />} />
          <Route path="/ai-analyst/analyses/:id" element={<AnalysisDetailPage />} />
          <Route path="/reports" element={<ReportsPage />} />
          <Route path="/reports/:id" element={<ReportEditorPage />} />
          <Route path="/settings" element={<SettingsPage />} />
          <Route path="/team" element={<TeamPage />} />
          <Route path="/team/users/:id" element={<UserPage />} />
          <Route path="/integrations" element={<IntegrationsPage />} />
          {MODULES.filter((m) => m.phase > BUILT_PHASE).map((m) => (
            <Route key={m.key} path={m.path} element={<ModulePage module={m} />} />
          ))}
          <Route path="*" element={<NotFound />} />
        </Route>
      </Routes>
    </AuthProvider>
  );
}
