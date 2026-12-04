import { lazy, Suspense, useCallback, useState, type ReactNode } from "react";
import { Link, Navigate, Route, Routes, useLocation, useParams } from "react-router";
import type { UserRole } from "./api";
import { useAuth } from "./auth";
import { Layout } from "./components/Layout";
import { ErrorBox, Loading } from "./components/ui";
import { LoginPage, SetupPage } from "./pages/Login";
import { MfaEnrolmentPage, MfaStepUpPage } from "./pages/TwoFactor";
import { PasskeyOfferPage } from "./pages/PasskeyOffer";
import { passkeyOfferSnoozed } from "./passkeyOffer";
import { ChangeTemporaryPasswordPage, ForgotPasswordPage, ResetPasswordPage } from "./pages/Password";
import { AcceptInvitePage } from "./pages/AcceptInvite";
import { SlackLinkPage } from "./pages/SlackLink";
import { AccountPage } from "./pages/Account";
import { MyFeedbackPage } from "./pages/MyFeedback";
import { SlackOAuthCallbackPage } from "./pages/SlackOAuthCallback";
import { GitLabCallbackPage } from "./pages/GitLabCallback";
import { PagerDutyOAuthCallbackPage } from "./pages/PagerDutyOAuthCallback";
import { JiraOAuthCallbackPage } from "./pages/JiraOAuthCallback";
import { VantaOAuthCallbackPage } from "./pages/VantaOAuthCallback";
import { GitHubCallbackPage } from "./pages/GitHubCallback";
import { SlackInstallPage } from "./pages/SlackInstall";
import { EmailConfirmPage, EmailStopPage } from "./pages/EmailConfirm";
import { EmailPreferencesPage } from "./pages/EmailPreferences";
import { AssistantsPage, ConnectAssistantPage } from "./pages/Assistants";
import { DeviceLoginPage, DeviceSignIn } from "./pages/DeviceLogin";
import { OnboardingPage } from "./pages/Onboarding";
import { SignupPage, VerifySignupPage } from "./pages/Signup";
import { CommunityKeyPage, VerifyCommunityKeyPage } from "./pages/CommunityKey";
import { KeyStepPage } from "./pages/KeyStep";
import { KeyReturnPage, KeyReturnSignIn } from "./pages/KeyReturn";
import { CommunityKeyLinkPage, CommunityKeyLinkSignIn } from "./pages/CommunityKeyLink";
import { KEY_LINK_PATH, KEY_RETURN_PATH } from "./keyLink";
import { CommunityKeysPage } from "./pages/admin/CommunityKeys";
import { PickRepositoriesPage, SocialConfirmPage, SocialSignupPage } from "./pages/Social";
import { UsagePage } from "./pages/settings/Usage";
import { BillingPage } from "./pages/settings/Billing";
import { TrustBadgePage } from "./pages/settings/TrustBadge";
import { TrustBadgesAdminPage } from "./pages/admin/TrustBadges";
import { SingleSignOnPage } from "./pages/settings/SingleSignOn";
import { DashboardPage } from "./pages/Dashboard";
import { AutomaticFixPoliciesPage, ProjectPermissionsPage, SettingsIndex, SettingsLayout } from "./pages/Settings";
import { AssetsPage } from "./pages/Assets";
import { AssetDetailPage } from "./pages/AssetDetail";
import { AddServerPage } from "./pages/AddServer";
import { AddClusterPage } from "./pages/AddCluster";
import { ComponentsPage } from "./pages/Components";
import { ComponentDetailPage } from "./pages/ComponentDetail";
import { UpdatesAvailablePage } from "./pages/UpdatesAvailable";
import { CoveragePage } from "./pages/Coverage";
import { IntegrationsPage } from "./pages/Integrations";
import { AuditPage } from "./pages/Audit";
import { ApprovalsPage } from "./pages/Approvals";
import { ChecksPage } from "./pages/Checks";
import { ReportsPage } from "./pages/Reports";
import { OutcomesPage } from "./pages/Outcomes";
import { WebsiteCheckPage } from "./pages/WebsiteCheck";
import { signedInSignupTarget } from "./signupRef";
import { UsersPage } from "./pages/settings/Users";
import { SecretsPage } from "./pages/settings/Secrets";
import { WorkspacesPage } from "./pages/admin/Workspaces";
import { PacksPage } from "./pages/admin/Packs";
import { LicensePage } from "./pages/admin/License";
import { HealthPage } from "./pages/admin/Health";
import { CoverageGapsPage } from "./pages/admin/CoverageGaps";
import { UpdatesPage } from "./pages/admin/Updates";
import { TrialsPage } from "./pages/admin/Trials";
import { OssGrantsPage } from "./pages/admin/OssGrants";
import { FeedbackAdminPage } from "./pages/admin/Feedback";
import { TeamsPage } from "./pages/settings/Teams";
import { OwnersPage } from "./pages/settings/Owners";
import { TokensPage } from "./pages/settings/Tokens";
import { ConflictsPage } from "./pages/settings/Conflicts";
import { JobsPage } from "./pages/settings/Jobs";
import { NotFound } from "./pages/NotFound";
import { SearchPage } from "./pages/Search";
import { IssuesPage } from "./pages/Findings";
import { LeaksPage } from "./pages/Leaks";
import { CodeFindingsPage } from "./pages/CodeFindings";
import { ConfigFindingsPage } from "./pages/ConfigFindings";
import { FindingDetailPage } from "./pages/FindingDetail";
import { IntelligencePage } from "./pages/Intelligence";
import { IncidentsPage } from "./pages/Incidents";
import { IncidentDetailPage } from "./pages/IncidentDetail";
import { AutomaticFixesPage } from "./pages/Remediation";
import { PlanDetailPage } from "./pages/PlanDetail";
import { PluginsPage } from "./pages/settings/Plugins";
import { AwsPage } from "./pages/settings/Aws";
import { FixesPage, FixGroupDetailPage } from "./pages/ActionPlan";
import { MyWorkPage } from "./pages/MyWork";
import { DeliveryLogPage, IntegrationStepsPage, IntegrationsHubPage } from "./pages/settings/Integrations";
import { IntegrationAddPage, IntegrationChannelPage } from "./pages/settings/IntegrationsChannel";
import { RiskPolicyPage } from "./pages/settings/RiskPolicy";
import { FixGroupingPage } from "./pages/settings/FixGrouping";
import { VexDocumentPage, VexPage } from "./pages/settings/Vex";
import { ProjectDetailPage, ProjectNotificationsIndexPage, ProjectNotificationsPage, ProjectsPage } from "./pages/settings/Projects";
import { PolicyGatesPage } from "./pages/settings/PolicyGates";
import { PolicyViolationsPage } from "./pages/PolicyViolations";

// The help articles are large and rarely needed, so they load on demand.
const HelpPage = lazy(() => import("./pages/Help").then((m) => ({ default: m.HelpPage })));
const help = (
  <Suspense fallback={<Loading />}>
    <HelpPage />
  </Suspense>
);

function RequireRole({ min, children }: { min: UserRole; children: ReactNode }) {
  const { can } = useAuth();
  if (!can(min)) {
    return (
      <div className="alert alert-warn" role="alert">
        This page needs the <strong>{min}</strong> role or higher. Ask an administrator if you need access.
      </div>
    );
  }
  return <>{children}</>;
}

/**
 * Sends an old address to its new page, keeping the query and hash, so
 * bookmarks and links in Slack, email and Jira keep working.
 */
function Moved({ to }: { to: (params: Record<string, string | undefined>, search: URLSearchParams) => string }) {
  const params = useParams();
  const { search, hash } = useLocation();
  // The query as `to` left it (it may take out what it used), unless the
  // target brings its own.
  const q = new URLSearchParams(search);
  const target = to(params, q);
  const keep = target.includes("?") || !q.toString() ? "" : `?${q}`;
  return <Navigate replace to={target + keep + hash} />;
}

/** A page that moved out of Settings, with its sub-path (e.g. a project's id) kept. */
const movedTo = (path: string) => <Moved to={(p) => path + (p["*"] ? `/${p["*"]}` : "")} />;

function RequireInstanceAdmin({ children }: { children: ReactNode }) {
  const { me } = useAuth();
  if (!me?.user?.instance_admin) {
    return (
      <div className="alert alert-warn" role="alert">
        This page is for instance administrators, the people who run and upgrade this Stackurity server, so it is not part of your
        organisation&apos;s settings. To see what each release changed, read the{" "}
        <a href="https://github.com/stackurity/stackurity/blob/main/CHANGELOG.md" target="_blank" rel="noopener noreferrer">
          changelog
        </a>
        , or ask whoever runs this server. <Link to="/">Back to Home</Link>
      </div>
    );
  }
  return <>{children}</>;
}

/** Back from Slack with a code and our state: the exchange needs the signed-in person. */
function slackCallbackNeedsSession(): boolean {
  const q = new URLSearchParams(window.location.search);
  return Boolean(q.get("code") && q.get("state") && !q.get("error"));
}

export function App() {
  const { state, refresh } = useAuth();
  const { pathname } = useLocation();
  // The passkey offer after a password sign-in, once answered (or skipped
  // on a device without a fingerprint or face unlock).
  const [passkeyOfferDone, setPasskeyOfferDone] = useState(false);
  const endPasskeyOffer = useCallback(() => setPasskeyOfferDone(true), []);

  // An invitation link works signed in or not, before any other page.
  if (pathname === "/invite" && (state.phase === "login" || state.phase === "ready")) return <AcceptInvitePage />;
  // Sign-up, where the server offers it (a hosted edition).
  const signup = "meta" in state ? state.meta.signup : undefined;
  if (signup && pathname === "/signup/verify" && (state.phase === "login" || state.phase === "ready")) return <VerifySignupPage />;
  if (signup && pathname === "/signup" && state.phase === "login") return <SignupPage signup={signup} social={"meta" in state ? state.meta.social : undefined} />;
  // Already signed in (a "Sign up free" link from the website, say): go to
  // the page the link was about, not "Page not found".
  if (pathname === "/signup" && state.phase === "ready") return <Navigate replace to={signedInSignupTarget()} />;
  // A free key for a self-hosted server, where the server hands them out
  // (Stackurity Cloud): no account needed, signed in or not.
  const communityKeys = "meta" in state ? state.meta.community_keys : undefined;
  if (communityKeys && pathname === "/self-hosted-key" && (state.phase === "login" || state.phase === "ready"))
    return <CommunityKeyPage meta={communityKeys} />;
  if (communityKeys && pathname === "/self-hosted-key/verify" && (state.phase === "login" || state.phase === "ready"))
    return <VerifyCommunityKeyPage />;
  // "Get a free key" on a self-hosted server sends its administrator here
  // (Stackurity Cloud): sign in or up, confirm the server's address, and
  // the key goes back in the browser.
  if (communityKeys && pathname === KEY_LINK_PATH && state.phase === "login") return <CommunityKeyLinkSignIn />;
  // Signing up and connecting through Google, Microsoft or GitHub (a hosted edition).
  const social = "meta" in state ? state.meta.social : undefined;
  if (signup && social && pathname === "/signup/social" && (state.phase === "login" || state.phase === "ready")) return <SocialSignupPage signup={signup} />;
  if (social && pathname === "/social/confirm" && (state.phase === "login" || state.phase === "ready")) return <SocialConfirmPage />;
  if (social && pathname === "/welcome/repositories" && state.phase === "ready") return <PickRepositoriesPage />;
  // A link from Slack to connect a Slack account: sign in first, then
  // confirm. The address (and its #token) stays the same while signing in.
  if (pathname === "/slack/link" && state.phase === "login") return <LoginPage />;
  if (pathname === "/slack/link" && state.phase === "ready") return <SlackLinkPage />;
  // An AI assistant asking to connect (OAuth): sign in first, then allow.
  // The address and its query stay the same while signing in.
  if (pathname === "/oauth/authorize" && state.phase === "login") return <LoginPage />;
  if (pathname === "/oauth/authorize" && state.phase === "ready") return <ConnectAssistantPage />;
  // A command-line tool signing in (stackurity-scan --upload): sign in or
  // sign up first, then enter or confirm its code and approve. The address
  // and its ?user_code= stay the same while signing in.
  if (pathname === "/device" && state.phase === "login") return <DeviceSignIn />;
  // Back from "Add to Slack": sign in first; the address and query stay.
  // Without our state (an install Slack started) or with an error (Cancel
  // on Slack's page) there is nothing to exchange: the page explains, signed
  // in or not.
  if (pathname === "/integrations/slack/oauth/callback" && state.phase === "login") return slackCallbackNeedsSession() ? <LoginPage /> : <SlackOAuthCallbackPage />;
  if (pathname === "/integrations/slack/oauth/callback" && state.phase === "ready") return <SlackOAuthCallbackPage />;
  // Back from GitLab (Connect GitLab, read-only access, cleanup): sign in
  // first; the address and query stay, and the page finishes in the
  // signed-in session.
  if (pathname === "/integrations/gitlab/callback" && state.phase === "login") return <LoginPage />;
  if (pathname === "/integrations/gitlab/callback" && state.phase === "ready") return <GitLabCallbackPage />;
  // Back from "Connect PagerDuty": sign in first; the address and query stay.
  if (pathname === "/integrations/pagerduty/oauth/callback" && state.phase === "login") return <LoginPage />;
  if (pathname === "/integrations/pagerduty/oauth/callback" && state.phase === "ready") return <PagerDutyOAuthCallbackPage />;
  // Back from Connect Jira (Atlassian): sign in first if the session ended;
  // the address and query stay. A cancel (?error=) is explained signed out.
  if (pathname === "/integrations/jira/oauth/callback" && state.phase === "login") return slackCallbackNeedsSession() ? <LoginPage /> : <JiraOAuthCallbackPage />;
  if (pathname === "/integrations/jira/oauth/callback" && state.phase === "ready") return <JiraOAuthCallbackPage />;
  // Back from Connect Vanta (Compliance evidence): the same. The session
  // cookie is SameSite=Strict, so the API cannot finish this on Vanta's
  // redirect; the page posts the code from the dashboard.
  if (pathname === "/integrations/vanta/oauth/callback" && state.phase === "login") return slackCallbackNeedsSession() ? <LoginPage /> : <VantaOAuthCallbackPage />;
  if (pathname === "/integrations/vanta/oauth/callback" && state.phase === "ready") return <VantaOAuthCallbackPage />;
  // Back from "Install on GitHub": sign in first; the address and query
  // stay, and the page connects the installation in the signed-in session.
  if (pathname === "/integrations/github/callback" && state.phase === "login") return <LoginPage />;
  if (pathname === "/integrations/github/callback" && state.phase === "ready") return <GitHubCallbackPage />;
  // Adding Stackurity to Slack from outside the dashboard (the Slack app's
  // Direct install URL): sign in, pick the organisation, go to Slack.
  if ((pathname === "/integrations/slack/install" || pathname === "/integrations/slack/add") && state.phase === "login") return <LoginPage />;
  if ((pathname === "/integrations/slack/install" || pathname === "/integrations/slack/add") && state.phase === "ready") return <SlackInstallPage />;
  // Confirming an email address for notifications works signed in or not.
  if (pathname === "/email/confirm" && (state.phase === "login" || state.phase === "ready")) return <EmailConfirmPage />;
  // Stopping email sent by Stackurity, signed in or not.
  if (pathname === "/email/unsubscribe" && (state.phase === "login" || state.phase === "ready")) return <EmailStopPage kind="unsubscribe" />;
  if (pathname === "/email/block" && (state.phase === "login" || state.phase === "ready")) return <EmailStopPage kind="block" />;
  // Product update and vulnerability news preferences, from a signed link
  // in those emails, signed in or not.
  if (pathname === "/email/preferences" && (state.phase === "login" || state.phase === "ready")) return <EmailPreferencesPage />;

  // Forgotten passwords: ask for a link, and the link it emails.
  if (pathname === "/forgot-password" && state.phase === "login") return <ForgotPasswordPage />;
  if (pathname === "/reset-password" && (state.phase === "login" || state.phase === "ready")) return <ResetPasswordPage />;
  // A temporary password set by an administrator: choose your own first.
  if (state.phase === "ready" && state.me.password_change_required) return <ChangeTemporaryPasswordPage />;
  // An organisation that requires two-factor sign-in: set it up first, or
  // confirm with the method it requires.
  if (state.phase === "ready" && state.me.mfa_enrolment_required) return <MfaEnrolmentPage />;
  if (state.phase === "ready" && state.me.mfa_step_up_required) return <MfaStepUpPage />;
  if (pathname === "/device" && state.phase === "ready") return <DeviceLoginPage />;
  if (communityKeys && pathname === KEY_LINK_PATH && state.phase === "ready") return <CommunityKeyLinkPage />;
  // Back from Stackurity Cloud with this self-hosted server's free key
  // (KeyReturn.tsx), before the key step. Signed out, the key is dropped
  // from the address at once: it was bound to the session that asked.
  if (pathname === KEY_RETURN_PATH && state.phase === "ready" && state.me.license_key) return <KeyReturnPage />;
  if (pathname === KEY_RETURN_PATH && state.phase === "login") return <KeyReturnSignIn />;
  // A self-hosted server without its key waits for one (agents and scans
  // keep sending data meanwhile).
  if (state.phase === "ready" && state.me.license_key?.state === "required") return <KeyStepPage status={state.me.license_key} />;

  // Just signed in with a password and no passkey yet: offer Touch ID /
  // Face ID next time, then go on to the page that was asked for. Flows
  // above (approving a device, a server's key) are not interrupted.
  if (state.phase === "ready" && state.me.passkey_offer && !passkeyOfferDone && !passkeyOfferSnoozed(state.me.user?.id ?? 0))
    return <PasskeyOfferPage onDone={endPasskeyOffer} />;

  switch (state.phase) {
    case "loading":
      return (
        <div className="center-screen">
          <Loading />
          {state.waitSeconds ? (
            <p className="muted" role="status">
              Too many requests in the last minute. Trying again in {state.waitSeconds} s; you are still signed in.
            </p>
          ) : null}
        </div>
      );
    case "error":
      return (
        <div className="center-screen">
          <div className="auth-card">
            <h1>Stackurity</h1>
            <ErrorBox error={state.error} title="Cannot load" />
            <button type="button" className="btn" onClick={() => void refresh()}>
              Retry
            </button>
          </div>
        </div>
      );
    case "setup":
      return <SetupPage />;
    case "login":
      return <LoginPage />;
  }

  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<DashboardPage />} />
        {/* The Dashboard was called Home; it stays at "/". */}
        <Route path="home" element={<Moved to={() => "/"} />} />
        <Route path="dashboard" element={<Moved to={() => "/"} />} />
        <Route path="search" element={<SearchPage />} />
        <Route path="get-started" element={<OnboardingPage />} />
        <Route path="help" element={help} />
        <Route path="help/:topic" element={help} />
        <Route path="fixes" element={<FixesPage />} />
        {/* My work: one place to start the day (Fixes ▸ My work). */}
        <Route path="fixes/mine" element={<MyWorkPage />} />
        <Route path="fixes/issues" element={<IssuesPage />} />
        <Route path="fixes/leaks" element={<LeaksPage />} />
        <Route path="fixes/config" element={<ConfigFindingsPage />} />
        <Route path="fixes/code" element={<CodeFindingsPage />} />
        <Route path="fixes/automatic" element={<AutomaticFixesPage />} />
        <Route
          path="fixes/policy-violations"
          element={
            <RequireRole min="security">
              <PolicyViolationsPage />
            </RequireRole>
          }
        />
        <Route path="fixes/:id" element={<FixGroupDetailPage />} />
        <Route path="action-plan" element={<Moved to={() => "/fixes"} />} />
        <Route path="action-plan/:id" element={<Moved to={(p) => `/fixes/${encodeURIComponent(p.id ?? "")}`} />} />
        <Route path="findings" element={<Moved to={() => "/fixes/issues"} />} />
        <Route path="findings/:id" element={<FindingDetailPage />} />
        <Route
          path="remediation"
          element={
            <Moved
              to={(_p, q) => {
                if (q.get("tab") === "policies") return "/settings/automatic-fixes";
                q.delete("tab");
                const rest = q.toString();
                return `/fixes/automatic${rest ? `?${rest}` : ""}`;
              }}
            />
          }
        />
        <Route path="remediation/plans/:id" element={<PlanDetailPage />} />
        <Route path="activity" element={<Moved to={() => "/incidents"} />} />
        <Route path="incidents" element={<IncidentsPage />} />
        <Route path="incidents/:id" element={<IncidentDetailPage />} />
        {/* Settings: every section on the left, the open one on the right. */}
        <Route path="settings" element={<SettingsLayout />}>
          <Route index element={<SettingsIndex />} />
          <Route path="risk-policy" element={<RiskPolicyPage />} />
          <Route path="fix-grouping" element={<FixGroupingPage />} />
          <Route path="vex" element={<VexPage />} />
          <Route path="vex/:id" element={<VexDocumentPage />} />
          <Route
            path="policy-gates"
            element={
              <RequireRole min="security">
                <PolicyGatesPage />
              </RequireRole>
            }
          />
          <Route
            path="automatic-fixes"
            element={
              <RequireRole min="security">
                <AutomaticFixPoliciesPage />
              </RequireRole>
            }
          />
          <Route
            path="usage"
            element={
              <RequireRole min="admin">
                <UsagePage />
              </RequireRole>
            }
          />
          <Route
            path="trust-badge"
            element={
              <RequireRole min="admin">
                <TrustBadgePage />
              </RequireRole>
            }
          />
          <Route
            path="billing"
            element={
              <RequireRole min="admin">
                <BillingPage />
              </RequireRole>
            }
          />
          <Route
            path="project-permissions"
            element={
              <RequireRole min="security">
                <ProjectPermissionsPage />
              </RequireRole>
            }
          />
          <Route
            path="sso"
            element={
              <RequireRole min="admin">
                <SingleSignOnPage />
              </RequireRole>
            }
          />
          <Route
            path="jobs"
            element={
              <RequireRole min="admin">
                <JobsPage />
              </RequireRole>
            }
          />
        </Route>
        <Route path="intelligence" element={<IntelligencePage />} />
        <Route path="assets" element={<AssetsPage />} />
        <Route
          path="assets/add"
          element={
            <RequireRole min="admin">
              <AddServerPage />
            </RequireRole>
          }
        />
        <Route
          path="integrations/kubernetes/add"
          element={
            <RequireRole min="admin">
              <AddClusterPage />
            </RequireRole>
          }
        />
        <Route path="assets/:id" element={<AssetDetailPage />} />
        <Route path="components" element={<ComponentsPage />} />
        <Route path="components/updates" element={<UpdatesAvailablePage />} />
        <Route path="components/:id" element={<ComponentDetailPage />} />
        <Route path="coverage" element={<CoveragePage />} />
        <Route path="reports" element={<ReportsPage />} />
        <Route path="outcomes" element={<OutcomesPage />} />
        <Route path="website-check" element={<WebsiteCheckPage />} />
        <Route path="audit" element={<AuditPage />} />
        <Route path="checks" element={<ChecksPage />} />
        <Route path="approvals" element={<ApprovalsPage />} />
        <Route path="settings/approvals" element={<Moved to={() => "/approvals"} />} />
        <Route path="account" element={<AccountPage />} />
        <Route path="feedback" element={<MyFeedbackPage />} />
        {/* Linked Slack accounts moved to Your account. */}
        <Route path="settings/slack" element={<Navigate replace to="/account#slack" />} />
        {/*
          Moved out of Settings into Assets, Integrations and People. The
          old addresses (bookmarks, emails, Slack and Jira links) redirect,
          keeping the query and hash.
        */}
        <Route
          path="projects"
          element={
            <RequireRole min="admin">
              <ProjectsPage />
            </RequireRole>
          }
        />
        <Route
          path="projects/:id"
          element={
            <RequireRole min="admin">
              <ProjectDetailPage />
            </RequireRole>
          }
        />
        <Route path="projects/:id/notifications" element={<ProjectNotificationsPage />} />
        <Route path="project-notifications" element={<ProjectNotificationsIndexPage />} />
        <Route
          path="assets/conflicts"
          element={
            <RequireRole min="admin">
              <ConflictsPage />
            </RequireRole>
          }
        />
        <Route
          path="integrations"
          element={
            <RequireRole min="engineer">
              <IntegrationsHubPage />
            </RequireRole>
          }
        />
        <Route
          path="integrations/sources"
          element={
            <RequireRole min="engineer">
              <IntegrationsPage />
            </RequireRole>
          }
        />
        <Route
          path="integrations/deliveries"
          element={
            <RequireRole min="security">
              <DeliveryLogPage />
            </RequireRole>
          }
        />
        <Route path="integrations/setup/:steps" element={<IntegrationStepsPage />} />
        <Route
          path="integrations/aws"
          element={
            <RequireRole min="admin">
              <AwsPage />
            </RequireRole>
          }
        />
        <Route
          path="integrations/channels/:id"
          element={
            <RequireRole min="security">
              <IntegrationChannelPage />
            </RequireRole>
          }
        />
        <Route
          path="integrations/new/:kind"
          element={
            <RequireRole min="admin">
              <IntegrationAddPage />
            </RequireRole>
          }
        />
        <Route
          path="integrations/secrets"
          element={
            <RequireRole min="admin">
              <SecretsPage />
            </RequireRole>
          }
        />
        <Route path="integrations/tokens" element={<TokensPage />} />
        <Route path="integrations/ai-assistants" element={<AssistantsPage />} />
        <Route
          path="integrations/plugins"
          element={
            <RequireRole min="admin">
              <PluginsPage />
            </RequireRole>
          }
        />
        <Route
          path="people"
          element={
            <RequireRole min="admin">
              <UsersPage />
            </RequireRole>
          }
        />
        <Route
          path="people/teams"
          element={
            <RequireRole min="admin">
              <TeamsPage />
            </RequireRole>
          }
        />
        <Route
          path="people/owners"
          element={
            <RequireRole min="admin">
              <OwnersPage />
            </RequireRole>
          }
        />
        <Route path="settings/projects/*" element={movedTo("/projects")} />
        <Route path="settings/conflicts" element={movedTo("/assets/conflicts")} />
        <Route
          path="settings/integrations"
          element={
            <Moved
              to={(_p, q) => {
                if (q.get("tab") !== "deliveries") return "/integrations";
                q.delete("tab");
                return "/integrations/deliveries";
              }}
            />
          }
        />
        <Route path="settings/integrations/*" element={movedTo("/integrations")} />
        <Route
          path="settings/notifications"
          element={
            <Moved
              to={(_p, q) => {
                const deliveries = q.get("tab") === "deliveries";
                q.delete("tab");
                return deliveries ? "/integrations/deliveries" : "/integrations";
              }}
            />
          }
        />
        <Route path="settings/secrets" element={movedTo("/integrations/secrets")} />
        <Route path="settings/tokens" element={movedTo("/integrations/tokens")} />
        <Route path="settings/ai-assistants" element={movedTo("/integrations/ai-assistants")} />
        <Route path="settings/assistants" element={<Navigate replace to="/integrations/ai-assistants#connected" />} />
        <Route path="settings/plugins" element={movedTo("/integrations/plugins")} />
        <Route path="settings/users" element={movedTo("/people")} />
        <Route path="settings/teams" element={movedTo("/people/teams")} />
        <Route path="settings/owners" element={movedTo("/people/owners")} />
        <Route path="admin" element={movedTo("/admin/workspaces")} />
        <Route
          path="admin/workspaces"
          element={
            <RequireInstanceAdmin>
              <WorkspacesPage />
            </RequireInstanceAdmin>
          }
        />
        <Route
          path="admin/license"
          element={
            <RequireInstanceAdmin>
              <LicensePage />
            </RequireInstanceAdmin>
          }
        />
        <Route
          path="admin/self-hosted-keys"
          element={
            <RequireInstanceAdmin>
              <CommunityKeysPage />
            </RequireInstanceAdmin>
          }
        />
        <Route
          path="admin/health"
          element={
            <RequireInstanceAdmin>
              <HealthPage />
            </RequireInstanceAdmin>
          }
        />
        <Route
          path="admin/trust-badges"
          element={
            <RequireInstanceAdmin>
              <TrustBadgesAdminPage />
            </RequireInstanceAdmin>
          }
        />
        <Route
          path="admin/coverage-gaps"
          element={
            <RequireInstanceAdmin>
              <CoverageGapsPage />
            </RequireInstanceAdmin>
          }
        />
        <Route
          path="admin/trials"
          element={
            <RequireInstanceAdmin>
              <TrialsPage />
            </RequireInstanceAdmin>
          }
        />
        <Route
          path="admin/open-source"
          element={
            <RequireInstanceAdmin>
              <OssGrantsPage />
            </RequireInstanceAdmin>
          }
        />
        <Route
          path="admin/feedback"
          element={
            <RequireInstanceAdmin>
              <FeedbackAdminPage />
            </RequireInstanceAdmin>
          }
        />
        <Route
          path="admin/packs"
          element={
            <RequireInstanceAdmin>
              <PacksPage />
            </RequireInstanceAdmin>
          }
        />
        <Route
          path="updates"
          element={
            <RequireInstanceAdmin>
              <UpdatesPage />
            </RequireInstanceAdmin>
          }
        />
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  );
}
