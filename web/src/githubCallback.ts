/*
 * What /integrations/github/callback does with GitHub's redirect.
 *
 * GitHub sends the browser there after a first install started in
 * Stackurity (our state, a code, setup_action=install) and also after
 * Save on GitHub's own settings page for the app (setup_action=update,
 * without our state and often without a code). The second only changes
 * which repositories the installation covers; GitHub's webhook already
 * tells the server, so when this organisation has that installation the
 * page says the change was saved instead of asking to connect again.
 *
 * When the installation is not this organisation's yet (the app was
 * already on that GitHub account, so GitHub showed Configure and sent no
 * code), the setup answers with GitHub's authorise page. The browser keeps
 * the installation id in sessionStorage (the server never trusts it on its
 * own) and comes back with ?code&state only.
 */

/** sessionStorage key: the installation id waiting for GitHub's authorise step. */
export const GITHUB_PENDING_INSTALLATION_KEY = "stk-github-pending-installation";

/** The installation to finish: GitHub's ?installation_id=, else the one kept before the authorise step (only when GitHub sent a code). */
export function pendingInstallation(installation: string, code: string, kept: string | null): string {
  if (installation) return installation;
  if (!code || !kept || !/^[0-9]{1,20}$/.test(kept)) return "";
  return kept;
}

export interface GitHubCallbackInput {
  admin: boolean;
  /** GitHub's ?error=, "" when absent. */
  denied: string;
  state: string;
  /** GitHub's ?installation_id=, "" when absent. */
  installation: string;
  /** GitHub's ?setup_action= (install, update or request). */
  action: string;
  /** The installation ids this organisation has; null until loaded (only loaded for updates). */
  connectedIds: number[] | null;
}

export type GitHubCallbackStep = "not_admin" | "denied" | "checking" | "updated" | "no_state" | "setup";

/** True when the page must load the organisation's installations first. */
export function needsInstallationCheck(i: Pick<GitHubCallbackInput, "admin" | "denied" | "installation" | "action">): boolean {
  return i.admin && !i.denied && i.action === "update" && i.installation !== "";
}

export function githubCallbackStep(i: GitHubCallbackInput): GitHubCallbackStep {
  if (!i.admin) return "not_admin";
  if (i.denied) return "denied";
  if (needsInstallationCheck(i)) {
    if (i.connectedIds === null) return "checking";
    if (i.connectedIds.some((id) => String(id) === i.installation)) return "updated";
  }
  return i.state ? "setup" : "no_state";
}
