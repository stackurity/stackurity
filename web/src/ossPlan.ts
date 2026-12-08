/**
 * Stackurity Cloud's Open Source plan (GET /cloud/oss, POST
 * /cloud/oss/applications, POST /cloud/oss/cancel; admins: GET
 * /admin/oss/grants, POST /admin/oss/grants/{id}/revoke) and the wording the
 * Plan and billing page and the admin page use for it. No imports but
 * types, so node --test can load it.
 */

/** A repository connected through the GitHub App, with whether it can be in the plan now. */
export interface OssRepo {
  full_name: string;
  eligible: boolean;
  reasons: string[];
  license: string;
}

export type OssGrantStatus = "active" | "ended" | "revoked" | "cancelled" | "expired";

export interface OssGrant {
  id: number;
  status: OssGrantStatus;
  repositories: string[];
  granted_at: string;
  granted_until: string;
  renewable: boolean;
  ended_reason: string;
  ended_at?: string | null;
  /** Revoked: the organisation may apply again from then. */
  reapply_after?: string | null;
  /** How many repositories it covers; members (not admins) get this instead of the names. */
  repository_count?: number;
}

/** POST /cloud/oss/applications: what the application did. */
export type OssApplyKind = "granted" | "renewed" | "changed";

/** GET /admin/oss/blocked-accounts: a GitHub account kept out of the plan. */
export interface OssBlockedAccount {
  account_id: number;
  login: string;
  note: string;
  created_at: string;
}

/** GET /cloud/oss. */
export interface OssStatus {
  available: boolean;
  reason?: string;
  plan: { name: string; max_repositories: number; max_projects: number; max_members: number | null; months: number };
  grant: OssGrant | null;
  repositories: OssRepo[];
}

/** GET /admin/oss/grants: one grant, with its organisation. */
export interface OssAdminGrant extends OssGrant {
  workspace_id: number;
  workspace_name?: string;
}

export const TERMS_URL = "https://stackurity.ai/terms.html#open-source";

export const GRANT_STATUS_WORDS: Record<OssGrantStatus, string> = {
  active: "Active",
  ended: "Ended",
  revoked: "Revoked",
  cancelled: "Cancelled",
  expired: "Expired",
};

export const GRANT_STATUS_TONE: Record<OssGrantStatus, "good" | "muted" | "bad" | "warn"> = {
  active: "good",
  ended: "muted",
  revoked: "bad",
  cancelled: "muted",
  expired: "warn",
};

/**
 * Whether the panel is shown: the program answers (a 404 means it is off,
 * or this is not Stackurity Cloud), and the organisation may apply or has
 * had a grant.
 */
export function panelVisible(s: OssStatus | null | undefined, status404: boolean): boolean {
  if (status404 || !s) return false;
  return s.available || s.grant !== null;
}

/** The reason it cannot apply asks to connect GitHub first. */
export function needsGitHub(s: OssStatus): boolean {
  return !s.available && /github/i.test(s.reason ?? "");
}

/** Adds or removes a repository from the selection, up to max. */
export function toggle(selected: string[], name: string, max: number): string[] {
  if (selected.includes(name)) return selected.filter((n) => n !== name);
  if (selected.length >= max) return selected;
  return [...selected, name];
}

/** What to start with: the active grant's repositories that are still connected. */
export function initialSelection(s: OssStatus): string[] {
  if (!s.grant || s.grant.status !== "active") return [];
  const connected = new Set(s.repositories.map((r) => r.full_name.toLowerCase()));
  return s.grant.repositories.filter((n) => connected.has(n.toLowerCase()));
}

/** Plain words for the kinds of asset that stop being collected. */
const KIND_NOUNS: Record<string, [string, string]> = {
  host: ["server", "servers"],
  application: ["application", "applications"],
  image: ["container image", "container images"],
  cluster: ["Kubernetes cluster", "Kubernetes clusters"],
  managed_service: ["cloud service", "cloud services"],
  sbom: ["SBOM", "SBOMs"],
};

export interface WhatStops {
  /** "3 servers", "1 container image": monitored assets of kinds the plan does not include. */
  lines: string[];
  /** Monitored assets that are not repositories. */
  nonRepository: number;
  /** Repositories monitored now beyond those picked (they stop unless picked). */
  otherRepositories: number;
}

/**
 * What stops being collected on the Open Source plan, from GET /usage
 * by_kind: every asset that is not a repository, and repositories not picked
 * (at most: some of the repositories monitored may be among those picked).
 */
export function whatStops(byKind: Record<string, number>, picked: number): WhatStops {
  const lines: string[] = [];
  let nonRepository = 0;
  for (const [k, n] of Object.entries(byKind)) {
    if (k === "repository" || k === "workload" || n <= 0) continue;
    nonRepository += n;
    const [one, many] = KIND_NOUNS[k] ?? [k, k];
    lines.push(`${n} ${n === 1 ? one : many}`);
  }
  const repos = byKind.repository ?? 0;
  return { lines, nonRepository, otherRepositories: Math.max(0, repos - picked) };
}

/** A refusal of POST /cloud/oss/applications, from either answer shape. */
export interface OssRefusal {
  code: string;
  message: string;
  repositories: OssRepo[];
  /** When it may be tried again (a 409's retry_at), if the server said. */
  retryAt: string | null;
}

interface ErrLike {
  status: number;
  code: string;
  message: string;
  data?: Record<string, unknown>;
  body?: unknown;
}

const REFUSAL_SENTENCES: Record<string, string> = {
  not_eligible: "Not every repository can be in the Open Source plan, so nothing was changed. The reasons are next to each repository.",
  repository_taken: "A repository you picked is already in another organisation's Open Source plan. Each repository can be in one organisation's plan.",
  user_in_other_org: "You already hold the Open Source plan for another organisation. One person can hold it for one organisation.",
  account_in_other_org: "A GitHub account in this application is already in another organisation's Open Source plan.",
  revoked_recently:
    "One of these repositories, this GitHub account or you were part of an Open Source plan that was ended for misuse less than 30 days ago, so it cannot be applied for yet.",
  email_not_proven:
    "Your account was made by your organisation's single sign-on. To apply, sign in once with Google, Microsoft or GitHub, or with a sign-up link, then try again.",
  github_unavailable: "GitHub isn't answering, try again in a minute.",
  account_blocked: "A GitHub account in this application is not accepted in the Open Source plan. Contact support if you think this is a mistake.",
  already_active: "The Open Source plan already covers these repositories. You can renew it in its last 30 days.",
  too_many_changes: "The list of repositories was changed too often recently. Try again later.",
  not_available: "This organisation cannot apply for the Open Source plan.",
};

/**
 * The code, the sentence to show and the per-repository reasons of a
 * refusal: {"error": {"code", "message", "repositories"}} or the contract's
 * {"error": "not_eligible", "repositories": [...]}. The server's message wins
 * when it is a sentence.
 */
export function refusalOf(e: ErrLike): OssRefusal {
  const body = (e.body && typeof e.body === "object" ? e.body : {}) as Record<string, unknown>;
  let code = e.code;
  if (typeof body.error === "string") code = body.error;
  const reposRaw = (Array.isArray(body.repositories) ? body.repositories : Array.isArray(e.data?.repositories) ? e.data?.repositories : []) as unknown[];
  const repositories = reposRaw
    .filter((r): r is OssRepo => !!r && typeof r === "object" && typeof (r as OssRepo).full_name === "string")
    .map((r) => ({ full_name: r.full_name, eligible: !!r.eligible, reasons: Array.isArray(r.reasons) ? r.reasons.map(String) : [], license: r.license ?? "" }));
  const own = (e.message ?? "").trim();
  // These read the same whatever the server says: the revocation may be
  // another organisation's, and the others need the same next step.
  const fixed = code === "revoked_recently" || code === "email_not_proven" || code === "github_unavailable";
  const sentence = !fixed && own && !/^Request failed \(/.test(own) && own !== code ? own : "";
  let message = sentence || REFUSAL_SENTENCES[code] || (e.status === 429 ? "Too many attempts. Wait a while and try again." : "The application was not accepted.");
  const errObj = body.error && typeof body.error === "object" ? (body.error as Record<string, unknown>) : {};
  const rawRetry = typeof body.retry_at === "string" ? body.retry_at : typeof errObj.retry_at === "string" ? errObj.retry_at : null;
  const retryAt = rawRetry && !Number.isNaN(Date.parse(rawRetry)) ? rawRetry : null;
  if (retryAt && code !== "github_unavailable" && !/\bfrom\b|\bagain\b.*\d/.test(message)) {
    message += ` You can try again from ${new Date(retryAt).toLocaleDateString(undefined, { day: "numeric", month: "long", year: "numeric" })}.`;
  }
  return { code, message, repositories, retryAt };
}

/** "public, MIT" style summary for a repository row. */
export function repoNote(r: OssRepo): string {
  if (r.eligible) return r.license ? `Eligible (${r.license})` : "Eligible";
  return r.reasons.length > 0 ? r.reasons.join("; ") : "Not eligible";
}

/** A grant's repositories with the reasons a refusal gave, for the list. */
export function withRefusal(repos: OssRepo[], refusal: OssRefusal | null): OssRepo[] {
  if (!refusal || refusal.repositories.length === 0) return repos;
  const by = new Map(refusal.repositories.map((r) => [r.full_name.toLowerCase(), r]));
  return repos.map((r) => by.get(r.full_name.toLowerCase()) ?? r);
}

/** Names of a plan's allowed_repositories ("owner/name#<id>"). */
export function repoNames(entries: string[]): string[] {
  return entries.map((e) => e.split("#")[0]);
}

/** What a successful application did, in one sentence. A cancel and a re-apply is a change: the end date stays. */
export function appliedMessage(kind: OssApplyKind | string | undefined, g: OssGrant): string {
  const until = new Date(g.granted_until).toLocaleDateString(undefined, { day: "numeric", month: "long", year: "numeric" });
  const n = g.repositories.length || g.repository_count || 0;
  const repos = `${n} ${n === 1 ? "repository" : "repositories"}`;
  if (kind === "changed") return `Repositories saved: the Open Source plan now covers ${repos}. The end date stays the same: ${until}.`;
  if (kind === "renewed") return `The Open Source plan is renewed until ${until} for ${repos}.`;
  return `The Open Source plan is on until ${until} for ${repos}.`;
}

/** The repositories a grant covers, as the viewer may see them: names for admins, a count for members. */
export function grantRepositories(g: OssGrant): string {
  if (g.repositories.length > 0) return g.repositories.join(", ");
  const n = g.repository_count ?? 0;
  return n === 0 ? "none" : `${n} ${n === 1 ? "repository" : "repositories"}`;
}

/**
 * POST /admin/oss/blocked-accounts' body: a numeric GitHub account id, or a
 * login (1–39 letters, digits and single dashes); the note on one line
 * without < or >. Null when it cannot be sent.
 */
export function blockRequest(who: string, note: string): { account_id: number; note: string } | { login: string; note: string } | null {
  const w = who.trim();
  const n = note.trim();
  if (n.length > 500 || /[\r\n<>]/.test(n)) return null;
  if (/^[1-9][0-9]{0,18}$/.test(w)) return { account_id: Number(w), note: n };
  if (/^[A-Za-z0-9](?:-?[A-Za-z0-9]){0,38}$/.test(w)) return { login: w.toLowerCase(), note: n };
  return null;
}

/**
 * How Usage and Plan and billing count monitored assets on the Open Source
 * plan: its limit is the number of repositories picked, so a meter would
 * always read "the limit is reached". Say how many are picked instead.
 */
export function pickedReposWords(n: number): string {
  return `${n} picked ${n === 1 ? "repository" : "repositories"} monitored on the Open Source plan.`;
}
