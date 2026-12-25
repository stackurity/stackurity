// Typed client for the Stackurity REST API (/api/v1). Types mirror the Go
// structs in internal/store/*.go and the handlers in internal/api/.

import type { ComponentFix } from "./incidentFix.ts";

export type { ComponentFix };

export type Role = "viewer" | "engineer" | "security" | "admin" | "collector";
export type UserRole = Exclude<Role, "collector">;

export const USER_ROLES: UserRole[] = ["viewer", "engineer", "security", "admin"];
const RANK: Record<string, number> = { viewer: 1, engineer: 2, security: 3, admin: 4 };

/** Mirrors auth.Role.AtLeast: collector tokens rank below every user role. */
export function atLeast(role: Role | undefined, min: UserRole): boolean {
  if (!role) return false;
  return (RANK[role] ?? 0) >= RANK[min];
}

export const ASSET_KINDS = ["host", "repository", "image", "application", "managed_service", "sbom", "cluster", "workload"] as const;
export const ASSET_STATUSES = ["ok", "partial", "stale", "removed"] as const;
/** Plain words for collection_status: reporting only, never security ("Reporting normally", not "Healthy"). */
export const ASSET_STATUS_LABEL: Record<string, string> = {
  ok: "Reporting normally",
  partial: "Last scan incomplete",
  stale: "Stopped reporting",
  removed: "Removed",
};
export const ASSET_STATUS_HELP: Record<string, string> = {
  ok: "The last collection read everything.",
  partial: "The last collection could not read everything (see Coverage); issues it could not see stay open.",
  stale: "Nothing has reported this asset recently.",
  removed: "The application's directory is no longer reported by its server's agent: it was deleted, is an old release, or is no longer configured. Its issues were resolved as removed.",
};
export const CRITICALITIES = ["unknown", "low", "medium", "high", "critical"] as const;
export const RELATION_KINDS = ["runs_on", "built_from", "deployed_as", "contains", "depends_on", "replica_of"] as const;
export const COVERAGE_STATUSES = ["checked", "limited", "partial", "skipped", "failed", "unsupported"] as const;

export interface List<T> {
  items: T[];
  total: number;
  limit?: number;
  offset?: number;
}

/** GET /findings/by-asset: one asset per item, paged by asset. */
export interface FindingAssetGroup {
  asset_id: number;
  asset_name: string;
  asset_kind: string;
  /** Findings of this asset that match the filters. */
  total: number;
  /** The first per_asset of them, in priority order. */
  findings: Finding[];
}
export interface FindingAssetGroups extends List<FindingAssetGroup> {
  findings_total: number;
  per_asset: number;
}

export interface SSOProvider {
  label: string;
  login_url: string;
  protocol: "oidc" | "saml";
}

export interface Meta {
  name: string;
  version: string;
  api: string;
  setup_required: boolean;
  /** The aud a CI job's ID token needs (keyless CI scans); absent when the server has no public URL. */
  ci_audience?: string;
  /** Present when single sign-on is configured: the first provider, and
   *  every provider (OpenID Connect, SAML) in providers. */
  sso?: { label: string; login_url: string; providers?: SSOProvider[] };
  /** Present when people may create their own organisation (a hosted edition). */
  signup?: SignupMeta;
  /** True when organisations manage their plan and billing here (a hosted edition). */
  billing?: boolean;
  /** "email": reset links are emailed; "admin": an administrator sets a temporary password. */
  password_reset?: "email" | "admin";
  /** True when people can find their organisation's single sign-on from their email (a hosted edition). */
  sso_discovery?: boolean;
  /** True when this server sends product updates or vulnerability news, so people have email preferences (a hosted edition). */
  email_preferences?: boolean;
  /** True when passkeys work on this server (STACKURITY_BASE_URL with a domain name over https). */
  passkeys?: boolean;
  /** True when organisations can show a trust badge (Stackurity Cloud with the badge switched on). */
  trust_badge?: boolean;
  /** True when the dashboard reports the errors people hit to this server (off with STACKURITY_CLIENT_ERRORS=off). */
  client_errors?: boolean;
  /** Present when people can sign up and sign in with Google, Microsoft or GitHub (a hosted edition): only configured providers. */
  social?: SocialMeta;
  /** Present where people can get a free key for a self-hosted server (Stackurity Cloud). */
  community_keys?: CommunityKeyMeta;
  /** What this server supports that an older one would ignore, such as "gate_policies" (policy gates). */
  features?: string[];
}

export interface CommunityKeyMeta {
  /** Site key of the challenge that keeps bots out. */
  turnstile_site_key: string;
  terms_url: string;
  privacy_url: string;
  contact_url?: string;
}

/** Whether a self-hosted server has the key it needs (absent on Stackurity Cloud). */
export interface LicenseKeyStatus {
  /** "installed": a free key or a paid licence; "grace": none yet, works until grace_ends; "required": the server waits for one. */
  state: "installed" | "grace" | "required";
  grace_ends?: string;
  /** The server already had users or data when it first ran a version that needs a key. */
  upgraded: boolean;
  /** Where to get a free key. */
  signup_url: string;
}

/** A free key handed out by the sign-up, as an instance administrator of Stackurity Cloud lists them. */
export interface CommunityKeyRegistration {
  id: number;
  key_id: string;
  email: string;
  name: string;
  company: string;
  issued_at: string;
  /** Present when people can sign up and sign in with Google, Microsoft or GitHub (a hosted edition): only configured providers. */
  social?: SocialMeta;
}

export interface SocialProviderMeta {
  id: "google" | "microsoft" | "github";
  label: string;
  /** A full-page navigation to the provider. */
  start_url: string;
}

export interface SocialMeta {
  providers: SocialProviderMeta[];
  /** Where a GitHub sign-up continues to choose repositories (the GitHub App's installation page); absent without the app. */
  github_install_url?: string;
}

/** Who the provider vouched for, on the page that finishes a sign-up through it. */
export interface SocialSignupPreview {
  provider: string;
  provider_label: string;
  email: string;
  name: string;
  login?: string;
  /** People at this domain already use the service (not a free mail provider). */
  colleagues_domain?: string;
}

/** One way to sign in to your account through a provider. */
export interface SocialConnection {
  id: string;
  label: string;
  connected: boolean;
  email?: string;
  login?: string;
  created_at?: string;
  last_used_at?: string | null;
  /** Connected at a provider this server no longer offers. */
  unavailable?: boolean;
}

/** What a self-hosted server sent to Stackurity Cloud's key page. */
export interface KeyLinkRequest {
  return: string;
  state: string;
  server_id?: string;
}

/** Where Stackurity Cloud would send a free key: the server's address as checked. */
export interface KeyLinkPreview {
  /** The server's base URL, normalised. */
  return: string;
  /** Its host (and port), shown to the person before anything is sent. */
  host: string;
  /** Plain http (allowed only to localhost and private addresses). */
  insecure: boolean;
}

export interface SignupMeta {
  /** Site key of the challenge that keeps bots out of sign-up. */
  turnstile_site_key: string;
  terms_url: string;
  privacy_url: string;
  terms_version: string;
  /** Where the organisation's data is stored, in words ("India"). */
  region_label: string;
  /** Days a new organisation is free for, without a card; absent when there is no trial. */
  trial_days?: number;
  /** The notice shown under the form about product emails, and its version (sent back with the sign-up). */
  email_notice?: string;
  email_notice_version?: string;
  /** Where people can reach us, for example when their email address is refused. */
  contact_url?: string;
  /** The page with the plans and their prices. */
  pricing_url?: string;
  /** Where to get the free self-hosted Community edition. */
  self_hosted_url?: string;
  /** Days an organisation without a plan stays read-only before its data is deleted; absent when the service does not delete. */
  delete_after_days?: number;
}

export type EmailCategory = "marketing" | "vulnerability_news";

export interface EmailPreference {
  category: EmailCategory;
  subscribed: boolean;
  /** How it was last changed: link, header (one-click), settings or support; absent when never changed. */
  source?: string;
  changed_at?: string;
  label: string;
  description: string;
}

export interface EmailPreferences {
  categories: EmailPreference[];
  /** Email that cannot be turned off here, and why. */
  locked: { label: string; description: string }[];
  /** From a link in an email: "unsubscribe" (turns categories off only) or "preferences" (both ways). Both list every category. */
  kind?: "unsubscribe" | "preferences";
  /** From a link: the address, partly hidden. */
  email?: string;
  /** From an unsubscribe link: the category of the email it came from. */
  category?: EmailCategory;
}

export type EmailPreferencesChange = Partial<Record<EmailCategory, boolean>>;

export interface User {
  id: number;
  email: string;
  name: string;
  /** Organisation-wide role; empty with access through projects only. */
  role: UserRole | "";
  disabled: boolean;
  created_at: string;
  last_login_at: string | null;
  teams: string[] | null;
  /** Operates the installation: manages workspaces. */
  instance_admin: boolean;
  /** "organisation": a role on everything; "projects": access through projects only (role is then empty). */
  access?: Access;
  /** The account has a second factor. */
  mfa_enabled?: boolean;
  /** The account's second factors. */
  mfa_methods?: MfaMethod[];
  /** Contact information on the membership in this workspace; may be empty. */
  phone?: string;
  /** Their own grants in this workspace (not their teams'). */
  project_grants?: number;
  asset_grants?: number;
  /** Their teams that can see something: access through team membership. */
  access_teams?: string[] | null;
}

/** A second factor: a passkey or security key, an authenticator app, or email codes (the fallback). */
export type MfaMethod = "passkey" | "totp" | "email";
/** What the second step of a sign-in can take. */
export type MfaSignInMethod = MfaMethod | "recovery_code";

/** How a member reaches a workspace's data. */
export type Access = "organisation" | "projects";

/** One workspace the signed-in user belongs to, with their role there. */
export interface Membership {
  workspace_id: number;
  name: string;
  slug: string;
  /** Empty with access through projects only. */
  role: UserRole | "";
  access?: Access;
}

/** A named group of assets. One asset can be in several projects. */
/** A CI trust: a CI provider's ID tokens for a repository are exchanged for a 15-minute collector token. */
export interface CITrust {
  id: number;
  name: string;
  provider: "github" | "gitlab";
  issuer: string;
  /** owner/name, or owner/* when owner_wildcard. */
  repository: string;
  owner_wildcard: boolean;
  ref: string;
  environment: string;
  workflow_ref: string;
  project_id: number | null;
  owner_id: string;
  created_by_name: string;
  created_at: string;
  last_used_at: string | null;
}

export interface CITrustList {
  items: CITrust[];
  /** The aud tokens must carry; empty when the server has no public URL. */
  audience: string;
  server: string;
}

export interface Project {
  id: number;
  name: string;
  description: string;
  created_at: string;
  archived_at: string | null;
  asset_count: number;
  /** Your role in it, when you have access through projects only. */
  role?: UserRole;
  /** Over the plan's project limit: its assets collect nothing new. */
  read_only?: boolean;
}

export interface ProjectRef {
  id: number;
  name: string;
}

/** A role for a person or a team, on a project or on one asset. */
export interface Grant {
  id: number;
  project_id: number | null;
  project_name?: string;
  asset_id: number | null;
  asset_name?: string;
  user_id: number | null;
  user_email?: string;
  user_name?: string;
  team_id: number | null;
  team_name?: string;
  role: UserRole;
  created_at: string;
}

/** Related assets Stackurity proposes to put together. Nothing changes until someone accepts. */
export interface ProjectSuggestion {
  key: string;
  /** Add the assets to this project; absent: create a new project. */
  project_id?: number;
  project_name?: string;
  suggested_name?: string;
  assets: { id: number; name: string; kind: string }[];
  reason: string;
}

export interface Workspace {
  id: number;
  name: string;
  slug: string;
  created_at: string;
  disabled_at: string | null;
  member_count: number;
  asset_count: number;
  plan: "inherit" | Edition;
  /** Assets the monitored-asset limit applies to (every kind but Kubernetes workloads). */
  monitored: number;
  /** Null: no limit. */
  asset_limit: number | null;
  /** Active (not archived) projects. */
  projects: number;
  /** Null: no limit. */
  project_limit: number | null;
  read_only_at: string | null;
  read_only_reason: string;
  report_mode: ReportMode;
}

/** PATCH /admin/workspaces/{id}. */
export interface WorkspaceUpdate {
  name?: string;
  disabled?: boolean;
  plan?: "inherit" | Edition;
  /** -1 removes the limit. */
  asset_limit?: number;
  /** -1 removes the limit. */
  project_limit?: number;
  read_only?: boolean;
  read_only_reason?: string;
  report_mode?: ReportMode;
}

export type ReportMode = "full" | "trial";

/** Why and since when an organisation is read-only. */
export interface ReadOnlyState {
  since: string;
  reason: string;
}

/** Present on a report shortened in trial mode (docs/asset-limits.md). */
export interface ReportTrial {
  watermark: string;
  rows_per_list: number;
  /** Rows left out, per list. */
  omitted: Record<string, number>;
  notes: string[];
}

/** A new asset refused because the organisation was at its limit. */
export interface RefusedAsset {
  kind: string;
  name: string;
  source: string;
  attempts: number;
  first_refused_at: string;
  last_refused_at: string;
  /** Why the plan does not include it (its kind, or that repository); empty for a refusal at the asset limit. */
  reason?: string;
}

/** GET /usage: monitored assets against the organisation's limit (docs/asset-limits.md). */
export interface AssetUsage {
  monitored: number;
  /** Null: no limit. */
  limit: number | null;
  at_limit: boolean;
  by_kind: Record<string, number>;
  /** Monitored assets that stopped reporting; they count until deleted. */
  stale: number;
  /** Kubernetes workloads, which are not counted. */
  workloads: number;
  /** Assets the plan leaves out (the Open Source plan): kept, but not collected, checked, alerted on or counted. */
  plan_excluded?: number;
  plan_excluded_by_kind?: Record<string, number>;
  refused: RefusedAsset[];
  refused_recently: number;
  /** Active (not archived) projects against the project limit. */
  projects: number;
  /** Null: no limit. */
  project_limit: number | null;
  projects_at_limit: boolean;
  read_only: ReadOnlyState | null;
  report_mode: ReportMode;
  /** The plan's limits and their use; null when there are none (self-hosted). */
  plan: PlanUsage | null;
}

/** Kinds of rule a plan can limit (docs/asset-limits.md, "Plan limits"). */
export type PlanRuleKind = "alert_rules" | "channels" | "owner_rules" | "ci_trusts" | "vex_sources" | "api_tokens" | "teams";

export interface LimitUsage {
  used: number;
  /** Null: no limit. */
  limit: number | null;
}

/** GET /usage `plan`: the plan limits and how much of each is used. */
export interface PlanUsage {
  plan: string;
  /** The plan a refusal says to upgrade to. */
  next_plan: string;
  rules: Record<PlanRuleKind, LimitUsage>;
  /** Members plus pending invitations. */
  members: LimitUsage;
  /** Null: every kind of channel. */
  allowed_channel_kinds: string[] | null;
  /** Projects over the project limit: their assets collect nothing new. */
  read_only_projects: number[];
  /** SBOM imports this calendar month (UTC). */
  sbom_imports: LimitUsage;
  /** Website checks this calendar month (UTC). */
  site_checks?: LimitUsage;
  /** Whether API tokens may run website checks. */
  site_check_api?: boolean;
  /** Seconds between two Check agains on one asset; 0: any time. */
  check_again_cooldown_seconds: number;
  /** The organisation's API requests an hour; 0: no cap. */
  api_requests_per_hour: number;
  /** Days of resolved issues and past software shown; 0: all. */
  history_days: number;
  /** Paused after this many days without a sign-in; 0: never. */
  inactive_pause_days: number;
  /** The kinds of asset the plan monitors; null (or absent): every kind. Without "host", servers cannot be enrolled. */
  allowed_asset_kinds?: string[] | null;
  /** The GitHub repositories it monitors, as "owner/name#<id>"; null (or absent): any. */
  allowed_repositories?: string[] | null;
  /** Whether the evidence report and pack are included (absent: yes). */
  evidence_pack?: boolean;
}

/**
 * A paid plan of a hosted edition: a bundle of projects and monitored
 * assets for a period, in one currency. Prices are in the currency's
 * smallest unit and exclude tax.
 */
export interface BillingPlan {
  id: string;
  /** The bundle (starter, team, business) this plan prices for one period and currency. */
  tier: string;
  name: string;
  description: string;
  currency: string;
  price: number;
  period: "monthly" | "yearly";
  edition: string;
  max_projects: number;
  included_assets: number;
  /** Price of each asset beyond the included ones, per period; null when the plan has none. */
  extra_asset_price: number | null;
  max_extra_assets: number;
  /** Tax added to the price (for example 18 and "GST"); 0 when none. */
  tax_percent: number;
  tax_label: string;
}

export type BillingStatus =
  | "trial"
  | "trial_ended"
  | "awaiting_payment"
  | "active"
  | "past_due"
  | "halted"
  | "cancelling"
  | "cancelled"
  /** On the hosted Free plan (its limits instead of read-only). */
  | "free"
  /** On the Open Source plan (public repositories, Team features). */
  | "oss";

/** GET /billing (admins, hosted edition). */
export interface Billing {
  test_mode: boolean;
  region: string;
  region_label: string;
  status: BillingStatus;
  trial_ends_at: string | null;
  /** Set while read-only; with deletion_at, when the data is deleted if nothing changes. */
  read_only_since: string | null;
  deletion_at: string | null;
  plan: BillingPlan | null;
  extra_assets: number | null;
  asset_limit: number | null;
  monitored: number;
  project_limit: number | null;
  projects: number;
  current_period_end: string | null;
  /** Amount with tax. */
  next_charge: { at: string; amount: number; currency: string } | null;
  grace_until: string | null;
  payment_url: string | null;
  scheduled_change: { plan: BillingPlan | null; extra_assets: number; at: string | null } | null;
  /** An upgrade that applies now and is billed from the next invoice (the provider changes the plan at the period's end). */
  upgrade: { from_plan: BillingPlan | null; charge: { at: string; amount: number; currency: string }; message: string } | null;
  notice: string;
  /** Asked once, at the first subscription; it decides the currency. */
  billing_country: string | null;
  currency: string | null;
  /** Currency for a billing country, and for every other country. */
  country_currency: Record<string, string>;
  default_currency: string;
  /** Who the tax invoices are made out to; null before the first subscription. */
  billing_details: BillingDetails | null;
  /** What an admin must add before the next tax invoice: "state", "vat", or "". */
  details_needed: string;
  /** EU member states: business customers only, with a VAT number. */
  vat_countries: string[];
  /** Indian states and union territories by GST state code. */
  indian_states: Record<string, string>;
  plans: BillingPlan[];
  /** False while paid plans cannot be bought yet: the plans are shown with contact_url instead. */
  billing_enabled: boolean;
  /** Where to ask about Enterprise, and about paid plans while billing is off (a mailto: or https: link). */
  contact_url: string;
}

export interface Invoice {
  id: string;
  number: string;
  status: string;
  amount: number;
  amount_paid: number;
  currency: string;
  issued_at: string | null;
  paid_at: string | null;
  period_start: string | null;
  period_end: string | null;
  url: string;
  /** Stackurity Cloud's own tax invoice for a paid invoice, with its download link. */
  tax_invoice: { number: string; url: string } | null;
}

/** Who the tax invoices are made out to (Stackurity Cloud). */
export interface BillingDetails {
  legal_name: string;
  address: string;
  /** GST state code of an Indian address ("29"). */
  state: string;
  /** GSTIN in India, VAT number in the EU. */
  tax_id: string;
  /** How the tax number was checked: "format" or "vies". */
  tax_id_check?: string;
}

export interface PackManifest {
  id: string;
  version: string;
  name: string;
  publisher: string;
  license: string;
  description: string;
  files: string[];
  purl_types: string[];
  known_limitations?: string[];
}

export interface InstalledPack {
  id: string;
  version: string;
  name: string;
  publisher: string;
  trust: "official" | "verified" | "unsigned";
  sha256: string;
  enabled: boolean;
  files: string[];
  purl_types: string[];
}

/** An official pack that would read files reported as unsupported. */
export interface PackSuggestion {
  id: string;
  name: string;
  description: string;
  files: number;
}

export interface PackList {
  installed: InstalledPack[];
  suggestions: PackSuggestion[];
}

export interface AdminPacks extends PackList {
  catalog: { manifest: PackManifest; sha256: string; installed_version: string }[];
}

/** A stored secret; its value is never returned. */
export interface SecretInfo {
  name: string;
  created_at: string;
  updated_at: string;
}

export interface Token {
  id: number;
  name: string;
  prefix: string;
  user_id: number | null;
  role: Role;
  created_at: string;
  expires_at: string | null;
  last_used_at: string | null;
  revoked_at: string | null;
  user_email?: string;
  /** Assets this collector token creates are added to this project. */
  project_id?: number | null;
}

export interface Me {
  user: User | null;
  /** Organisation-wide role; empty with access through projects only. */
  role: Role | "";
  /** "projects": you see only the projects (and assets) you were given. */
  access?: Access;
  /** Your highest role from project and asset grants. */
  project_role?: UserRole | "";
  /** Projects you can choose in the switcher. */
  projects?: Project[];
  /** The project you chose last (0: all projects). */
  default_project_id?: number;
  token: Token | null;
  /** The workspace this session or token works in; null when the user belongs to none. */
  workspace: {
    id: number;
    name: string;
    slug: string;
    /** Set while the organisation is read-only: nothing new is collected or sent. */
    read_only?: ReadOnlyState | null;
    /** "trial": reports and exports are shortened and watermarked. */
    report_mode?: ReportMode;
  } | null;
  /** Workspaces the signed-in user can switch to (sessions only). */
  workspaces: Membership[];
  /** Edition in effect for this workspace, and the paid features it includes. */
  edition: Edition;
  features: Feature[];
  /** Whether Send feedback is on (STACKURITY_FEEDBACK_URL) for this signed-in user. */
  feedback_enabled?: boolean;
  /** This server runs the feedback queue and the caller is an instance administrator (Admin → Feedback). */
  feedback_queue?: boolean;
  /** The organisation requires a second factor this account does not have: only setting one up is possible. */
  mfa_enrolment_required?: boolean;
  /** The organisation requires a second factor this session was not signed in with: only confirming with it is possible. */
  mfa_step_up_required?: boolean;
  /** The methods that count in this organisation, when one of the two above is set. */
  mfa_accepted?: MfaMethod[] | null;
  /** A recovery code lets this session go on (false where only a passkey counts for an admin who has one). */
  mfa_recovery_accepted?: boolean;
  /** An administrator set a temporary password: only changing it is possible. */
  password_change_required?: boolean;
  /** Set when the session's workspace requires its own single sign-on, which this session did not use; workspace is then null. */
  sso_required?: SSORequired;
  /** Whether this self-hosted server has its key (absent on Stackurity Cloud). */
  license_key?: LicenseKeyStatus;
  /** People join by invitation only (Stackurity Cloud): Add user is refused, Invite is offered. */
  invite_only?: boolean;
  /** Just signed in with a password and no passkey yet: offer to add one (no password needed for a few minutes). */
  passkey_offer?: boolean;
}

export interface SSORequired {
  workspace_id: number;
  workspace_name: string;
  login_url: string;
}

/** An organisation's own single sign-on (Stackurity Cloud). */
export interface OrgSSOConfig {
  key: string;
  label: string;
  idp_metadata_url: string;
  idp_entity_id: string;
  email_attribute: string;
  name_attribute: string;
  groups_attribute: string;
  role_map: Record<string, UserRole>;
  default_role: UserRole | "";
  link_existing: boolean;
  version: number;
  tested_version: number;
  tested_at: string | null;
  test_result: OrgSSOTestResult | null;
  enabled: boolean;
  require_sso: boolean;
  updated_at: string;
}

export interface OrgSSOTestResult {
  passed: boolean;
  reason?: string;
  idp_entity_id: string;
  subject: string;
  email: string;
  name: string;
  groups: string[];
  role: UserRole | "";
  domain_verified: boolean;
  at: string;
}

export interface OrgSSODomain {
  id: number;
  domain: string;
  verified_at: string | null;
  checked_at: string | null;
  created_at: string;
  record_name: string;
  record_value: string;
}

export interface OrgSSO {
  available: boolean;
  plan_message?: string;
  config: OrgSSOConfig | null;
  service_provider?: { entity_id: string; acs_url: string; metadata_url: string; login_url: string };
  domains: OrgSSODomain[];
  owner_id: number;
  /** What switching requiring on just revoked (existing_tokens "revoke" only). */
  revoked?: { api_tokens: number; assistant_connections: number; slack_links: number };
}

export interface OrgSSOChange {
  label: string;
  idp_metadata_url: string;
  idp_metadata: string;
  email_attribute: string;
  name_attribute: string;
  groups_attribute: string;
  role_map: Record<string, UserRole>;
  default_role: UserRole | "";
  link_existing: boolean;
}

export type Edition = "community" | "pro" | "enterprise";
/**
 * gate_enforce: policy gates in enforce mode fail builds and deploys. Paid
 * (docs/design/policy-gates.md, section 7); a server without it reports
 * enforce-mode violations as warnings.
 * gate_deploy: deploy checks (stackurity policy check) can fail a deploy.
 * Without it they report violations and pass (deploy_requires_plan).
 */
export type Feature =
  | "remediation"
  | "teams"
  | "evidence_report"
  | "sso"
  | "enterprise_packs"
  | "phishing_resistant_mfa"
  | "fix_loop"
  | "reachability"
  | "compliance_addon"
  | "gate_enforce"
  | "gate_deploy";

export interface LicenseInfo {
  status: {
    state: "none" | "active" | "grace" | "expired";
    edition: Edition;
    grace_ends?: string;
    features: Feature[];
    license?: { id: string; customer: string; name?: string; email?: string; edition: Edition; max_assets: number; issued_at: string; expires_at: string };
  };
  active_assets: number;
  managed_by_env: boolean;
  /** "Get a free key" works on this server (it has a base URL to come back to, and no paid licence). */
  key_link?: boolean;
}

/** One kind of gap in GET /admin/coverage-gaps: counts and type names only. */
export interface CoverageGap {
  kind: string;
  label: string;
  detail?: string;
  assets: number;
  workspaces: number;
  /** Distinct components (no_vulnerability_source and not_checked only). */
  components?: number;
  /** Who can close the gap. */
  actor?: UncheckedActor;
  /** not_checked only: why the components were not checked. */
  reason?: UncheckedReason;
}

/** GET /admin/coverage-gaps: what Stackurity cannot check, across every workspace. */
export interface CoverageGapReport {
  checked_at: string;
  workspaces: number;
  assets: number;
  overlay_version: string;
  unread_files: CoverageGap[];
  no_vulnerability_source: CoverageGap[];
  no_lifecycle: CoverageGap[];
  /** Components a vulnerability source exists for that were still not checked. */
  not_checked?: CoverageGap[];
  /** Ecosystems workspaces asked to be supported (the Coverage page's "Request support"). */
  support_requests?: SupportRequestTotal[];
}

/** One ecosystem workspaces asked to be supported, counted. */
export interface SupportRequestTotal {
  ecosystem: string;
  label: string;
  workspaces: number;
  latest: string;
}

/** A segment of the Coverage page's headline (GET /coverage/overview). */
export type CoverageSegment = "checked" | "needs_you" | "not_supported" | "waiting" | "no_advisories";

/** GET /coverage/overview: components split into segments that add up to the total. */
export interface CoverageOverview {
  total: number;
  segments: Record<CoverageSegment, number>;
  ecosystems: EcosystemCoverage[];
}

/** One ecosystem or operating system found on the workspace's assets. */
export interface EcosystemCoverage {
  /** "npm", "deb:ubuntu-24.04", "windows": what a support request names. */
  key: string;
  label: string;
  type: string;
  components: number;
  checked: number;
  not_supported: number;
  status: "checked" | "partly" | "not_supported";
  requested: boolean;
}

/** A group of the Coverage page's asset table, worst first. */
export type AssetCoverageGroup = "failed_collection" | "not_reporting" | "partly_checked" | "awaiting_first_check" | "healthy";

/** One asset in the Coverage page's table (GET /coverage/assets). */
export interface AssetCoverageRow {
  id: number;
  name: string;
  kind: string;
  collection_status: string;
  reporting: Reporting;
  group: AssetCoverageGroup;
  state: string;
  components: number;
  checked: number;
  /** Components not checked, by who acts: user, stackurity, automatic, none. */
  not_checked: Record<"user" | "stackurity" | "automatic" | "none", number>;
  problem_scopes: number;
  last_report: string | null;
}

export interface AssetCoverageList extends List<AssetCoverageRow> {
  groups: Record<AssetCoverageGroup, number>;
}

/** GET /admin/health: whether the installation itself is working. */
/** What a platform problem affects. Items are named only in the viewer's active workspace. */
export interface HealthScope {
  summary: string;
  count?: number;
  workspaces?: number;
  items?: { name: string; detail?: string; last_success?: string | null; last_error?: string; link?: string }[];
  /** Affected objects not listed: in other workspaces, or beyond the first ten. */
  hidden?: number;
}

export interface HealthProblem {
  severity: "critical" | "warning";
  kind: "feed" | "task" | "jobs" | "intelligence" | "platform" | "integration" | "notification" | "notifications" | "collector" | "coverage" | "schema" | "config";
  key: string;
  title: string;
  detail?: string;
  /** When it last worked; null when it never did or it does not apply. */
  last_success?: string | null;
  last_error?: string;
  scope?: HealthScope;
  next_step?: string;
  /** Documentation section, a repository path such as docs/install.md#health. */
  docs?: string;
}

export interface PlatformHealth {
  status: "ok" | "warning" | "critical";
  checked_at: string;
  problems: HealthProblem[];
  tasks: {
    name: string;
    every_seconds: number;
    last_started_at: string | null;
    last_success_at: string | null;
    last_error: string;
    consecutive_failures: number;
    running: boolean;
  }[];
  jobs: { kind: string; state: "queued" | "scheduled" | "running" | "failed"; count: number }[];
  oldest_queued_seconds: number;
  recent_failures: { id: number; kind: string; workspace_id: number | null; attempts: number; last_error: string; failed_at: string }[];
  /** Notification deliveries by channel kind and state; failed means in the last 24 hours. */
  deliveries: { kind: string; state: "pending" | "retrying" | "held" | "failed"; count: number }[];
  oldest_due_delivery_seconds: number;
  failing_channels: { kind: string; count: number }[];
}

/** One published, stable release newer than the running one. */
export interface UpdateRelease {
  version: string;
  tag: string;
  name: string;
  url: string;
  published_at: string;
  /** Release notes, Markdown (cut at about 16 KB). */
  notes: string;
  notes_truncated?: boolean;
  /** The notes have a "Security" section. */
  security: boolean;
}

/** GET /updates (instance admins): is a newer release available? */
export interface UpdateStatus {
  /** False when the operator set STACKURITY_UPDATE_CHECK=off. */
  enabled: boolean;
  current: string;
  /** False for development builds, which never show an update. */
  comparable: boolean;
  latest: string;
  latest_url?: string;
  latest_published_at?: string;
  update_available: boolean;
  security: boolean;
  checked_at?: string;
  releases: UpdateRelease[];
}

export interface Asset {
  id: number;
  kind: string;
  name: string;
  environment: string;
  owner_team_id: number | null;
  owner_team: string;
  provider: string;
  region: string;
  criticality: string;
  internet_exposed: boolean | null;
  /** Exposure risk scoring uses: internet_exposed when set by hand, else what a
   * collector observed (a Kubernetes workload, or the workloads running an image). */
  exposed: boolean | null;
  tags: string[];
  attributes: Record<string, string> | null;
  first_seen: string;
  last_seen: string;
  collection_status: string;
  component_count: number;
  /** When the asset's agent last asked whether to report now (0.7 agents); null for older agents. */
  agent_polled_at?: string | null;
  /** Active projects the asset is in (that you can see). */
  projects?: ProjectRef[];
  /** How the asset reports and what is expected of it (0.13.10). */
  reporting?: Reporting;
}

/** How an asset reports: the agent, a scan (CLI or CI), an integration or a manual upload. */
export interface Reporting {
  source: "" | "agent" | "scan" | "integration" | "manual";
  /** auto (learned from its history), daily, weekly or one_off. */
  override: "auto" | "daily" | "weekly" | "one_off";
  /** agent, scheduled, one_off (scanned once), integration or unknown. */
  mode: "agent" | "scheduled" | "one_off" | "integration" | "unknown";
  runs: number;
  /** The usual gap between its reports, in seconds. */
  usual_seconds: number | null;
  /** How long after its last report it is overdue; null when nothing is expected. */
  due_after_seconds: number | null;
  /** For a one-off asset: the date its results are from. */
  as_of?: string;
}

/** Assets scanned once, per kind. */
export interface OneOffGroup {
  kind: string;
  count: number;
  oldest: string;
  newest: string;
}

export interface Identifier {
  scheme: string;
  value: string;
  first_seen?: string;
}

export interface AssetDetail {
  asset: Asset;
  identifiers: Identifier[] | null;
}

export interface AssetUpdate {
  name?: string;
  environment?: string;
  owner_team_id?: number | null; // null or 0 clears
  criticality?: string;
  internet_exposed?: boolean | null; // null resets to unknown
  tags?: string[];
  provider?: string;
  region?: string;
  /** How often the asset is expected to report: auto (learned), daily, weekly or one_off. */
  report_override?: "auto" | "daily" | "weekly" | "one_off";
}

export interface InventoryRow {
  id: number;
  asset_id: number;
  asset_name: string;
  asset_kind: string;
  component_id: number;
  type: string;
  namespace: string;
  name: string;
  purl: string;
  version: string;
  location: string;
  collector_id: string;
  direct: boolean | null;
  scope: string;
  confidence: string;
  evidence: Record<string, string> | null;
  first_seen: string;
  last_seen: string;
  collection_id: number;
  removed_at: string | null;
  latest_stable?: string;
  /** ahead: the installed version is newer than the latest stable release (a pre-release or development build). */
  update_type?: "patch" | "minor" | "major" | "ahead" | "";
  /** Why a WordPress plugin or theme has no latest release: not from wordpress.org, not found or closed there. */
  release_note?: string;
  open_findings?: number;
  /** Whether vulnerability intelligence covered this row (docs/compatibility.md, "Coverage states"). */
  coverage?: RowCoverage;
  coverage_reason?: string;
  coverage_feed?: string;
  evaluated_at?: string | null;
  /** Upstream end of life on a distribution package (docs/compatibility.md, "Lifecycle of distribution packages"). */
  lifecycle_note?: LifecycleNote | null;
  /** Why the row was not checked and who acts (docs/api.md, "Unchecked components"). */
  unchecked_reason?: UncheckedReason;
  unchecked_actor?: UncheckedActor;
  /** Unreadable version only: the cause, what to do and the docs. */
  unchecked_cause?: string;
  unchecked_fix?: string;
  unchecked_docs?: string;
}

/** GET /dashboard/trend: the SLA split and the 30-day trend. */
export interface DashboardTrend {
  checked_at: string;
  end_of_today: string;
  /** excepted: open but snoozed or accepted, so outside the SLA (missing from older servers). */
  sla: { on_time: number; due_today: number; overdue: number; excepted?: number };
  open: { day: string; open: number }[];
  /** Per week, oldest first; opened is missing from older servers. */
  fixed: { start: string; end: string; fixed: number; opened?: number }[];
}

/** One connection, API token or stored secret on the Dashboard's credentials block. */
export interface CredentialItem {
  kind: "integration" | "channel" | "aws" | "token" | "secret";
  id?: number;
  name: string;
  detail: string;
  at?: string;
}

export interface CredentialGroup {
  total: number;
  items: CredentialItem[];
}

/** GET /credentials/health (admin). */
export interface CredentialHealth {
  failing: CredentialGroup;
  expiring: CredentialGroup;
  unused: CredentialGroup;
  old: CredentialGroup;
  expiring_days: number;
  unused_days: number;
  old_days: number;
}

export type UncheckedReason = "unreadable_version" | "other" | "unreadable_files" | "unsupported" | "waiting_for_data" | "no_advisories";
export type UncheckedActor = "user" | "stackurity" | "automatic" | "none";

/** One subject of an unchecked reason: an ecosystem, a vulnerability source, a release or a cause. */
export interface UncheckedItem {
  key: string;
  label: string;
  fix?: string;
  docs?: string;
  components: number;
  assets: number;
  overdue?: boolean;
}

export interface UncheckedGroup {
  reason: UncheckedReason;
  actor: UncheckedActor;
  components: number;
  assets: number;
  overdue?: boolean;
  items: UncheckedItem[];
}

/** GET /coverage/unchecked: components not checked, grouped by who acts. */
export interface Unchecked {
  need_you: number;
  /** need_you split: components (unreadable version or another reason) and applications (unreadable files). */
  need_you_components?: number;
  need_you_applications?: number;
  not_supported: number;
  waiting: number;
  no_advisories: number;
  overdue: boolean;
  groups: UncheckedGroup[];
}

export interface LifecycleNote {
  /** distribution_supported (no finding), distribution_ended, third_party_build or follows_upstream. */
  status?: "distribution_supported" | "distribution_ended" | "third_party_build" | "follows_upstream";
  text?: string;
  product?: string;
  cycle?: string;
  subject?: string;
  upstream_eol?: string;
  distribution?: string;
  distribution_eol?: string;
}

export type RowCoverage = "evaluated" | "stale_intelligence" | "not_evaluated" | "unsupported" | "awaiting";

/** How far an asset's findings can be trusted (GET /assets/{id}/coverage-summary). */
export interface CoverageSummary {
  asset_id: number;
  state: string;
  label: string;
  states: { state: string; label: string; detail: string }[];
  components: {
    total: number;
    evaluated: number;
    stale_intelligence: number;
    not_evaluated: number;
    unsupported: number;
    awaiting: number;
  };
  collection: {
    status: string;
    last_seen: string;
    last_collection: string | null;
    failed_scopes: number;
    partial_scopes: number;
    unsupported_scopes: number;
  };
  last_evaluated: string | null;
  gap_reasons: { reason: string; coverage: string; components: number }[];
  stale_feeds: string[];
}

export interface CoverageRow {
  asset_id: number;
  asset_name: string;
  collector_id: string;
  scope: string;
  status: string;
  reason: string;
  tool_version: string;
  last_attempt: string;
  last_success: string | null;
}

export interface Collection {
  id: number;
  asset_id: number;
  collector_id: string;
  collector_version: string;
  method: string;
  observed_at: string;
  received_at: string;
  complete: boolean;
  observation_count: number;
}

export interface Relation {
  from_asset: number;
  from_name: string;
  to_asset: number;
  to_name: string;
  kind: string;
  source: string;
  created_at: string;
}

/** GET /assets/{id}/link-suggestions: an application probably built from a repository. */
export interface LinkSuggestion {
  application: { id: number; name: string };
  repository: { id: number; name: string };
  /** 0 to 1; the server returns only pairs at 0.45 or more. */
  score: number;
  /** The package name both give themselves ("npm:shop"), if any. */
  same_package_name?: string;
  /** Share of direct dependencies that match; 0 when too few match to count. */
  dependency_match_percent: number;
  dependencies_matched: number;
  dependencies_compared: number;
  similar_name: boolean;
}

export const DRIFT_STATUSES = ["behind", "only_there", "differs", "ahead", "only_here"] as const;
export type DriftStatus = (typeof DRIFT_STATUSES)[number];

export interface DriftItem {
  component_id: number;
  name: string;
  type: string;
  /** Versions on the asset itself. */
  versions: string[] | null;
  /** Versions on the compared (reference) asset. */
  reference: string[] | null;
  status: DriftStatus | string;
}

export interface Drift {
  asset_id: number;
  reference_id: number;
  items: DriftItem[] | null;
  counts: Record<string, number> | null;
  truncated: boolean;
}

export interface DriftResponse {
  drift: Drift;
  reference: Asset;
}

// --- Stage 7: an asset's stack (GET /assets/{id}/stack)

export const STACK_ROLES = ["self", "host", "cluster", "source", "image", "dependency", "workload", "deployment"] as const;
export type StackRole = (typeof STACK_ROLES)[number];

/** Layers in the order the API returns them: most exposed first. */
export const STACK_LAYERS = ["web_server", "cms", "os", "runtime", "data_store", "libraries", "declared", "managed_service", "platform", "other"] as const;
export type StackLayerName = (typeof STACK_LAYERS)[number];

export interface StackMember {
  asset_id: number;
  name: string;
  kind: string;
  environment: string;
  internet_exposed: boolean | null;
  criticality: string;
  collection_status: string;
  role: StackRole | string;
  /** Relation kind that brought this member in ("" for the asset itself). */
  via: string;
  /** The member it was reached from (0 for the asset itself). */
  from: number;
  open: number;
}

export interface StackLayer {
  layer: StackLayerName | string;
  open: number;
  by_severity: Record<string, number> | null;
  known_exploited: number;
  overdue: number;
}

export type StackFinding = Finding & { layer: StackLayerName | string };

export interface Stack {
  root: number;
  members: StackMember[] | null;
  /** Only non-empty layers, most exposed first. */
  layers: StackLayer[] | null;
  findings: StackFinding[] | null;
  /** True when only the first 5,000 findings were returned. */
  truncated: boolean;
}

export interface Component {
  id: number;
  purl_key: string;
  type: string;
  namespace: string;
  name: string;
  asset_count: number;
  versions: string[] | null;
  created_at: string;
}

export interface Overview {
  /** Assets scanned once, per kind (0.13.10). */
  one_off?: OneOffGroup[];
  /** Stale assets per kind: servers whose agent stopped, scans past their schedule. */
  not_reporting?: Record<string, number>;
  assets: Record<string, number>;
  asset_status: Record<string, number>;
  components: number;
  inventory_rows: number;
  ecosystems: Record<string, number>;
  coverage_status: Record<string, number>;
  identity_conflicts: number;
  last_collection: string | null;
  confidence: Record<string, number>;
  /** Linux hosts running older code than is installed (reboot pending). */
  reboot_required?: number;
  /** Assets by coverage state (healthy, stale_intelligence, failed_collection, ...). */
  asset_coverage?: Record<string, number>;
  /** Components by row coverage (evaluated, not_evaluated, unsupported, ...). */
  component_coverage?: Record<string, number>;
}

export interface Team {
  id: number;
  name: string;
  email: string;
  created_at: string;
  members: number[] | null;
  /** Assets whose owner team this is: alerts route to it; it gives no access. */
  asset_count: number;
  /** What its members see through it ("Can see"). */
  access?: InvitationGrant[];
}

export interface ConflictAsset {
  id: number;
  name: string;
  kind: string;
  last_seen: string;
  component_count: number;
}

export interface Conflict {
  id: number;
  asset_ids: number[];
  identifiers: Identifier[] | null;
  detected_at: string;
  assets?: ConflictAsset[] | null;
}

export interface Facets {
  environments: string[] | null;
  asset_kinds: string[] | null;
  component_types: string[] | null;
}

/** Response of endpoints that enqueue background work. */
export interface Queued {
  job_id: number;
  queued: boolean;
}

export interface AuditEvent {
  id: number;
  at: string;
  actor_type: string;
  actor_id: number | null;
  actor_name: string;
  action: string;
  object_type: string;
  object_id: string;
  detail: unknown;
  remote_addr: string;
}

export interface Job {
  id: number;
  kind: string;
  payload: unknown;
  attempts: number;
  max_attempts: number;
  run_at: string;
  last_error: string;
  done_at: string | null;
  failed_at: string | null;
  created_at: string;
}

export interface GitRepoConfig {
  url: string;
  ref?: string;
  environment?: string;
  username?: string;
}

export interface ContainerImageConfig {
  image: string;
  environment?: string;
  platform?: string;
  username?: string;
}

export interface PluginIntegrationConfig {
  plugin: string;
  config?: Record<string, unknown>;
}

export type RegistryProvider = "ghcr" | "dockerhub" | "ecr" | "oci";

/** A connected container registry (kind container_registry). */
export interface ContainerRegistryConfig {
  provider: RegistryProvider;
  namespace?: string;
  url?: string;
  auth_host?: string;
  username?: string;
  region?: string;
  account_id?: string;
  role_arn?: string;
  external_id?: string;
  aws_integration_id?: number;
  repositories?: string[];
  include?: string[];
  exclude?: string[];
  recent_tags?: number;
  tag_patterns?: string[];
  platform?: string;
  environment?: string;
  image_scans?: number;
}

/** POST /integrations/registry/discover */
export interface RegistryDiscovery {
  registry: string;
  complete: boolean;
  repositories: { name: string; included: boolean }[];
}

/** GET /integrations/{id}/images */
export interface RegistryImage {
  id: number;
  repository: string;
  digest: string;
  image_ref: string;
  tags: string[];
  pushed_at: string | null;
  asset_id: number | null;
  tracked: boolean;
  first_seen: string;
  last_seen: string;
  removed_at: string | null;
}

export const INTEGRATION_KINDS = ["git_repository", "container_image", "container_registry", "plugin"] as const;
export type IntegrationKind = (typeof INTEGRATION_KINDS)[number];

/** Union of the per-kind config objects; check `kind` before reading. */
/** A project of a connected GitLab group (kind gitlab); set by Connect GitLab, never edited. */
export interface GitLabIntegrationConfig {
  connection_id: number;
  group_id: number;
  project_id: number;
  path_with_namespace: string;
}

/** A repository granted to the GitHub App (kind github_app); set by the app, never edited. */
export interface GitHubAppIntegrationConfig {
  installation_id: number;
  repository_id: number;
  full_name: string;
}

export type IntegrationConfig = Partial<GitRepoConfig> &
  Partial<ContainerImageConfig> &
  Partial<PluginIntegrationConfig> &
  Partial<GitHubAppIntegrationConfig> &
  Partial<Omit<ContainerRegistryConfig, "platform" | "environment" | "username">> & Partial<GitLabIntegrationConfig>;

export interface Integration {
  id: number;
  kind: IntegrationKind | string;
  name: string;
  config: IntegrationConfig;
  secret_ref: string;
  schedule_minutes: number;
  enabled: boolean;
  asset_id: number | null;
  last_attempt: string | null;
  last_success: string | null;
  last_error: string;
  created_at: string;
  /** The organisation's plan leaves out what it collects (the Open Source plan): it does not run until the plan includes it. */
  plan_paused?: boolean;
}

// --- Stage 2: vulnerability, version and lifecycle intelligence

export const SEVERITIES = ["critical", "high", "medium", "low", "none", "unknown"] as const;
export const VERIFICATIONS = ["confirmed", "needs_validation", "stale"] as const;

/** Labels for the evidence states reports count (store.evidenceState). */
export const EVIDENCE_STATE_LABEL: Record<string, string> = {
  confirmed: "confirmed",
  needs_validation: "needs validation (version not confirmed)",
  stale: "stale (asset stopped reporting)",
  stale_intelligence: "confirmed, stale advisory data",
  unknown: "unknown",
  rejected: "rejected",
};

export interface FindingEvidence {
  matched_ranges?: string[];
  osv_ecosystems?: string[];
  osv_package?: string;
  target_ecosystem?: string;
  installed?: string;
  comparator?: string;
  feed?: string;
  feed_last_success?: string;
  feed_stale?: boolean;
  inventory_conf?: string;
  known_exploited?: boolean;
  advisory_level?: string;
  // end_of_life
  product?: string;
  cycle?: string;
  source?: string;
  link?: string;
  eol_date?: string;
  latest_in_cycle?: string;
  // a vulnerability finding for a version behind its release line's latest
  // release (WordPress core): match.rule "behind_latest_release"
  releases_behind?: number;
  latest_date?: string;
  // fix grouping hints
  not_running_kernel?: boolean;
  requires_ubuntu_pro?: boolean;
  requires_subscription?: string;
  // kernels: the installed kernel version this finding covers and its packages
  kernel_release?: string;
  kernel_packages?: string[];
  /** How the match was made (internal/intel matchExplanation). source_version: the source
   * package's version was compared (Debian/Ubuntu binary with a version of its own). */
  match?: { rule?: string; source_version?: string; [k: string]: unknown };
  // end_of_life on a distribution package whose finding stands
  distribution?: LifecycleNote;
  [k: string]: unknown;
}

export interface Finding {
  id: number;
  kind: "vulnerability" | "end_of_life" | string;
  key: string;
  /** The asset was scanned once, on this date: the finding is true as of then. */
  as_of?: string | null;
  inventory_id: number;
  asset_id: number;
  asset_name: string;
  asset_kind: string;
  environment: string;
  component_id: number;
  component_name: string;
  component_type: string;
  version: string;
  location: string;
  direct: boolean | null;
  status: "open" | "resolved" | string;
  verification: string;
  severity: string;
  score: number | null;
  title: string;
  fixed_version: string;
  sources: string[] | null;
  evidence: FindingEvidence | null;
  first_seen: string;
  last_seen: string;
  resolved_at: string | null;
  resolution: string;
  /** Why it closed: remediated, removed, superseded, advisory_withdrawn, advisory_changed, not_evaluated, other; "" while open. */
  resolution_kind?: string;
  /** The facts behind the closure: advisories, source, feed, withdrawn_at, package, version, plan_id, successor. */
  resolution_detail?: ResolutionDetail | null;
  known_exploited: boolean;
  // Stage 3: workflow and priority
  state?: FindingState;
  priority?: Priority | "";
  priority_score?: number;
  priority_factors?: PriorityFactor[] | null;
  /** Version of the risk policy that produced the priority; empty until next prioritised. */
  priority_policy_version?: string;
  sos?: boolean;
  sos_rule?: string;
  fix_group?: string;
  assignee_user_id?: number | null;
  assignee_email?: string;
  assignee_team_id?: number | null;
  assignee_team?: string;
  ack_due?: string | null;
  fix_due?: string | null;
  acknowledged_at?: string | null;
  suppressed_until?: string | null;
  state_reason?: string;
  /** What reduces the risk while a finding is suppressed or accepted. */
  mitigation?: string;
  escalation_level?: number;
  incident_id?: number | null;
  overdue?: boolean;
  /** When the issue last came back after it was fixed. */
  regressed_at?: string | null;
  /** Snoozed or ignored until a free fixed version exists. */
  until_fix?: boolean;
  /** Why an accepted issue is ignored. */
  ignore_reason?: IgnoreReason | "";
  /** The ignore rule that set the state. */
  exception_id?: number | null;
  /** The state the dashboard shows. */
  display_state?: DisplayState;
  /** Independent second check (1.0): agreed, disagreed, could_not_check, or "" when none. */
  second_check?: string;
  second_check_reason?: string;
  /** FIRST EPSS: probability (0–1) that the CVE is exploited in the next 30 days; null without a score. */
  epss?: number | null;
  /** The CVE's EPSS percentile among all scored CVEs (0–1). */
  epss_percentile?: number | null;
  /** The day the EPSS scores were published. */
  epss_date?: string | null;
  epss_model_version?: string | null;
  /** The CVE the EPSS is for: the highest-scored of the finding's CVEs (its key, or an alias or upstream id of its advisories). */
  epss_cve?: string | null;
  /** The latest imported VEX statement about this component version and vulnerability. */
  vex?: FindingVEX | null;
  /** Whether the package is imported or running on the asset; "unknown" means not assessed. */
  reachability?: ReachabilityStatus;
  reachability_evidence?: string[] | null;
}

export type ReachabilityStatus = "unknown" | "reachable" | "not_imported" | "not_running";

/** The reachability part of "why this priority" (internal/why). */
export interface ReachabilityDetail {
  status: ReachabilityStatus;
  evidence: string[];
  /** The priority is one level lower because of it (paid plans). */
  lowered: boolean;
  /** Not lowered: known exploited on an asset that is or may be internet-facing. */
  kept: boolean;
  text: string;
}

export interface FindingSummary {
  by_severity: Record<string, number> | null;
  by_kind: Record<string, number> | null;
  by_verification: Record<string, number> | null;
  known_exploited: number;
  fix_available: number;
  affected_assets: number;
  evaluation_gaps: number;
  stale_feeds: number;
  by_priority?: Record<string, number> | null;
  by_state?: Record<string, number> | null;
  sos?: number;
  overdue?: number;
  unassigned?: number;
  /** Findings resolved in the last 7 days. */
  resolved_7d?: number;
  /** Open issues that came back after a fix and nobody has started on. */
  regressed?: number;
  /** Open findings the independent second check disagreed with (1.0). */
  second_check_disagreed?: number;
  /** Snoozed or accepted issues waiting for a fix. */
  until_fix?: number;
}

export interface AdvisoryReference {
  type?: string;
  url?: string;
}

export interface Advisory {
  id: string;
  feed: string;
  group_key: string;
  aliases: string[] | null;
  summary: string;
  severity: string;
  score: number | null;
  vector: string;
  severity_source: string;
  published: string | null;
  modified: string;
  withdrawn: string | null;
  references: AdvisoryReference[] | null;
  known_exploited: boolean;
  fetched_at?: string;
}

// --- global search (GET /search), mirrors internal/store/search.go

/** 0: exact id, name or identifier; 1: prefix; 2: substring. */
export type SearchRank = 0 | 1 | 2;

export interface SearchRef {
  id: number;
  name: string;
  version?: string;
}

export interface SearchVuln {
  key: string;
  /** Empty when the advisory exists but nothing in the workspace is affected. */
  kind: "vulnerability" | "end_of_life" | "";
  rank: SearchRank;
  title: string;
  severity: string;
  score: number | null;
  known_exploited: boolean;
  open_findings: number;
  resolved_findings: number;
  affected_assets: number;
  assets: SearchRef[];
  components: string[];
  advisory?: {
    ids: string[];
    aliases: string[];
    summary: string;
    severity: string;
    score: number | null;
    known_exploited: boolean;
    published: string | null;
    withdrawn: string | null;
  };
}

export interface SearchComponent {
  id: number;
  purl_key: string;
  type: string;
  namespace: string;
  name: string;
  rank: SearchRank;
  asset_count: number;
  versions: string[];
  open_findings: number;
  assets: SearchRef[];
  version?: string;
  version_assets: number;
}

export interface SearchAsset {
  id: number;
  kind: string;
  name: string;
  environment: string;
  owner_team: string;
  collection_status: string;
  last_seen: string;
  rank: SearchRank;
  match_scheme: string;
  match_value: string;
  open_findings: number;
}

export interface SearchTeam {
  id: number;
  name: string;
  email: string;
  rank: SearchRank;
  asset_count: number;
  open_findings: number;
}

/** A finding key whose open findings have a title matching the search. */
export interface SearchFinding {
  key: string;
  kind: "vulnerability" | "end_of_life" | string;
  title: string;
  rank: SearchRank;
  severity: string;
  score: number | null;
  open_findings: number;
  affected_assets: number;
  assets: SearchRef[];
}

/** A member of the current workspace; only returned to engineers and above. */
export interface SearchMember {
  id: number;
  name: string;
  email: string;
  role: Role;
  disabled: boolean;
  rank: SearchRank;
  open_assigned: number;
}

export interface SearchResults {
  query: string;
  vulnerabilities: SearchVuln[];
  findings: SearchFinding[];
  assets: SearchAsset[];
  components: SearchComponent[];
  teams: SearchTeam[];
  members: SearchMember[];
  more: Partial<Record<"vulnerabilities" | "findings" | "assets" | "components" | "teams" | "members", boolean>>;
  /** Counts of every match, with `summary=1` (the results page). */
  summary?: SearchSummary;
  /** Groups that ran out of time: empty for that reason, not because nothing matched ("summary": the counts). */
  incomplete?: string[];
}

/** The overview of a search: every match counted, whatever the limit. */
export interface SearchSummary {
  /** Installed packages matching, their distinct installed versions (the version asked for, if any) and the assets with one. */
  components: number;
  versions: number;
  installed_assets: number;
  /** The package name alone, for the Components list's search. */
  component_query: string;
  /** The text the finding counts match, as the Issues list's search does. */
  findings_query: string;
  open_findings: number;
  affected_assets: number;
  critical: number;
  /** Priority P1. */
  urgent: number;
}

export const SEARCH_MIN_LENGTH = 2;
export const SEARCH_MAX_LENGTH = 200;

export interface FindingDetail {
  finding: Finding;
  advisories?: Advisory[] | null;
  /** Advisories sharing the CVE that did not match this component. */
  related_advisories?: Advisory[] | null;
  /** For open findings: the version to upgrade this installed copy to. */
  upgrade?: UpgradeRecommendation | null;
  /** Why it matched (1.0); absent from older servers. */
  why?: FindingWhy | null;
}

/** One thing the independent second check derived differently. */
export interface SecondCheckDifference {
  field: string;
  matcher: string;
  independent: string;
  note?: string;
}

export interface SecondCheck {
  result: "agreed" | "disagreed" | "could_not_check" | string;
  reason: string;
  differences: SecondCheckDifference[];
  independent: Record<string, unknown>;
  checked_at: string;
}

/** Why a finding matched: the stored rule, its evidence and what is missing (internal/why). */
export interface FindingWhy {
  sentence: string;
  type: "package_advisory" | "os_package" | "container_image" | "end_of_life" | string;
  installed: { version: string; compared?: string; from: string; collector: string; confidence: string; observed_at: string | null };
  source: { record?: string; ecosystem?: string; feed: string; refreshed_at: string | null; stale: boolean };
  rule: { kind: string; range?: string; comparator?: string; text: string; ambiguous?: string[] };
  fixed_version?: string;
  evidence_state: string;
  evidence_state_text: string;
  /** Scanned once: the date the finding is true as of, and what that means. */
  as_of?: string;
  as_of_text?: string;
  missing_information: string[];
  second_check: SecondCheck | null;
  second_check_text: string;
  /** The second check disagrees: shown for review; priority and SOS are unchanged. */
  needs_review?: boolean;
  /** FIRST EPSS for the finding's CVE and what it does to the priority; absent without a CVE. */
  epss?: EpssDetail | null;
  /** Whether the package is imported or running, with evidence, and what that does to the priority. */
  reachability?: ReachabilityDetail | null;
}

/** The EPSS part of "why this priority" (internal/why). */
export interface EpssDetail {
  cve: string;
  score: number | null;
  percentile: number | null;
  date?: string;
  model_version?: string;
  threshold: number;
  release_below: number;
  points: number;
  /** The stored priority includes the EPSS factor. */
  counted: boolean;
  text: string;
}

export interface SecondCheckDisagreement {
  id: number;
  finding_id: number | null;
  kind: string;
  key: string;
  purl: string;
  version: string;
  differences: SecondCheckDifference[];
  created_at: string;
}

export interface SecondCheckSummary {
  agreed: number;
  disagreed: number;
  could_not_check: number;
  pending: number;
  logged_30d: number;
  recent: SecondCheckDisagreement[];
}

/** Support status of one release line (endoflife.date). */
export interface UpgradeLine {
  product: string;
  cycle: string;
  status: "supported" | "security_only" | "end_of_life" | string;
  support_until?: string | null;
  eol_date?: string | null;
  latest?: string;
  link?: string;
}

/** GET /findings/{id}/upgrade, /components/{id}/upgrade: built only from stored advisory, release and lifecycle data. */
export interface UpgradeRecommendation {
  purl_type: string;
  installed_version: string;
  minimum_fixed_version?: string;
  recommended_version?: string;
  /** distro_fixed, distro_source_fixed, vendor_upstream_fixed, latest_in_line, minimum_fixed, supported_line or none. */
  basis: string;
  /** distro_source_fixed: a Debian/Ubuntu binary package with a version of its own whose fix is named by its
   * source package's version. minimum_fixed_version is then the source's; recommended_version is empty. */
  source?: { package: string; source_package: string; installed_source_version: string; fixed_source_version?: string } | null;
  change_type?: string;
  requires_major: boolean;
  requires_subscription?: string;
  /** available, none, failed or not_applicable (OS packages). */
  release_data: string;
  release_source?: string;
  release_checked_at?: string | null;
  latest_stable?: string;
  latest_in_line?: string;
  recommended_yanked: boolean;
  minimum_fixed_yanked: boolean;
  yanked_reason?: string;
  installed_yanked: boolean;
  deprecated?: string;
  minimum_fixed_not_in_release_data: boolean;
  lifecycle?: UpgradeLine | null;
  target_lifecycle?: UpgradeLine | null;
  supported_line?: UpgradeLine | null;
  fixes: string[] | null;
  unfixed: string[] | null;
  rationale: string[] | null;
  open_findings: number;
}

export interface VersionUpgrade extends UpgradeRecommendation {
  version: string;
  distro?: string;
  asset_count: number;
}

export interface OutcomeTiming {
  priority: string; // P1..P4 or "all"
  kind: string; // vulnerability, end_of_life or "all"
  resolved: number;
  mean_days: number | null;
  median_days: number | null;
}

export interface OutcomeSLA {
  priority: string;
  fix_days: number;
  resolved: number;
  resolved_within_sla: number;
  /** Fixes with no fix-by date, outside the SLA (missing from older servers). */
  resolved_no_deadline?: number;
  rate: number | null;
  open_active: number;
  open_overdue: number;
}

export interface OutcomeReopen {
  finding_id: number;
  key: string;
  component: string;
  version: string;
  asset_id: number;
  asset_name: string;
  reopened_at: string;
  previous_resolution: string;
}

export interface OutcomeFailure {
  action_id: number;
  plan_id: number;
  asset_id: number;
  asset_name: string;
  package: string;
  from_version: string;
  to_version: string;
  status: string;
  error: string;
  at: string;
}

export interface ResolutionDetail {
  advisories?: string[];
  source?: string;
  feed?: string;
  withdrawn_at?: string;
  package?: string;
  version?: string;
  plan_id?: number;
  successor?: number;
  reason?: string;
  /** Verified closure proof (new closures): the version before, the row after, and the collection that saw it. */
  from_version?: string;
  to_inventory_id?: number;
  collection_id?: number;
  /** How that collection was made: agent, lockfile, repository, scanner, registry, plugin or sbom. */
  method?: string;
  checked_at?: string;
}

/** GET /findings/{id}/closure: the proof behind a closed finding (store.Closure). */
export interface Closure {
  schema_version: number;
  finding_id: number;
  asset_id: number;
  asset_name: string;
  kind: string;
  key: string;
  severity: string;
  priority: string;
  resolution_kind: string;
  verification: "verified_fixed" | "verified_removed" | "disappeared_unverified" | "closed_not_remediation";
  before: { component: string; version: string; inventory_id: number; last_seen_at: string | null };
  after: { version: string; inventory_id: number | null } | null;
  check: { collection_id: number; source: string; observed_at: string; complete: boolean } | null;
  /** Fix loop (paid) only: absent without it. */
  fixed_by?: { type: "remediation_run" | "pull_request" | "agent_report" | "manual" | "unknown"; ref: string; actor: string; approver: string; merged_at: string | null };
  opened_at: string;
  closed_at: string;
  /** Fix loop (paid) only: absent without it. */
  time_to_fix_seconds?: number;
  /** Fix loop (paid) only: absent without it. */
  sla?: { policy_days: number | null; due_at: string | null; met: boolean | null };
}

/** Findings that closed with nothing changed on the asset: not remediation. */
export interface ClosedNotRemediation {
  total: number;
  by_kind: Record<string, number> | null;
}

export interface OutcomesReport {
  from: string;
  to: string;
  generated_at: string;
  events_since: string | null;
  /** Remediated plus removed: the findings time to remedy and SLA count. */
  resolved: number;
  remediated?: number;
  removed?: number;
  closed_not_remediation?: ClosedNotRemediation;
  time_to_remedy: OutcomeTiming[] | null;
  causes: { cause: string; resolution_kind?: string; evidence: string; count: number; counts_as_remediation?: boolean }[] | null;
  sla: OutcomeSLA[] | null;
  reopened: {
    events: number;
    findings: number;
    resolution_events: number;
    later_reopened: number;
    rate: number | null;
    recent: OutcomeReopen[] | null;
    recent_limit: number;
  };
  open: {
    active: number;
    overdue: number;
    excepted: number;
    stale_asset: number;
    /** Open findings by evidence state: confirmed, needs_validation, stale, stale_intelligence, unknown. */
    by_evidence?: Record<string, number>;
  };
  remediation: {
    plans: Record<string, number> | null;
    actions: Record<string, number> | null;
    finished: number;
    verified: number;
    failed: number;
    rolled_back: number;
    success_rate: number | null;
    rollback_actions: Record<string, number> | null;
    recent_failures: OutcomeFailure[] | null;
  } | null;
  /** The executive view's figures, counted with the report's own rules (missing from older servers). */
  executive?: OutcomeExecutive;
}

/** One period of the executive trend: findings first seen or reopened, and fixed (remediated or removed, still resolved). */
export interface OutcomePeriod {
  start: string;
  end: string;
  opened: number;
  fixed: number;
}

/** An active issue past its fix-by date. owner_kind is empty when nobody is assigned. */
export interface OutcomeOverdue {
  finding_id: number;
  key: string;
  title: string;
  priority: string;
  known_exploited: boolean;
  asset_id: number;
  asset_name: string;
  owner_kind: "user" | "team" | "";
  owner_id: number;
  owner_name: string;
  first_seen: string;
  fix_due: string;
}

/** One assignee's active issues now. kind is empty for unassigned issues. */
export interface OutcomeOwner {
  kind: "user" | "team" | "";
  id: number;
  name: string;
  open: number;
  overdue: number;
  /** P1 or P2. */
  urgent: number;
}

/** Assets with an active P1 or P2 issue, and how many are production or internet-facing (where that is recorded). */
export interface OutcomeImpact {
  urgent_assets: number;
  environment_known: number;
  production: number;
  exposure_known: number;
  exposed: number;
  exposed_production: number;
}

export interface OutcomeExecutive {
  period_days: number;
  trend: OutcomePeriod[];
  overdue_top: OutcomeOverdue[];
  overdue_limit: number;
  by_owner: OutcomeOwner[];
  owners_total: number;
  impact: OutcomeImpact;
  exceptions: { pending: number; pending_since: string | null; expired: number; expired_still_open: number };
}

export interface Feed {
  name: string;
  kind: "vulnerability" | "release" | "lifecycle" | string;
  enabled: boolean;
  auto?: boolean;
  refresh_minutes: number;
  stale_after_minutes: number;
  cursor?: string;
  records: number;
  last_attempt: string | null;
  last_success: string | null;
  last_error: string;
  last_changed: number;
  stale: boolean;
}

export interface EvaluationGap {
  component_id: number;
  purl_key: string;
  reason: string;
  asset_count: number;
  updated_at: string;
  /** unsupported: no source exists; not_evaluated: a source exists but could not be used. */
  coverage: "unsupported" | "not_evaluated";
}

export interface Release {
  component_id: number;
  latest: string;
  latest_stable: string;
  latest_published: string | null;
  yanked?: Record<string, string>; // withdrawn (yanked, retracted, unlisted) version -> reason
  deprecated: string;
  source: string;
  source_url: string;
  checked_at: string;
  last_error: string;
}

export interface LifecycleCycle {
  product: string;
  product_label: string;
  cycle: string;
  label: string;
  release_date: string | null;
  lts: boolean;
  support_until: string | null;
  eol_until: string | null;
  is_eol: boolean;
  latest: string;
  latest_date: string | null;
  link: string;
}

export interface ComponentIntel {
  component: Component;
  release?: Release | null;
  lifecycle?: { product: string; cycles: LifecycleCycle[] | null } | null;
}

/**
 * Path segment for a feed name ("osv:Rocky Linux"). Spaces etc. are escaped,
 * but ":" is left literal: an escaped %3A makes Go keep a RawPath, and chi
 * then passes the still-escaped name to the handler (404).
 */
export function feedPath(name: string): string {
  return encodeURIComponent(name).replace(/%3A/gi, ":");
}

/** Only http(s) URLs from feeds are ever rendered as links. */
export function safeHttpUrl(u: string | null | undefined): string | null {
  if (!u) return null;
  try {
    const url = new URL(u);
    return url.protocol === "https:" || url.protocol === "http:" ? url.href : null;
  } catch {
    return null;
  }
}

// --- Stage 3: priority, workflow, incidents, notifications

export const PRIORITIES = ["P1", "P2", "P3", "P4"] as const;
export type Priority = (typeof PRIORITIES)[number];
export const FINDING_STATES = ["new", "acknowledged", "in_progress", "suppressed", "risk_accepted"] as const;
export type FindingState = (typeof FINDING_STATES)[number];
/** The seven states shown to people, mapped from stored state and status. */
export const DISPLAY_STATES = ["new", "to_do", "in_progress", "fixed", "regressed", "snoozed", "accepted"] as const;
export type DisplayState = (typeof DISPLAY_STATES)[number];
export const IGNORE_REASONS = ["accepted_risk", "false_positive", "mitigated", "no_fix"] as const;
export type IgnoreReason = (typeof IGNORE_REASONS)[number];
export type IgnoreScope = "asset" | "everywhere";
export type IgnoreExpiry = "date" | "until_fix" | "never";

/** Check again: a request for fresh evidence about an asset or one fix on it. */
export interface Check {
  id: number;
  asset_id: number;
  asset_name: string;
  asset_kind: string;
  fix_group: string;
  fix_title: string;
  reason: "check" | "applied" | string;
  method: "agent" | "integration" | "report" | string;
  integration_id: number | null;
  requested_by: string;
  requested_at: string;
  picked_up_at: string | null;
  collection_id: number | null;
  completed_at: string | null;
  outcome: "" | "passed" | "partly_fixed" | "still_open" | "incomplete" | "expired";
  open_before: number;
  fixed: number;
  remaining: number;
  new_issues: number;
  status: "waiting" | "evaluating" | "done";
  agent_polled_at: string | null;
}

/** GET /checks/options: how one place of a fix (or an asset) can be checked again. */
export interface CheckOption {
  fix_group?: string;
  asset_id: number;
  asset_name: string;
  asset_kind: string;
  app_dir?: string;
  /** The server the asset is (or runs on). */
  host_name?: string;
  git_url?: string;
  collection_status: string;
  last_seen: string;
  agent_polled_at: string | null;
  method: "agent" | "integration" | "report" | string;
  /** Check again gets a fresh report within minutes. */
  on_demand: boolean;
  /** Why not: removed (gone from its server), agent (does not ask for checks), upload (CI scan or SBOM), not_found (fixed and gone from the plan). */
  reason?: "removed" | "agent" | "upload" | "not_found" | string;
  last_check: Check | null;
}

/** An ignore decision for one issue on one asset, or on every asset. */
export interface IgnoreRule {
  id: number;
  kind: string;
  key: string;
  component_id: number;
  component_name: string;
  asset_id: number | null;
  asset_name: string;
  scope: IgnoreScope;
  reason: IgnoreReason;
  note: string;
  mitigation: string;
  expires_at: string | null;
  until_fix: boolean;
  created_by: string;
  request_id: number | null;
  created_at: string;
  ended_at: string | null;
  ended_by: string;
  ended_reason: string;
  /** Made from an approved VEX statement: applies only at this version (and image digest). */
  vex_statement_id?: number | null;
  version?: string;
  digest?: string;
  findings: number;
}

/** A request to ignore issues, decided by security or admin users. */
export interface IgnoreRequest {
  id: number;
  finding_ids: number[];
  title: string;
  fix_group: string;
  asset_id: number | null;
  asset_name: string;
  reason: IgnoreReason;
  note: string;
  mitigation: string;
  scope: IgnoreScope;
  expiry: IgnoreExpiry;
  expires_at: string | null;
  status: "pending" | "approved" | "declined";
  requested_by_id: number | null;
  requested_by: string;
  requested_at: string;
  decided_by: string;
  decided_at: string | null;
  decision_note: string;
  applied: number;
  /** Made by a VEX import: only organisation-wide security and admin users decide it. */
  vex_statement_id?: number | null;
  /** Limits a VEX request to some of the statement's matched assets (null: all). */
  vex_assets?: number[] | null;
  vex?: RequestVEX | null;
}

export type VEXStatus = "not_affected" | "affected" | "fixed" | "under_investigation";

export interface FindingVEX {
  statement_id: number;
  document_id: number;
  source: string;
  status: VEXStatus | string;
  justification: string;
  impact_statement: string;
  action_statement: string;
  status_notes: string;
  vulnerability: string;
  effective_at: string;
  request_id: number | null;
  request_status: "" | "pending" | "approved" | "declined" | string;
  applied: boolean;
}

export interface VEXProblem {
  product: string;
  kind: "unmatched" | "ambiguous" | "invalid" | string;
  reason: string;
}

export interface RequestVEX {
  statement_id: number;
  document_id: number;
  source: string;
  vulnerability: string;
  justification: string;
  impact_statement: string;
  filename: string;
  sha256: string;
  signature: string;
  author: string;
  matches: number;
  assets: number;
  problems: VEXProblem[];
}

export interface VEXDocument {
  id: number;
  source_id: number | null;
  source: string;
  format: "openvex" | "cyclonedx";
  doc_id: string;
  author: string;
  doc_version: string;
  doc_timestamp: string | null;
  filename: string;
  sha256: string;
  size: number;
  signature: "none" | "verified" | "unverified";
  key_fingerprint: string;
  scope_asset_id: number | null;
  scope_project_id: number | null;
  auto_applied: boolean;
  via: "vex" | "sbom";
  statements: number;
  matched: number;
  imported_by: string;
  imported_at: string;
  pending: number;
}

export interface VEXStatement {
  id: number;
  document_id: number;
  source: string;
  vulnerability: string;
  aliases: string[];
  status: string;
  justification: string;
  original_state: string;
  original_justification: string;
  impact_statement: string;
  action_statement: string;
  status_notes: string;
  problems: VEXProblem[];
  effective_at: string;
  request_id: number | null;
  request_status: string;
  matches: number;
  assets: number;
  findings: number;
}

export interface VEXImportResult {
  document: VEXDocument;
  statements: number;
  matched: number;
  unmatched: number;
  pending: number;
  auto_approved: number;
  ignored: number;
  ended: number;
  skipped: number;
  problems: VEXProblem[];
  /** Why a trusted source's document did not apply on its own. */
  auto_apply_refused?: string;
  /** Trusted statements left for approval: outside the attestation's subject. */
  outside_subject?: number;
}

export interface VEXSource {
  id: number;
  name: string;
  auto_apply: boolean;
  token_id: number | null;
  token_name: string;
  key_fingerprint: string;
  public_key: string;
  created_by: string;
  created_at: string;
  documents: number;
}

/** Uploads a VEX document as it is (the server reads JSON, envelopes and bundles). */
export async function importVEX(file: Blob, q: { filename: string; source_id?: number; asset_id?: number; project_id?: number }): Promise<VEXImportResult> {
  const params = new URLSearchParams({ filename: q.filename });
  if (q.source_id) params.set("source_id", String(q.source_id));
  if (q.asset_id) params.set("asset_id", String(q.asset_id));
  if (q.project_id) params.set("project_id", String(q.project_id));
  const res = await fetch(`/api/v1/vex/import?${params}`, {
    method: "POST",
    headers: { Accept: "application/json", "Content-Type": "application/json", "X-Stackurity-CSRF": "1" },
    credentials: "same-origin",
    body: file,
  });
  const text = await res.text();
  let data: unknown = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = null;
  }
  if (!res.ok) {
    const err = (data as { error?: { code?: string; message?: string; details?: string[] } } | null)?.error;
    throw new ApiError(res.status, err?.code ?? "http_" + res.status, err?.message ?? `Upload failed (${res.status})`, err?.details ?? []);
  }
  return data as VEXImportResult;
}

/** The download link for the fix loop's proof export (verified closures in a period); project scoping follows the switcher. */
export function closuresExportURL(format: "csv" | "json", from: string, to: string): string {
  const params = new URLSearchParams({ format, from, to });
  if (activeProject > 0) params.set("project_id", String(activeProject));
  return `/api/v1/reports/closures?${params}`;
}

/** The download link for the agent versions report (licensed); project scoping follows the switcher. */
export function agentVersionsExportURL(): string {
  const params = new URLSearchParams({ format: "csv" });
  if (activeProject > 0) params.set("project_id", String(activeProject));
  return `/api/v1/reports/agent-versions?${params}`;
}

/** The download link for the risky settings export (licensed); project scoping follows the switcher. */
export function riskySettingsExportURL(): string {
  const params = new URLSearchParams({ format: "csv", status: "all", limit: "10000" });
  if (activeProject > 0) params.set("project_id", String(activeProject));
  return `/api/v1/reports/risky-settings?${params}`;
}

/** The download link for a VEX export; project scoping follows the switcher. */
export function vexExportURL(format: "openvex" | "cyclonedx", assetID?: number, notes?: boolean): string {
  const params = new URLSearchParams({ format });
  if (notes) params.set("notes", "true");
  if (assetID) params.set("asset_id", String(assetID));
  else if (activeProject > 0) params.set("project_id", String(activeProject));
  return `/api/v1/vex/export?${params}`;
}

export interface IgnoreRequestList extends List<IgnoreRequest> {
  can_decide: boolean;
}
export const INCIDENT_KINDS = ["vulnerability", "end_of_life", "leak", "config", "code", "feed", "collection", "coverage", "platform"] as const;
export const SYSTEM_INCIDENT_KINDS = ["leak", "config", "code", "feed", "collection", "coverage", "platform"];

/** Which part of a server or repository a risky setting is in. */
export type ConfigCategory = "agent_hook" | "ssh" | "ci" | "attack_tool" | "kernel";

/**
 * A risky setting found in a file (GET /config-findings): an AI coding-agent
 * hook that downloads and runs code, an SSH key with an unrestricted root
 * shell, a GitHub Action that is not pinned. No secret is stored.
 */
export interface ConfigFinding {
  id: number;
  asset_id: number;
  asset_name: string;
  asset_kind: string;
  collector_id: string;
  fingerprint: string;
  rule: string;
  category: ConfigCategory;
  title: string;
  severity: "high" | "medium" | "low" | "info";
  path: string;
  line: number;
  /** What in the file: a hook event and command, a key's fingerprint and comment, an action. */
  subject: string;
  /** One line: why it is a risk. */
  why: string;
  /** One line: what to change. */
  fix: string;
  doc_url: string;
  status: "open" | "resolved";
  resolution: "" | "gone" | "dismissed";
  resolution_note: string;
  resolved_by: number | null;
  first_seen: string;
  last_seen: string;
  resolved_at: string | null;
  /** The independent second check's latest verdict; null until it has run. */
  second_check: SecondCheckVerdict | null;
}

/**
 * The second check's verdict on a leaked key or a risky setting
 * (docs/verification.md): deterministic rules, one sentence of reason, and
 * the version of the rules that gave it.
 */
export type SecondCheckResult = "confirmed" | "likely_false_positive" | "fixed" | "could_not_check";

export interface SecondCheckVerdict {
  id?: number;
  verdict: SecondCheckResult;
  reason: string;
  checker: string;
  checked_at: string;
  /** In the history only: what the check read (never a value). */
  inputs?: Record<string, unknown>;
}

/** GET /leaks/{id}/second-checks and /config-findings/{id}/second-checks. */
export interface SecondCheckHistory {
  second_check: SecondCheckVerdict | null;
  items: SecondCheckVerdict[];
}

/** The last config check of an asset by one collector. */
export interface ConfigScan {
  collector_id: string;
  complete: boolean;
  reason: string;
  found: number;
  scanned_at: string;
}

export interface ConfigFindingList extends List<ConfigFinding> {
  scans?: ConfigScan[];
}

/** GET /config-findings/summary: open findings by severity and category. */
export interface ConfigSummary {
  by_severity: Record<string, number>;
  by_category: Record<string, number>;
  scanned_assets: number;
  /** Open findings the second check found likely not a risk (in the counts above too). */
  likely_false_positive: number;
}

/** What kind of result a code finding is: a security issue, a non-security bug, or another rule. */
export type CodeCategory = "security" | "bug" | "other";

/**
 * A code finding (GET /code-findings): what a code-review security scanner
 * (deepsec, or a tool writing SARIF) found in a repository's source,
 * imported from its report. Every text field is the scanner's, shown as
 * plain text.
 */
export interface CodeFinding {
  id: number;
  asset_id: number;
  asset_name: string;
  asset_kind: string;
  /** deepsec, or sarif:<tool>. */
  source: string;
  fingerprint: string;
  rule: string;
  category: CodeCategory;
  title: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  path: string;
  start_line: number;
  end_line: number;
  description: string;
  recommendation: string;
  confidence: "" | "high" | "medium" | "low";
  /** The source's own verdict, e.g. deepsec's revalidation. */
  verdict: "" | "true-positive" | "false-positive" | "fixed" | "uncertain" | "accepted-risk" | "duplicate" | "suppressed";
  verdict_note: string;
  tool: string;
  tool_version: string;
  model: string;
  run_id: string;
  status: "open" | "resolved";
  resolution: "" | "gone" | "verdict" | "dismissed";
  resolution_note: string;
  resolved_by: number | null;
  first_seen: string;
  last_seen: string;
  resolved_at: string | null;
}

/** The last import of one source's report on an asset. */
export interface CodeImport {
  source: string;
  format: "deepsec" | "sarif";
  tool: string;
  tool_version: string;
  model: string;
  run_id: string;
  complete: boolean;
  found: number;
  imported_at: string;
}

export interface CodeFindingList extends List<CodeFinding> {
  imports?: CodeImport[];
}

/** GET /code-findings/summary: open findings by severity and category. */
export interface CodeSummary {
  by_severity: Record<string, number>;
  by_category: Record<string, number>;
  imported_assets: number;
}

/** A key, token or password found written in a file. The value is never stored. */
export interface Leak {
  id: number;
  asset_id: number;
  asset_name: string;
  asset_kind: string;
  collector_id: string;
  fingerprint: string;
  path: string;
  line: number;
  rule: string;
  title: string;
  name: string;
  preview: string;
  severity: "critical" | "high" | "medium" | "low";
  exposure: "" | "served" | "world_readable" | "git_history";
  status: "open" | "resolved";
  resolution: "" | "gone" | "dismissed";
  resolution_note: string;
  resolved_by: number | null;
  first_seen: string;
  last_seen: string;
  resolved_at: string | null;
  /** One line: why it has its severity and what to do. */
  why: string;
  /** Who rotates it; asset_owner_team when nobody is assigned. */
  assignee_user_id: number | null;
  assignee_email: string;
  assignee_team_id: number | null;
  assignee_team: string;
  asset_owner_team: string;
  /** When it should be rotated by; null for low leaks. */
  due_at: string | null;
  overdue: boolean;
  rotated_at: string | null;
  rotated_by: number | null;
  rotated_by_name: string;
  rotation_note: string;
  state: LeakState;
  /** What the collector's value check read in the value (placeholder, checksum_invalid...); never the value. */
  value_checker: string;
  value_signals: string[];
  /** The independent second check's latest verdict; null until it has run. */
  second_check: SecondCheckVerdict | null;
}

export type LeakState = "needs_rotation" | "waiting_check" | "still_found" | "verified_gone" | "removed_not_rotated" | "dismissed";

/** GET /leaks/summary: counts for the summary strip, Fixes and the dashboard. */
export interface LeakSummary {
  needs_rotation: number;
  still_found: number;
  overdue: number;
  waiting_check: number;
  verified_gone_30d: number;
  /** Gone from their file in the last 30 days without being marked rotated: maybe still working. */
  removed_not_rotated_30d: number;
  unassigned: number;
  /** Open leaks the second check found likely not real keys (in the counts above too). */
  likely_false_positive: number;
}

/** The last key scan of an asset by one collector. */
export interface LeakScan {
  collector_id: string;
  complete: boolean;
  reason: string;
  found: number;
  scanned_at: string;
  /** The scan also read every earlier version of the files (a repository's Git history). */
  history_checked: boolean;
  /** Why the history was not read to the end; empty when it was, or was not scanned. */
  history_reason: string;
}

export interface LeakList extends List<Leak> {
  scans?: LeakScan[];
  /** GET /leaks only: assets whose files were scanned for keys at all. */
  scanned_assets?: number;
}

export interface PriorityFactor {
  name: string;
  points: number;
  detail: string;
}

export type FindingActionName =
  | "acknowledge"
  | "start"
  | "reset"
  | "assign"
  | "comment"
  | "suppress"
  | "accept_risk"
  | "ignore"
  | "reopen";

export interface FindingActionRequest {
  action: FindingActionName;
  note?: string;
  until?: string; // RFC 3339
  mitigation?: string; // suppress / accept_risk only, max 2000 chars
  user_id?: number; // 0 clears
  team_id?: number; // 0 clears
  ids?: number[]; // bulk only
  /** suppress: until a free fixed version exists (no date needed). */
  until_fix?: boolean;
  /** ignore: why, where and until when. */
  reason?: IgnoreReason;
  scope?: IgnoreScope;
  expiry?: IgnoreExpiry;
}

export interface ActionResult {
  applied: number;
  failed: string[] | null;
}

export interface FindingEvent {
  id: number;
  at: string;
  actor_type: string;
  actor_name: string;
  action: string;
  from_state: string;
  to_state: string;
  note: string;
  detail: Record<string, unknown> | null;
}

export interface IncidentDetailInfo {
  assets?: string[];
  environments?: string[];
  components?: string[];
  /** Flat across every component: use component_fixes when present. */
  fixed_versions?: string[];
  /** Per component (at most 20; component_count is the total). */
  component_fixes?: ComponentFix[];
  component_count?: number;
  known_exploited?: boolean;
  severity?: string;
  // system incidents
  last_error?: string;
  last_success?: string;
  asset_id?: number;
  [k: string]: unknown;
}

export interface Incident {
  id: number;
  kind: string;
  key: string;
  owner_team_id: number | null;
  owner_team: string;
  title: string;
  priority: Priority | "";
  sos: boolean;
  status: "open" | "resolved" | string;
  state: string;
  finding_count: number;
  asset_count: number;
  detail: IncidentDetailInfo | null;
  created_at: string;
  updated_at: string;
  resolved_at: string | null;
  notified_priority: string;
  notified_at: string | null;
  escalation_level: number;
  /** Tracker records (Jira issues, PagerDuty alerts, ServiceNow incidents) that follow this incident. */
  issues?: IssueRef[] | null;
}

export interface IssueRef {
  tracker: string;
  key: string;
  url: string;
  channel_id: number | null;
  /** Read back from ServiceNow (sync_back): resolved, closed or canceled there; empty while open. */
  state?: string;
}

export interface Delivery {
  id: number;
  channel_id: number;
  channel_name: string;
  channel_kind: string;
  route_id: number | null;
  incident_id: number | null;
  event: string;
  dedupe_key: string;
  payload: unknown;
  status: "pending" | "sent" | "failed" | "held" | string;
  attempts: number;
  next_attempt: string;
  last_error: string;
  created_at: string;
  sent_at: string | null;
  /** Why a held message waits: the route's hourly limit or the organisation's email quota. */
  held_by?: "" | "hourly_limit" | "email_quota" | string;
}

export interface IncidentResponse {
  incident: Incident;
  findings: Finding[] | null;
  deliveries?: Delivery[] | null;
}

export const CHANNEL_KINDS = ["email", "slack", "teams", "webhook", "jira", "pagerduty", "servicenow", "stackurity_email"] as const;
export type ChannelKind = (typeof CHANNEL_KINDS)[number];

export interface ChannelConfig {
  host?: string;
  port?: number;
  username?: string;
  from?: string;
  to?: string[];
  tls?: "starttls" | "tls" | "none" | "";
  url?: string;
  // jira (url is the site's base URL, username the Cloud account email)
  deployment?: "cloud" | "datacenter" | "";
  project?: string;
  issue_type?: string;
  labels?: string[];
  priorities?: Partial<Record<Priority, string>>;
  resolve_transition?: string;
  // jira with Connect Jira (auth "oauth"): the connection and the site
  // (cloud id); url is then the site's address.
  connection_id?: number;
  cloud_id?: string;
  // pagerduty: service region and severity per priority; the routing key is the secret.
  region?: "us" | "eu" | "";
  severities?: Partial<Record<Priority, "critical" | "error" | "warning" | "info">>;
  // servicenow: url is the instance; basic (username + password secret) or
  // oauth (client_id + client secret).
  auth?: "basic" | "oauth" | "";
  client_id?: string;
  table?: string;
  assignment_group?: string;
  category?: string;
  subcategory?: string;
  urgency?: Partial<Record<Priority, string>>;
  impact?: Partial<Record<Priority, string>>;
  fields?: Record<string, string>;
  resolve_state?: string;
  close_code?: string;
  sync_back?: boolean;
  closed_states?: string[];
  // slack: the Slack app's signing secret (a reference). When set, Assign
  // to me and Snooze act from inside Slack.
  signing_secret_ref?: string;
  // stackurity_email: members (user ids) and other addresses (`to`, each
  // confirmed once by its owner).
  user_ids?: number[];
  // slack created with "Add to Slack" (the Stackurity Slack app)
  slack_app?: boolean;
  team_id?: string;
  team_name?: string;
  slack_channel?: string;
  configuration_url?: string;
  // pagerduty added with "Connect PagerDuty" (the Stackurity PagerDuty app)
  pagerduty_app?: boolean;
  pagerduty_service_id?: string;
  pagerduty_service_name?: string;
  pagerduty_integration_id?: string;
  pagerduty_manage_url?: string;
  // teams created with "Add to Teams" (the Stackurity Teams app)
  teams_app?: boolean;
  tenant_id?: string;
  teams_team_id?: string;
  teams_team_name?: string;
  teams_channel_id?: string;
  teams_channel?: string;
  service_url?: string;
}

/** GET /notification-options: what this server offers. */
export interface NotificationOptions {
  slack_app: boolean;
  pagerduty_app: boolean;
  teams_app: boolean;
  /** Connect Jira (the Stackurity Atlassian app) is available. */
  jira_app: boolean;
  platform_email: {
    enabled: boolean;
    from?: string;
    max_recipients?: number;
    quota?: { per_minute: number; per_hour: number; per_day: number };
  };
  secrets: boolean;
  base_url: boolean;
}

export const NO_NOTIFICATION_OPTIONS: NotificationOptions = { slack_app: false, jira_app: false, teams_app: false, pagerduty_app: false, platform_email: { enabled: false }, secrets: false, base_url: false };

/** Loads the options; a failure counts as nothing offered. */
export function loadNotificationOptions(): Promise<NotificationOptions> {
  return api
    .get<Partial<NotificationOptions>>("/notification-options")
    .then((o) => ({
      slack_app: Boolean(o?.slack_app),
      pagerduty_app: Boolean(o?.pagerduty_app),
      teams_app: Boolean(o?.teams_app),
      jira_app: Boolean(o?.jira_app),
      platform_email: o?.platform_email?.enabled ? o.platform_email : { enabled: false },
      secrets: Boolean(o?.secrets),
      base_url: Boolean(o?.base_url),
    }))
    .catch(() => NO_NOTIFICATION_OPTIONS);
}

/** GET /email-recipients: other addresses of Stackurity email channels. */
export interface EmailRecipient {
  email: string;
  status: "pending" | "confirmed" | string;
  requested_at: string;
  confirmed_at: string | null;
}

/** A service of the connected PagerDuty account. */
export interface PagerDutyService {
  id: string;
  name: string;
  description?: string;
  status?: string;
  html_url?: string;
}

/** POST /integrations/pagerduty/oauth */
export interface PagerDutyOAuthResult {
  session: string;
  region: "us" | "eu";
  return_to: string;
  services: PagerDutyService[];
  more: boolean;
}

/** POST /integrations/pagerduty/finish */
export interface PagerDutyFinishResult {
  channel: Channel;
  return_to: string;
  service_name: string;
  reused: boolean;
}

/** POST /integrations/teams/install */
export interface TeamsInstallStart {
  id: number;
  code: string;
  expires_at: string;
  install_url: string;
}

/** GET /integrations/teams/install/{id} */
export interface TeamsInstallStatus {
  status: "pending" | "connected" | "expired" | "failed";
  expires_at: string;
  channel?: Channel;
}

/** A Jira Cloud site a Connect Jira connection reaches. */
export interface JiraSite {
  /** The Atlassian cloud id. */
  id: string;
  name: string;
  url: string;
}

/** GET /integrations/jira/connections: a Connect Jira grant (never its tokens). */
export interface JiraConnection {
  id: number;
  sites: JiraSite[];
  scopes: string;
  status: "active" | "reconnect_needed";
  status_reason: string;
  connected_by: number | null;
  connected_at: string;
  refreshed_at: string | null;
}

/** POST /integrations/jira/oauth */
export interface JiraOAuthResult {
  connection: JiraConnection;
  return_to: string;
  reconnected: boolean;
}

/** GET /integrations/jira/connections/{id}/projects/{key} */
export interface JiraProjectMeta {
  key: string;
  name: string;
  issue_types: { name: string; subtask: boolean }[];
  statuses: Record<string, { name: string; category: string }[]>;
  priorities: string[];
}

/** POST /integrations/slack/oauth */
/** GET /integrations/gitlab: Connect GitLab's connected groups. */
export interface GitLabConnection {
  id: number;
  group_id: number;
  group_path: string;
  group_name: string;
  credential_kind: "group_token" | "oauth" | "none" | string;
  credential_expires: string | null;
  webhook: "active" | "not_permitted" | "none" | string;
  status: "active" | "needs_credential" | "expired" | string;
  note: string;
  connected_by: number | null;
  connected_at: string;
  updated_at: string;
  last_sync: string | null;
  projects: number;
  /** The Stackurity project its assets are added to; null: none. */
  project_id: number | null;
}

export interface GitLabStatus {
  configured: boolean;
  gitlab_url?: string;
  connections: GitLabConnection[];
}

export const NO_GITLAB: GitLabStatus = { configured: false, connections: [] };

/*
 * Compliance evidence connectors (Compliance add-on, licensed build only):
 * Stackurity sends its asset inventory, open vulnerabilities with their SLA
 * status, and the evidence pack to Vanta and Drata on a schedule
 * (docs/evidence-connectors.md). The routes are not served by the
 * Community build. Tokens and API keys are never returned.
 */

export type EvidenceVendor = "vanta" | "drata";
export type EvidenceRegion = "us" | "eu" | "aus" | "apac";
export type EvidenceInterval = 6 | 12 | 24 | 168;

/** One organisation's connection to Vanta or Drata, as GET /integrations/evidence returns it. */
export interface EvidenceConnection {
  id: number;
  vendor: EvidenceVendor;
  region: EvidenceRegion;
  /** reconnect_needed: the vendor refused the token or key; syncs stop until someone reconnects. */
  status: "active" | "reconnect_needed" | "paused";
  status_reason: string;
  interval_hours: EvidenceInterval;
  next_sync_at: string | null;
  last_sync_at: string | null;
  last_sync_status: "ok" | "failed" | "partial" | null;
  /** assets, vulnerabilities and evidence_uploaded of the last sync, and message: what went wrong or was skipped. */
  last_sync_summary: { assets?: number; vulnerabilities?: number; evidence_uploaded?: boolean; message?: string };
  /** The vendor's ids only: Vanta document_id (and document_title); Drata workspace_id. Never a token or key. */
  config: { document_id?: string; document_title?: string; workspace_id?: string | number };
  connected_by: number | null;
  connected_at: string;
}

/** GET /integrations/evidence */
export interface EvidenceStatus {
  /** false when the plan lacks the Compliance add-on (after a downgrade): listed to disconnect, nothing is sent. Missing from older servers. */
  compliance_addon?: boolean;
  /** available: the operator registered the Vanta app on this server (STACKURITY_VANTA_CLIENT_ID). */
  vanta: { available: boolean; connection: EvidenceConnection | null };
  drata: { available: boolean; connection: EvidenceConnection | null };
}

/** One sync of a connection (GET /integrations/evidence/{vendor}/runs). */
export interface EvidenceSyncRun {
  id: number;
  started_at: string;
  finished_at: string | null;
  status: "running" | "ok" | "failed" | "partial";
  counts: { assets?: number; vulnerabilities?: number; evidence_uploaded?: boolean };
  error: string;
}

/** A Vanta document the evidence file can be uploaded to. */
export interface VantaDocument {
  id: string;
  title: string;
}

/** POST /integrations/evidence/vanta/oauth: 201 connected, 200 reconnected. */
export interface VantaOAuthResult {
  connection: EvidenceConnection;
  reconnected: boolean;
}

/** PUT /integrations/evidence/{vendor} */
export interface EvidenceChange {
  interval_hours?: EvidenceInterval;
  status?: "active" | "paused";
  vanta_document_id?: string;
}

/** POST /integrations/evidence/drata. The key is validated with one read call, then stored sealed. */
export interface DrataConnect {
  api_key: string;
  region: EvidenceRegion;
  drata_workspace_id: string;
}

export const evidenceApi = {
  status: () => api.get<EvidenceStatus>("/integrations/evidence"),
  /** Starts Connect Vanta: open authorize_url (Vanta's consent page); Vanta returns to the page /integrations/vanta/oauth/callback. */
  connectVanta: (region: EvidenceRegion) => api.post<{ authorize_url: string }>("/integrations/evidence/vanta/connect", { region }),
  /** Finishes Connect Vanta from that page, same-origin with the session: the state works once. */
  finishVanta: (b: { code: string; state: string }) => api.post<VantaOAuthResult>("/integrations/evidence/vanta/oauth", b),
  connectDrata: (b: DrataConnect) => api.post<EvidenceConnection>("/integrations/evidence/drata", b),
  update: (vendor: EvidenceVendor, b: EvidenceChange) => api.put<EvidenceConnection>(`/integrations/evidence/${vendor}`, b),
  vantaDocuments: () => api.get<{ items: VantaDocument[] }>("/integrations/evidence/vanta/documents"),
  /** Queues a sync now (202). At most once every 5 minutes per connection. */
  sync: (vendor: EvidenceVendor) => api.post<{ queued: boolean }>(`/integrations/evidence/${vendor}/sync`),
  runs: (vendor: EvidenceVendor) => api.get<{ items: EvidenceSyncRun[] }>(`/integrations/evidence/${vendor}/runs`),
  disconnect: (vendor: EvidenceVendor) => api.del(`/integrations/evidence/${vendor}`),
};

/** POST /integrations/gitlab/oauth: what an authorisation at GitLab came back with. */
export interface GitLabOAuthResult {
  /** Connect GitLab: the groups to pick from, with a single-use handle. */
  pick?: string;
  groups?: { id: number; full_path: string; name: string; owner: boolean }[];
  /** Read-only authorisation. */
  connection?: GitLabConnection;
  /** Cleanup. */
  disconnected?: boolean;
  webhook_deleted?: boolean;
  token_revoked?: boolean;
  return_to?: string;
}

/** POST /integrations/gitlab/connections */
export interface GitLabConnectResult {
  connection: GitLabConnection;
  needs_readonly: boolean;
  notes: string[];
  return_to: string;
}

export interface SlackOAuthResult {
  channel: Channel;
  return_to: string;
  team_name: string;
  slack_channel: string;
}

/** GET /integrations/github: the Stackurity GitHub App ("Install on GitHub"). */
export interface GitHubInstallation {
  installation_id: number;
  account_login: string;
  account_type: string;
  repository_selection: string;
  status: "active" | "suspended" | "deleted" | string;
  note: string;
  installed_by: number | null;
  installed_at: string;
  updated_at: string;
  last_sync: string | null;
  repositories: number;
}

export interface GitHubAppStatus {
  configured: boolean;
  app_url?: string;
  installations: GitHubInstallation[];
}

export const NO_GITHUB_APP: GitHubAppStatus = { configured: false, installations: [] };

/** POST /integrations/github/setup */
export interface GitHubSetupResult {
  installation?: GitHubInstallation;
  requested?: boolean;
  return_to?: string;
  /** GitHub came back without a code (the app was already installed on that account): send the browser here to authorise; it comes back with a code. */
  authorize_url?: string;
  installation_id?: number;
}

/** Route choices saved before "Add to Slack" during onboarding (sessionStorage). */
export const SLACK_PENDING_KEY = "stk-slack-pending";
export interface SlackPendingRoute {
  /** Saved by older releases; ignored: the rule is the organisation's. */
  project_id?: number;
  events: RouteEvent[];
  new_min_priority: Priority;
  escalation: boolean;
  summary_time: string;
  summary_day: string;
  timezone: string;
  route_name: string;
  max_per_hour: number;
  send_resolved: boolean;
}

/** The quick questions of onboarding: what to send right away, and which summary. */
export type SendNow = "urgent" | "all" | "none";
export type SummaryChoice = "daily" | "weekly" | "none";

/** What a route sends (its "Trigger" checkboxes). */
export const ROUTE_EVENTS = ["urgent", "new_issues", "regressed", "overdue", "connected", "problems", "threat_notices", "daily_summary", "weekly_summary"] as const;
export type RouteEvent = (typeof ROUTE_EVENTS)[number];

export const ROUTE_EVENT_LABEL: Record<RouteEvent, string> = {
  urgent: "New urgent issues",
  new_issues: "All new issues",
  regressed: "Issues that came back after a fix",
  overdue: "Fix overdue",
  connected: "New asset connected",
  problems: "Collection, feed or platform problems",
  threat_notices: "Threat notices (new attacks and attacker tools)",
  daily_summary: "Daily summary",
  weekly_summary: "Weekly summary",
};

/** What the old modes mean as events (routes without `events`). */
const MODE_EVENTS: Record<string, RouteEvent[]> = {
  urgent_summary: ["urgent", "regressed", "overdue", "connected", "problems", "threat_notices", "daily_summary"],
  urgent_weekly: ["urgent", "regressed", "overdue", "connected", "problems", "threat_notices", "weekly_summary"],
  urgent_only: ["urgent", "regressed", "overdue", "connected", "problems", "threat_notices"],
  daily: ["daily_summary"],
  weekly: ["weekly_summary"],
};

/** A route's events, from `events` or, for an older answer, its mode. */
export function eventsOf(r: Pick<Route, "events" | "mode">): RouteEvent[] {
  if (r.events) return r.events.filter((e): e is RouteEvent => (ROUTE_EVENTS as readonly string[]).includes(e));
  return MODE_EVENTS[r.mode || "urgent_summary"] ?? MODE_EVENTS.urgent_summary;
}

/**
 * The events for the two quick questions (onboarding). Null when neither is
 * chosen: nothing would ever be sent. threatNotices false leaves threat
 * notices out (webhooks opt in to them).
 */
export function eventsFor(now: SendNow, summary: SummaryChoice, threatNotices = true): { events: RouteEvent[]; new_min_priority: Priority } | null {
  if (now === "none" && summary === "none") return null;
  const events: RouteEvent[] =
    now === "all"
      ? ["new_issues", "urgent", "regressed", "connected", "problems", "threat_notices"]
      : now === "urgent"
        ? ["urgent", "regressed", "connected", "problems", "threat_notices"]
        : [];
  // Webhooks opt in to threat notices: a receiver may not expect them.
  if (!threatNotices) events.splice(0, events.length, ...events.filter((e) => e !== "threat_notices"));
  if (summary === "daily") events.push("daily_summary");
  if (summary === "weekly") events.push("weekly_summary");
  return { events, new_min_priority: "P4" };
}

/** The two quick answers that best describe a route. */
export function choicesOf(r: Pick<Route, "events" | "mode">): { now: SendNow; summary: SummaryChoice } {
  const ev = eventsOf(r);
  const now: SendNow = ev.includes("new_issues") ? "all" : ev.includes("urgent") ? "urgent" : "none";
  const summary: SummaryChoice = ev.includes("daily_summary") ? "daily" : ev.includes("weekly_summary") ? "weekly" : "none";
  return { now, summary };
}

const capital = (d: string) => d.charAt(0).toUpperCase() + d.slice(1);

/** "Daily at 09:00 (Europe/Berlin)", "Weekly, Mondays at 09:00 (UTC)" or "No summary". */
export function summaryText(summary: SummaryChoice, time: string, day: string, tz: string): string {
  if (summary === "none") return "No summary";
  const at = `${time || "09:00"}${tz ? ` (${tz})` : ""}`;
  return summary === "daily" ? `Daily at ${at}` : `Weekly, ${capital(day || "monday")}s at ${at}`;
}

/** One line for a route: "Urgent issues, all new issues (P3+) · Daily summary at 09:00 Europe/Berlin". */
export function describeRoute(r: Pick<Route, "events" | "mode" | "min_priority" | "new_min_priority" | "summary_time" | "summary_day" | "timezone">): string {
  const ev = eventsOf(r);
  const parts: string[] = [];
  if (ev.includes("new_issues")) parts.push(r.new_min_priority && r.new_min_priority !== "P4" ? `New issues (${r.new_min_priority}+)` : "All new issues");
  if (ev.includes("urgent")) parts.push(r.min_priority && r.min_priority !== "P1" ? `Urgent issues (${r.min_priority}+)` : "Urgent issues");
  const now = parts.length ? [`${parts.join(", ")} right away`] : [];
  const at = `at ${r.summary_time || "09:00"} ${r.timezone || "UTC"}`;
  if (ev.includes("daily_summary")) now.push(`Daily summary ${at}`);
  if (ev.includes("weekly_summary")) now.push(`Weekly summary, ${capital(r.summary_day || "monday")}s ${at}`);
  const extra = (["regressed", "overdue", "connected", "problems", "threat_notices"] as RouteEvent[]).filter((e) => ev.includes(e)).length;
  if (now.length === 0) return extra ? `${extra} kind${extra === 1 ? "" : "s"} of message` : "Nothing";
  return now.join(" · ");
}

/** The browser's time zone, for new routes. */
export function browserTimeZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
}

export interface Channel {
  id: number;
  kind: ChannelKind | string;
  name: string;
  config: ChannelConfig | null;
  secret_ref: string;
  enabled: boolean;
  created_at: string;
  /** Last time anything through it worked: a test or connection check as well as a real message. */
  last_ok_at: string | null;
  last_error: string;
  /** The project or asset the channel belongs to; both null for the organisation's. */
  owner_project_id?: number | null;
  owner_asset_id?: number | null;
  /** Last real notification delivered (the delivery log); tests never set it. Null: none yet. */
  last_delivery_at?: string | null;
  /** Where secret_ref points: a stored credential, one that is not stored, the server's own (env:/file:), or none. */
  secret_source?: "stored" | "missing" | "server" | "";
}

export interface Route {
  id: number;
  name: string;
  channel_id: number;
  enabled: boolean;
  min_priority: Priority;
  sos_only: boolean;
  kinds: string[] | null;
  environments: string[] | null;
  team_ids: number[] | null;
  escalation: boolean;
  send_resolved: boolean;
  quiet_start: string;
  quiet_end: string;
  timezone: string;
  max_per_hour: number;
  created_at?: string;
  /** urgent_summary / urgent_weekly: urgent alerts right away and a daily / weekly summary; urgent_only: urgent alerts, no summary; daily or weekly: summary only. */
  mode: RouteMode;
  /** "HH:MM" in `timezone`. */
  summary_time: string;
  /** Weekday of the weekly summary, e.g. "monday". */
  summary_day: string;
  /** End of the period the last summary covered (read-only). */
  last_summary_at?: string;
  /** Only the assets of these projects (empty: every asset). */
  project_ids?: number[] | null;
  /** What this route sends; see ROUTE_EVENTS. Wins over `mode` on write. */
  events?: string[] | null;
  /** Slack routes only: a different Slack channel for some events. */
  event_channels?: Record<string, number> | null;
  /** Lowest priority sent by the `new_issues` event (default P4). */
  new_min_priority?: Priority;
  /** End of the period the last weekly summary covered (read-only). */
  last_weekly_summary_at?: string;
  /** The weekly summary ends with "Updates available" (non-security newer releases); never the daily one. Off by default. */
  summary_updates?: boolean;
  /** The project or asset the rule belongs to; both null for the organisation's. */
  owner_project_id?: number | null;
  owner_asset_id?: number | null;
  /** For a project's or asset's own copy of an inherited rule: the rule it replaces there. */
  inherits_route_id?: number | null;
}

/** A channel that is not the project's or asset's own: its name only. */
export interface ChannelRef {
  id: number;
  kind: string;
  name: string;
  enabled: boolean;
  owner_project_id: number | null;
  owner_asset_id: number | null;
}

/** A rule a project or asset inherits, and what it did with it there. */
export interface InheritedRule {
  id: number;
  name: string;
  channel_id: number;
  enabled: boolean;
  events: string[] | null;
  min_priority: Priority;
  new_min_priority: Priority;
  summary_time: string;
  summary_day: string;
  timezone: string;
  from: "organisation" | "project";
  from_project_id?: number | null;
  /** on; off: turned off here; edited: replaced here by copy_id. */
  state: "on" | "off" | "edited";
  copy_id?: number | null;
  /** Sends to Jira, PagerDuty or ServiceNow. */
  tracker: boolean;
}

/** GET /projects/{id}/notifications and /assets/{id}/notifications. */
export interface ScopeNotifications {
  scope: { kind: "project" | "asset"; id: number; name: string; project_ids: number[] | null };
  can_manage: boolean;
  inherited: InheritedRule[];
  routes: Route[];
  channels: Channel[];
  usable_channels: ChannelRef[];
  channel_names: Record<string, string>;
  /** The organisation lets project admins connect their own Slack or Teams. */
  project_chat_apps: boolean;
  /** The server sends email itself (Add email). */
  platform_email: boolean;
  slack_app: boolean;
  teams_app: boolean;
  org_admins: string[];
}

export type RouteMode = "urgent_summary" | "urgent_weekly" | "urgent_only" | "daily" | "weekly" | "custom";
export const ROUTE_MODES: RouteMode[] = ["urgent_summary", "urgent_weekly", "urgent_only", "daily", "weekly"];
export const WEEKDAYS = ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"] as const;

export interface SOSRule {
  name: string;
  min_priority?: Priority;
  known_exploited?: boolean;
  production?: boolean;
  internet_exposed?: boolean;
  min_severity?: string;
  fix_available?: boolean;
}

export interface RiskPolicy {
  severity_base: Record<string, number>;
  eol_base: number;
  known_exploited: number;
  /** Points while FIRST EPSS is at or above epss_threshold (not for CISA KEV entries); at most known_exploited. */
  epss?: number;
  /** EPSS probability (0–1) from which the EPSS points apply; kept down to 80% of it. */
  epss_threshold?: number;
  internet_exposed: number;
  exposure_unknown: number;
  production: number;
  /** Added when an asset has no environment; at most `production`. */
  environment_unknown: number;
  fix_available: number;
  overdue: number;
  dev_dependency: number;
  criticality: Record<string, number>;
  needs_validation_multiplier: number;
  stale_multiplier: number;
  production_environments: string[] | null;
  thresholds: { p1: number; p2: number; p3: number };
  sla: Record<string, { ack_hours: number; fix_days: number }>;
  sos_rules: SOSRule[] | null;
  /** Longest suppression / risk acceptance in days (1–730; 0 means the default, 365). */
  exception_max_days?: number;
  /** How fix deadlines are set: absent or "sla" (the default), or "patch_calendar". */
  due_dates?: "sla" | "patch_calendar" | "";
  /** Patch windows for due_dates "patch_calendar"; absent means the defaults. */
  patch_calendar?: PatchCalendar;
  /**
   * Months without a release after which the no-fix advice treats a package as unmaintained
   * (6–120; absent means the default, 24).
   */
  unmaintained_months?: number;
}

/** Monthly patch windows: test N days after Patch Tuesday, production M days after test. */
export interface PatchCalendar {
  test_days_after_patch_tuesday: number;
  prod_days_after_test: number;
  timezone: string;
}

export const DEFAULT_PATCH_CALENDAR: PatchCalendar = { test_days_after_patch_tuesday: 1, prod_days_after_test: 7, timezone: "UTC" };

export const DEFAULT_EXCEPTION_MAX_DAYS = 365;
/** The risk policy's unmaintained cutoff: its default and allowed range, in months. */
export const DEFAULT_UNMAINTAINED_MONTHS = 24;
export const MIN_UNMAINTAINED_MONTHS = 6;
export const MAX_UNMAINTAINED_MONTHS = 120;

/** Who last changed a policy and when, from the audit log. */
export interface PolicyChangeRef {
  at: string;
  actor_type: string;
  actor_name: string;
  version: string;
  previous_version: string;
  changed: string[];
}

/** GET /risk-policy */
export interface RiskPolicyResponse {
  policy: RiskPolicy;
  default: RiskPolicy;
  version: string;
  /** Null when the policy has never been changed (the defaults apply). */
  last_change?: PolicyChangeRef | null;
}

/** One finding whose priority or SOS a proposed risk policy changes. */
export interface RiskPreviewFinding {
  id: number;
  key: string;
  title: string;
  asset_id: number;
  asset_name: string;
  before: string;
  after: string;
  score_before: number;
  score_after: number;
  sos_before: boolean;
  sos_after: boolean;
  factors: { name: string; before: number; after: number }[];
}

/** POST /risk-policy/preview: the proposed policy's effect, nothing saved. */
export interface RiskPolicyPreview {
  current_version: string;
  proposed_version: string;
  changed_fields: string[];
  findings: number;
  before: Record<string, number>;
  after: Record<string, number>;
  sos_before: number;
  sos_after: number;
  priority_changed: number;
  raised: number;
  lowered: number;
  sos_changed: number;
  score_changed: number;
  stored_differs: number;
  sample: RiskPreviewFinding[];
  sample_limit: number;
}

export interface DirectoryUser {
  id: number;
  email: string;
  name: string;
}

/** Who issues are assigned to, by scope and stack (GET /owner-rules). */
export interface OwnerRule {
  id: number;
  project_id: number | null;
  project_name?: string;
  asset_id: number | null;
  asset_name?: string;
  /** One of STACK_LAYERS, or "" for any layer. */
  layer: string;
  /** Package name pattern, * for any characters; "" for any package. */
  component: string;
  user_id: number | null;
  user_email?: string;
  user_name?: string;
  team_id: number | null;
  team_name?: string;
  note: string;
  created_at: string;
  updated_at: string;
  /** 6 (part of one asset's stack) down to 1 (organisation default); the highest matching wins. */
  level: number;
  describe: string;
  /** Open issues this rule assigned. */
  assigned: number;
}

export interface OwnerRuleInput {
  project_id?: number | null;
  asset_id?: number | null;
  layer: string;
  component: string;
  user_id?: number | null;
  team_id?: number | null;
  note: string;
}

export interface OwnerMove {
  from_user: string;
  from_team: string;
  to_user: string;
  to_team: string;
  rule_id: number;
  rule: string;
  count: number;
  finding_ids: number[];
}

export interface OwnerPlan {
  moves: OwnerMove[];
  total: number;
  truncated: boolean;
  applied: boolean;
}

// --- Stage 4: controlled remediation

export const REMEDIATION_TARGETS = ["host_package", "repository"] as const;
export const HOST_ECOSYSTEMS = ["deb", "rpm", "apk"];
export const REPO_ECOSYSTEMS = ["npm", "composer"];
export const CHANGE_TYPES = ["distro", "patch", "minor", "major"] as const;
export const PLAN_STATUSES = [
  "proposed",
  "approved",
  "in_progress",
  "succeeded",
  "failed",
  "partially_failed",
  "rejected",
  "cancelled",
] as const;

/** One package on one asset whose remediation eligibility a proposed policy changes. */
export interface PolicyPreviewPackage {
  asset_id: number;
  asset_name: string;
  environment: string;
  package: string;
  from_version: string;
  to_version: string;
  change_type: string;
  priority: string;
  finding_keys: string[] | null;
  /** The policy that authorises it before and after ("" for none). */
  before_policy: string;
  after_policy: string;
  /** Why the proposed policy no longer authorises it. */
  reason?: string;
}

/** POST /remediation/policies/preview: what saving the policy would change, nothing saved. */
export interface RemediationPolicyPreview {
  candidates: number;
  eligible_before: number;
  eligible_after: number;
  assets_before: number;
  assets_after: number;
  gained: number;
  gained_from_none: number;
  lost: number;
  lost_to_none: number;
  gained_assets: number;
  lost_assets: number;
  gained_sample: PolicyPreviewPackage[];
  lost_sample: PolicyPreviewPackage[];
  sample_limit: number;
}

export interface RemediationPolicy {
  id: number;
  name: string;
  description: string;
  enabled: boolean;
  target: "host_package" | "repository";
  ecosystems: string[] | null;
  components: string[] | null;
  environments: string[] | null;
  team_ids: number[] | null;
  asset_tags: string[] | null;
  change_types: string[] | null;
  allow_major: boolean;
  min_priority: string;
  only_with_findings: boolean;
  approval: "required" | "automatic";
  window_days: number[] | null;
  window_start: string;
  window_end: string;
  timezone: string;
  canary_count: number;
  soak_minutes: number;
  max_concurrent: number;
  health_units: string[] | null;
  auto_rollback: boolean;
  created_at?: string;
  updated_at?: string;
}

export interface Plan {
  id: number;
  policy_id: number | null;
  policy_name: string;
  target: string;
  component_id: number;
  purl_key: string;
  package: string;
  target_version: string;
  change_type: string;
  finding_keys: string[] | null;
  status: string;
  stage: string;
  rollback: string;
  created_by: string;
  approved_by: number | null;
  approved_at: string | null;
  decision_note: string;
  created_at: string;
  updated_at: string;
  canary_done_at: string | null;
  action_counts: Record<string, number> | null;
  from_versions?: string[] | null;
  environments?: string[] | null;
  approved_by_email?: string;
  repository_url?: string;
}

export interface RemediationAction {
  id: number;
  plan_id: number;
  asset_id: number;
  asset_name: string;
  environment: string;
  inventory_id: number | null;
  kind: string;
  package: string;
  manager: string;
  from_version: string;
  to_version: string;
  stage: string;
  status: string;
  dry_run: { output?: string } | null;
  result: { output?: string } | null;
  error: string;
  health: Record<string, string> | null;
  attempts: number;
  created_at: string;
  released_at: string | null;
  dispatched_at: string | null;
  applied_at: string | null;
  verified_at: string | null;
  deadline: string | null;
}

export interface PlanResponse {
  plan: Plan;
  actions: RemediationAction[] | null;
}

// --- Stage 5: plugins

export interface PluginConfigField {
  name: string;
  type: "string" | "number" | "boolean" | "string_list" | string;
  required: boolean;
  description: string;
}

export interface PluginMetadata {
  id: string;
  name: string;
  version: string;
  maintainer: string;
  license: string;
  homepage?: string;
  description: string;
  protocol_version: string;
  schema_version: string;
  capabilities: string[] | null;
  permissions: string[] | null;
  credentials: string[] | null;
  network_access: string[] | null;
  config_schema: PluginConfigField[] | null;
  default_frequency?: string;
  rate_limits?: string;
  known_limitations: string[] | null;
}

export interface InstalledPlugin {
  name: string;
  metadata?: PluginMetadata | null;
  error?: string;
}

export interface PluginList extends List<InstalledPlugin> {
  enabled: boolean;
}

// --- Action plan (fix groups)

export const FIX_GROUP_KINDS = ["security_updates", "windows_update", "old_kernels", "release_upgrade", "end_of_life", "package_upgrade", "program_update", "no_fix"] as const;
export type FixGroupKind = (typeof FIX_GROUP_KINDS)[number];

export interface FixGroup {
  id: string; // e.g. "12:security_updates"
  kind: FixGroupKind | string;
  title: string;
  action: string;
  asset_id: number;
  asset_name: string;
  asset_kind: string;
  environment: string;
  /** Directory of a deployed application, when the asset is one. */
  app_dir?: string;
  /** Same for the same change in different places; groups by asset use their id. */
  fix_key?: string;
  /** Every place this fix applies to, when the list shows one entry per fix (more than one place). */
  places?: FixPlace[] | null;
  component?: string;
  from_version?: string;
  to_version?: string;
  packages: string[] | null;
  package_count: number;
  finding_count: number;
  /** Distinct CVE/advisory keys in the group: the number people think in. */
  unique_issues?: number;
  by_priority: Record<string, number> | null;
  by_severity: Record<string, number> | null;
  top_priority: string;
  sos: boolean;
  known_exploited: number;
  needs?: string;
  effort: "low" | "medium" | "high" | string;
  note?: string;
  /** Package upgrades: the newest stable release in the major line at or above to_version, from release data. */
  recommended_version?: string;
  /**
   * Package upgrades: the version the title and action name. recommended_version when it is in the same major
   * line as to_version (the minimum fixed version), otherwise to_version.
   */
  target_version?: string;
  change_type?: string;
  requires_major?: boolean;
  recommended_yanked?: boolean;
  rationale?: string[] | null;
  /** True when the change takes effect only after a restart (a Windows cumulative update, or OS updates with a kernel image). */
  reboot?: boolean;
  /** No-fix groups: per application package, what can be done without a fixed version. */
  no_fix_advice?: NoFixAdvice | null;
}

export interface NoFixAdvice {
  /** The packages come with the application the group is on: only its upgrade changes them. */
  bundled?: NoFixBundled | null;
  sections: NoFixSection[];
}

export interface NoFixBundled {
  app: string;
  app_version?: string;
  app_dir?: string;
  /** The application's newest release, when release data has one newer than app_version. */
  latest_version?: string;
  text: string;
  /** Show which top-level dependency pulls each package in. */
  commands?: string[] | null;
}

export interface NoFixSection {
  /** renamed, unmaintained or no_fix_yet. */
  kind: string;
  title: string;
  /** Distinct issues across its packages. */
  issues: number;
  /** On an unmaintained section with a package past it: the risk policy's cutoff in months. */
  unmaintained_months?: number;
  items: NoFixItem[];
}

export interface NoFixItem {
  component: string;
  version: string;
  issues: string[];
  text: string;
  move_to?: string;
  fixed_version?: string;
  deprecated?: string;
  last_release?: string;
  /** The advisory's own workaround, quoted as written. */
  workaround?: string;
  workaround_source?: string;
  bundled?: boolean;
}

export interface FixPlace {
  group_id: string;
  asset_id: number;
  asset_name: string;
  asset_kind: string;
  app_dir?: string;
  environment: string;
  finding_count: number;
}

/** GET/PUT /settings/fix-grouping: one entry per fix (listing its places) or one per asset. */
export type FixGrouping = "fix" | "asset";

export interface FixGroupDetail {
  group: FixGroup;
  /** Paged with ?limit=&offset= on GET /fix-groups/{id}. */
  findings: List<Finding> | null;
  /** Its open issues by who they are assigned to, most first. */
  owners?: { user_email: string; team_name: string; count: number }[] | null;
}

export interface FixGroupSummary {
  groups: number;
  findings: number;
  by_kind: Record<string, { groups: number; findings: number }> | null;
  sos: number;
  fixable_findings: number;
  sos_findings?: number;
  /** Distinct CVE/advisory keys across all groups, when the server provides it. */
  unique_issues?: number;
  /** What needs a person now, and why the other groups are left out of that view. */
  focus?: FixFocus;
  /** Fixes by their most urgent issue (P1..P4). */
  by_priority?: Record<string, number> | null;
  /** Fixes with an active issue past its fix deadline. */
  overdue?: number;
  /** Fixes with a known exploited issue. */
  exploited?: number;
  /** P1 and P2 issues across all the fixes: what one fix's P1 and P2 issues are a share of. */
  urgent_findings?: number;
}

/** GET /fix-groups/work: where the work on one fix group stands. */
export interface FixWork {
  group_id: string;
  active: number;
  due: string | null;
  overdue: number;
  in_progress: number;
  regressed: number;
  owners: string[] | null;
  unassigned: number;
  mine: number;
  /** Open issues in a pending request to ignore them, waiting for security to decide. */
  awaiting_approval?: number;
}

/** GET/POST /saved-views: a person's own named filter on a page. */
export interface SavedView {
  id: number;
  page: string;
  name: string;
  query: string;
  created_at: string;
  updated_at: string;
}

/** Buckets of GET /fix-groups?bucket=, mirrors store.FixBuckets. */
export const FIX_BUCKETS = ["focus", "no_fix", "old_kernels", "non_production", "lower_priority"] as const;
export type FixBucket = (typeof FIX_BUCKETS)[number];

export interface FixFocus {
  groups: number;
  findings: number;
  hidden: Partial<Record<FixBucket, { groups: number; findings: number }>> | null;
  assets: { asset_id: number; asset_name: string; groups: number; findings: number }[] | null;
}

// --- Stage 6: evidence report

export interface ReportException {
  finding_id: number;
  key: string;
  component: string;
  version: string;
  asset_id: number;
  asset_name: string;
  severity: string;
  priority: string;
  state: string;
  reason: string;
  mitigation: string;
  until: string | null;
  /** Evidence state: confirmed, needs_validation, stale, stale_intelligence, unknown. */
  verification?: string;
}

export interface ReportDrift {
  replica_id: number;
  replica_name: string;
  primary_id: number;
  primary_name: string;
  counts: Record<string, number> | null;
}

/** GET /reports/evidence: patch-management evidence for a period. */
export interface EvidenceReport {
  generated_at: string;
  from: string;
  to: string;
  assets: {
    total: number;
    by_kind: Record<string, number> | null;
    by_status: Record<string, number> | null;
    reboot_required: number;
  };
  coverage: { components: number; evaluation_gaps: number; coverage_problems: number };
  open: {
    total: number;
    by_severity: Record<string, number> | null;
    by_priority: Record<string, number> | null;
    known_exploited: number;
    end_of_life: number;
    overdue: number;
    overdue_by_priority: Record<string, number> | null;
    /** Open findings by evidence state (EVIDENCE_STATE_LABEL). */
    by_evidence?: Record<string, number> | null;
  };
  /** Findings remediated in the period (remediated plus removed). */
  resolved: {
    total: number;
    remediated?: number;
    removed?: number;
    within_sla: number;
    /** Fixes that had a fix-by date: the SLA's denominator (missing from older servers: use total). */
    with_deadline?: number;
    median_days: number | null;
    median_days_by_priority: Record<string, number> | null;
  };
  /** Findings closed in the period with nothing changed on the asset; not in resolved. */
  closed_not_remediation?: ClosedNotRemediation;
  exceptions: ReportException[] | null;
  drift: ReportDrift[] | null;
  /** Present when the report was shortened in trial mode. */
  trial?: ReportTrial;
}

// --- Enrollment: one-time install codes for new servers (admin)

export interface Enrollment {
  id: number;
  prefix: string;
  label: string;
  environment: string;
  app_dirs: string[];
  discover_apps: boolean;
  uses_left: number;
  created_by: string;
  created_at: string;
  expires_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
  /** Hosts enrolled with the code land in this project. */
  project_id?: number | null;
  /** A fleet code (up to 1,000 servers, up to 90 days). */
  fleet?: boolean;
  /** How many servers it could enroll when made; null for older codes. */
  max_uses?: number | null;
}

/** GET /enrollments/{id}/uses: one host that used a code. */
export interface EnrollmentUse {
  id: number;
  hostname: string;
  remote_addr: string;
  used_at: string;
  token_prefix: string;
  token_revoked: boolean;
}

/** GET /integrations/digitalocean. The token itself is never returned. */
export interface DigitalOceanStatus {
  connected: boolean;
  connected_at: string | null;
  secrets_enabled: boolean;
}

/** GET /integrations/digitalocean/droplets: a droplet and its coverage. */
export interface FleetMachine {
  id: number;
  name: string;
  status: string;
  region: string;
  image: string;
  tags: string[];
  public_ipv4: string;
  private_ipv4: string;
  public_ipv6: string;
  coverage: "reporting" | "enrolled" | "not_covered";
  match?: "hostname" | "address";
  asset_id?: number;
  asset_name?: string;
  last_seen?: string;
  enrolled_as?: string;
}

export interface FleetMachines {
  items: FleetMachine[];
  total: number;
  covered: number;
  truncated: boolean;
}

/** POST /enrollments: the code is returned only here, once. */
export interface EnrollmentCreated {
  enrollment: Enrollment;
  code: string;
}

// --- Onboarding (0.9): the first-run flow, the waiting screen, invitations

export type OnboardingState = "new" | "skipped" | "done";

/** GET /onboarding (admins). Each step is read from what exists. */
export interface Onboarding {
  state: OnboardingState;
  /** Open the first-run flow: state new and no assets yet. */
  show_flow: boolean;
  has_assets: boolean;
  project_id: number;
  project: Project | null;
  /** assistant: someone connected an AI assistant to the organisation. */
  steps: { project: boolean; asset: boolean; notifications: boolean; invite: boolean; assistant: boolean };
}

/** GET /onboarding/results: an asset the waiting screen reports on. */
export interface FirstResult {
  id: number;
  name: string;
  kind: string;
  environment: string;
  created_at: string;
  last_seen: string | null;
  /** Its first complete report has been checked: the counts are final. */
  checked: boolean;
  packages: number;
  issues: number;
  /** Fixes that matter now (SOS or P1 with a fix, in production). */
  fixes_now: number;
}

/** One project (and its assets, including later ones) or asset an invitation gives access to. */
export interface InvitationGrant {
  /** "team": only in dropped, a team deleted before the link was used. */
  kind: "project" | "asset" | "team";
  project_id: number | null;
  asset_id: number | null;
  role: UserRole;
  /** The current name; as it was when invited if it has been deleted since. */
  name: string;
  /** Accepting now would give it. */
  available: boolean;
  /** Why not: archived, merged, deleted, or changed (while accepting). */
  unavailable?: "archived" | "merged" | "deleted" | "changed";
}

/**
 * "organisation": role on all projects and assets. "specific": grants.
 * "project": one project and role, from before invitations had grants.
 */
/** A team an invitation adds the person to, with what it can see now. */
export interface InvitationTeam {
  team_id: number | null;
  name: string;
  /** False when the team was deleted since. */
  available: boolean;
  access: InvitationGrant[];
}

export type InvitationScope = "organisation" | "specific" | "project";

export interface Invitation {
  id: number;
  email: string;
  name: string;
  /** Only on invitations made before grants existed (scope "project"). */
  project_id: number | null;
  project_name: string;
  /** Organisation-wide role (or the old single project's); empty with grants. */
  role: UserRole | "";
  scope: InvitationScope;
  grants: InvitationGrant[];
  teams?: InvitationTeam[];
  prefix: string;
  created_at: string;
  expires_at: string;
  emailed_at: string | null;
  accepted_at: string | null;
  revoked_at: string | null;
  status: "pending" | "accepted" | "revoked" | "expired";
}

/** POST /invitations. link is there only when the email was not sent. */
export interface InvitationCreated {
  invitation?: Invitation;
  emailed?: boolean;
  link?: string;
  email_problem?: string;
  /** The person was already a member: the grants were given at once. */
  granted?: boolean;
  grant?: Grant;
  grants?: Grant[];
  /** Their earlier open invitations, now replaced (withdrawn). */
  replaced?: number[];
}

/** POST /invitations/preview, for the person following the link. */
export interface InvitationPreview {
  email: string;
  name: string;
  workspace: string;
  /** The project, when the invitation names exactly one. */
  project: string;
  /** Organisation-wide role, or the role on that one project; empty otherwise. */
  role: UserRole | "";
  invited_by: string;
  expires_at: string;
  account_exists: boolean;
  scope: InvitationScope;
  grants: InvitationGrant[];
  teams?: InvitationTeam[];
  /** False when every project and asset it named was archived, merged or deleted since. */
  usable: boolean;
}

/** POST /invitations/accept. */
export interface InvitationAccepted {
  workspace_id: number;
  /** The project to open (the invitation's only one), or 0. */
  project_id: number;
  scope: InvitationScope;
  grants: number;
  /** How many teams they joined. */
  teams?: number;
  /** What the invitation named but could not give any more. */
  dropped: InvitationGrant[];
  account_created: boolean;
  joined: boolean;
}

/** A Slack account linked to the signed-in person (GET /slack/links). */
export interface SlackLink {
  id: number;
  team_id: string;
  team_name: string;
  slack_user_id: string;
  slack_user_name: string;
  user_id: number;
  created_at: string;
  last_used_at: string | null;
}

/** POST /oauth/authorize/preview: an assistant asking to connect, and what the person may allow. */
export interface AssistantConsent {
  client: { id: string; name: string; client_uri: string; metadata_document: boolean; redirect_host: string };
  signed_in_as: string;
  workspace: { id: number; name: string };
  projects: Project[];
  /** The roles the person may give: up to their own. */
  roles: UserRole[];
  your_role: UserRole | "";
  access: Access;
  access_token_minutes: number;
  idle_days: number;
}

/** GET /assistants: an AI assistant connected with OAuth. */
export interface AssistantConnection {
  id: number;
  workspace_id: number;
  workspace_name: string;
  client_id: string;
  client_name: string;
  redirect_host: string;
  user_id: number;
  project_id: number | null;
  project_name: string;
  role: UserRole;
  /** "Allow changes": without it the assistant only reads. */
  allow_changes: boolean;
  created_at: string;
  last_used_at: string | null;
}

/** POST /slack/links/preview: the Slack account a one-time link would link. */
export interface SlackLinkPreview {
  team_id: string;
  team_name: string;
  slack_user_id: string;
  slack_user_name: string;
  expires_at: string;
  linked_to_you: boolean;
  linked_to_other: boolean;
}

// --- transport

export class ApiError extends Error {
  status: number;
  code: string;
  details: string[];
  /** The whole error object, for answers that carry more than a message. */
  data?: Record<string, unknown>;
  /** The call that failed, as "GET /billing", for error reports (clientErrors.ts). */
  request?: string;
  /** The whole answer, for refusals that carry more than the error object (the Open Source plan's per-repository reasons). */
  body?: unknown;
  /** Seconds the server asked us to wait (Retry-After on a 429), when it said. */
  retryAfter?: number;
  constructor(status: number, code: string, message: string, details: string[] = [], data?: Record<string, unknown>) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
    this.data = data;
  }
}

/**
 * The project chosen in the switcher. Every request carries it in the
 * X-Stackurity-Project header; the server applies it to Home, Fixes, Assets
 * and Activity data and ignores it elsewhere.
 */
let activeProject = 0;
export function setActiveProject(id: number) {
  activeProject = id > 0 ? id : 0;
}
export function getActiveProject(): number {
  return activeProject;
}

/**
 * Called when the server refuses the switcher's project (archived, or not
 * in this organisation after switching in another tab), so the switcher can
 * drop back to all projects and reload its list (#540).
 */
let onProjectUnknown: ((id: number) => void) | null = null;
export function setProjectUnknownHandler(fn: ((id: number) => void) | null) {
  onProjectUnknown = fn;
}

/** Called on any 401 so the app can drop back to the login screen. */
let onUnauthorized: (() => void) | null = null;
export function setUnauthorizedHandler(fn: (() => void) | null) {
  onUnauthorized = fn;
}

type Query = Record<string, string | number | boolean | undefined | null>;

export function qs(q?: Query): string {
  if (!q) return "";
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) {
    if (v === undefined || v === null || v === "") continue;
    p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : "";
}

async function request<T>(method: string, path: string, body?: unknown, opts?: { quiet401?: boolean; allProjects?: boolean }): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (method !== "GET") headers["X-Stackurity-CSRF"] = "1";
  if (activeProject > 0 && !opts?.allProjects) headers["X-Stackurity-Project"] = String(activeProject);
  // FormData: the browser sets multipart/form-data with its boundary.
  const form = typeof FormData !== "undefined" && body instanceof FormData;
  if (body !== undefined && !form) headers["Content-Type"] = "application/json";
  let res: Response;
  try {
    res = await fetch(`/api/v1${path}`, {
      method,
      headers,
      credentials: "same-origin",
      body: body === undefined ? undefined : form ? (body as FormData) : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "network", "Could not reach the Stackurity server. Check that it is running.");
  }
  // The project this request chose is not one the server lets us see: the
  // switcher's choice is stale. The server refused it before running the
  // handler, so asking again across all projects is safe for any method.
  const unknownProject = res.status === 404 ? Number(res.headers.get("X-Stackurity-Project-Unknown") ?? 0) : 0;
  if (unknownProject > 0 && headers["X-Stackurity-Project"] === String(unknownProject)) {
    if (activeProject === unknownProject) activeProject = 0;
    onProjectUnknown?.(unknownProject);
    return request<T>(method, path, body, { ...opts, allProjects: true });
  }
  if (res.status === 204) return undefined as T;
  let data: unknown = null;
  const text = await res.text();
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }
  if (!res.ok) {
    const err = (data as { error?: { code?: string; message?: string; details?: string[] } } | null)?.error;
    if (res.status === 401 && !opts?.quiet401 && onUnauthorized) onUnauthorized();
    const failed = new ApiError(
      res.status,
      err?.code ?? "http_" + res.status,
      err?.message ?? `Request failed (${res.status} ${res.statusText})`,
      err?.details ?? [],
      err as Record<string, unknown> | undefined,
    );
    failed.request = `${method} ${path}`;
    failed.body = data;
    const wait = Number(res.headers.get("Retry-After"));
    if (Number.isFinite(wait) && wait > 0) failed.retryAfter = wait;
    throw failed;
  }
  return data as T;
}

export const api = {
  get: <T>(path: string, q?: Query) => request<T>("GET", path + qs(q)),
  /** GET across every project, whatever the switcher says (settings, pickers). */
  getAll: <T>(path: string, q?: Query) => request<T>("GET", path + qs(q), undefined, { allProjects: true }),
  post: <T>(path: string, body?: unknown) => request<T>("POST", path, body ?? {}),
  /** POST multipart/form-data (file uploads); the browser adds the Content-Type and boundary. */
  postForm: <T>(path: string, form: FormData) => request<T>("POST", path, form),
  patch: <T>(path: string, body: unknown) => request<T>("PATCH", path, body),
  put: <T>(path: string, body: unknown) => request<T>("PUT", path, body),
  del: <T = void>(path: string, body?: unknown) => request<T>("DELETE", path, body),

  meta: () => request<Meta>("GET", "/meta"),
  orgSSO: () => request<OrgSSO>("GET", "/sso"),
  saveOrgSSO: (b: OrgSSOChange) => request<OrgSSO>("PUT", "/sso", b),
  /** existing_tokens is required when requiring single sign-on is switched on, and refused otherwise. */
  setOrgSSOState: (b: { enabled: boolean; require_sso: boolean; existing_tokens?: "keep" | "revoke" }) => request<OrgSSO>("PUT", "/sso/state", b),
  deleteOrgSSO: () => request<void>("DELETE", "/sso"),
  addOrgSSODomain: (domain: string) => request<OrgSSODomain>("POST", "/sso/domains", { domain }),
  verifyOrgSSODomain: (id: number) => request<OrgSSODomain>("POST", `/sso/domains/${id}/verify`),
  deleteOrgSSODomain: (id: number) => request<void>("DELETE", `/sso/domains/${id}`),
  discoverSSO: (email: string) => request<{ login_url: string; label: string }>("POST", "/auth/sso/discover", { email }, { quiet401: true }),
  me: () => request<Me>("GET", "/auth/me", undefined, { quiet401: true }),
  login: (email: string, password: string) =>
    request<User & { mfa_required?: boolean; methods?: MfaSignInMethod[] }>("POST", "/auth/login", { email, password }, { quiet401: true }),
  setup: (b: { setup_token: string; email: string; name: string; password: string }) =>
    request<User>("POST", "/setup", b, { quiet401: true }),
  logout: () => request<void>("POST", "/auth/logout", undefined, { quiet401: true }),
  usage: () => request<AssetUsage>("GET", "/usage", undefined, { allProjects: true }),
  updateWorkspace: (id: number, b: WorkspaceUpdate) => request<Workspace>("PATCH", `/admin/workspaces/${id}`, b),
  myEmailPreferences: () => request<EmailPreferences>("GET", "/auth/email-preferences"),
  setMyEmailPreferences: (b: EmailPreferencesChange) => request<EmailPreferences>("PUT", "/auth/email-preferences", b),
  linkEmailPreferences: (token: string) => request<EmailPreferences>("POST", "/email/preferences", { token }, { quiet401: true }),
  updateLinkEmailPreferences: (token: string, b: EmailPreferencesChange) =>
    request<EmailPreferences>("POST", "/email/preferences/update", { token, ...b }, { quiet401: true }),
  signup: (b: {
    email: string;
    name: string;
    organisation: string;
    password: string;
    turnstile_token: string;
    accept_terms: true;
    email_notice_version?: string;
    /** Where the person came from, such as badge-<slug> from a trust page (counted by the hosted edition). */
    ref?: string;
  }) =>
    request<{ status: string }>("POST", "/signup", b, { quiet401: true }),
  verifySignup: (token: string) => request<{ workspace_id: number }>("POST", "/signup/verify", { token }, { quiet401: true }),
  requestCommunityKey: (b: { email: string; name: string; company: string; turnstile_token: string; accept_terms: true }) =>
    request<{ status: string }>("POST", "/community-keys", b, { quiet401: true }),
  verifyCommunityKey: (token: string) =>
    request<{ key: string; key_id: string; email: string }>("POST", "/community-keys/verify", { token }, { quiet401: true }),
  /** Self-hosted: start "Get a free key"; the browser then goes to url (Stackurity Cloud). */
  startKeyLink: () => request<{ url: string; expires_at: string }>("POST", "/admin/license/link"),
  /** Self-hosted: install the key Stackurity Cloud sent back with its state. */
  claimKeyLink: (key: string, state: string) => request<LicenseInfo>("POST", "/admin/license/link/claim", { key, state }),
  /** Stackurity Cloud: check where a self-hosted server's key would go. */
  previewKeyLink: (b: KeyLinkRequest) => request<KeyLinkPreview>("POST", "/community-keys/link/preview", b),
  /** Stackurity Cloud: issue the key for the signed-in person and get the address that takes it back. */
  confirmKeyLink: (b: KeyLinkRequest) => request<KeyLinkPreview & { redirect: string; key_id: string }>("POST", "/community-keys/link/confirm", b),
  socialSignupPreview: (token: string) => request<SocialSignupPreview>("POST", "/signup/social/preview", { token }, { quiet401: true }),
  // ref: no longer sent (the server keeps it since the start URL); still accepted by the server for old pages.
  socialSignup: (b: { token: string; name: string; organisation: string; accept_terms: true; email_notice_version?: string; ref?: string }) =>
    request<{ workspace_id: number; next: string }>("POST", "/signup/social", b, { quiet401: true }),
  confirmSocialLink: (token: string) =>
    request<User & { mfa_required?: boolean; methods?: MfaSignInMethod[] }>("POST", "/auth/social/confirm", { token }, { quiet401: true }),
  socialConnections: () => request<{ providers: SocialConnection[]; has_password: boolean }>("GET", "/auth/social"),
  connectSocial: (provider: string, password: string) =>
    request<{ redirect_url: string }>("POST", `/auth/social/${encodeURIComponent(provider)}/link`, { password }),
  disconnectSocial: (provider: string) => request<void>("DELETE", `/auth/social/${encodeURIComponent(provider)}`),
};

/**
 * Polls GET /jobs/{id} until the job is done or failed (or the timeout
 * passes). Resolves with the final job, or null on timeout.
 */
export async function waitForJob(id: number, opts: { intervalMs?: number; timeoutMs?: number; signal?: AbortSignal } = {}): Promise<Job | null> {
  const interval = opts.intervalMs ?? 2000;
  const deadline = Date.now() + (opts.timeoutMs ?? 10 * 60_000);
  while (Date.now() < deadline) {
    if (opts.signal?.aborted) return null;
    const j = await api.get<Job>(`/jobs/${id}`);
    if (j.done_at || j.failed_at) return j;
    await new Promise((r) => setTimeout(r, interval));
  }
  return null;
}

/** GET /owner-rules coverage: how every open issue got its owner. */
export interface OwnerCoverage {
  open: number;
  by_rule: number;
  by_hand: number;
  unassigned: number;
}

// --- policy gates (docs/policy-gates.md)

export type GateKind = "known_exploited" | "end_of_life" | "finding_age" | "leaked_key";
export type GateMode = "off" | "warn" | "enforce";

export interface GateFilters {
  asset_kinds: string[];
  /** "production" stands for the risk policy's production environments. */
  environments: string[];
  exposure: "any" | "exposed" | "";
  tags: string[];
}

/** One policy gate. params depend on kind (docs/policy-gates.md, Rules). */
export interface GatePolicy {
  id: number;
  name: string;
  description: string;
  kind: GateKind;
  params: Record<string, unknown> | null;
  filters: GateFilters;
  mode: GateMode;
  owner_project_id: number | null;
  owner_asset_id: number | null;
  /** Set on a project's or asset's edited copy of an inherited policy. */
  inherits_policy_id: number | null;
  rule_version: number;
  created_by_name: string;
  created_at: string;
  updated_by_name: string;
  updated_at: string;
}

/** GET /gate-policies: a policy with the projects and assets it is turned off for. */
export interface GatePolicyItem extends GatePolicy {
  off_projects: number[];
  off_assets: number[];
}

export interface GatePolicyList extends List<GatePolicyItem> {
  kinds?: GateKind[];
  modes?: GateMode[];
}

/** What a person sets on a policy (POST and PUT). */
export interface GatePolicyRequest {
  name: string;
  description: string;
  kind: GateKind;
  params: Record<string, unknown>;
  filters: GateFilters;
  mode: GateMode;
}

/** GET /gate-policies/violations: one violation, computed now. */
export interface GateViolation {
  policy_id: number;
  policy_name: string;
  mode: GateMode;
  kind: GateKind;
  asset_id: number;
  asset_name: string;
  reason: string;
  finding_id?: number;
  leak_id?: number;
  /** Name and version; empty for a leaked key. */
  component: string;
  key: string;
  /** A dashboard path: the finding, or the asset's leaked keys. */
  link: string;
  violation_key: string;
}

export type GateExceptionTarget = "asset" | "component" | "finding";
/** An approved exception past its expiry is reported as ended (end_reason expired). */
export type GateExceptionStatus = "pending" | "approved" | "declined" | "ended";

/** GET /gate-policies/exceptions: one exception to a policy gate (docs/policy-gates.md, Exceptions). */
export interface GateException {
  id: number;
  policy_id: number;
  policy_name: string;
  rule_version: number;
  target_kind: GateExceptionTarget;
  asset_id: number;
  asset_name: string;
  finding_id?: number | null;
  leak_id?: number | null;
  component_key?: string;
  /** What it covers, in words: an advisory and component, a leaked key, or a component. Empty for the whole asset. */
  target_label: string;
  reason: IgnoreReason;
  note: string;
  status: GateExceptionStatus;
  requested_by_id: number | null;
  requested_by: string;
  requested_at: string;
  requested_expires_at: string | null;
  decided_by_id: number | null;
  decided_by: string;
  decided_at: string | null;
  decision_note: string;
  expires_at: string | null;
  ended_at: string | null;
  ended_by: string;
  end_reason: "" | "expired" | "revoked" | "fixed";
  end_note: string;
}

export interface GateExceptionList extends List<GateException> {
  /** Security or admin, on the organisation or through a grant: may decide (on assets where they hold it). */
  can_decide: boolean;
  /** The licensed workflow: the person who asked may not decide their own request. */
  second_approver?: boolean;
}

/** POST /gate-policies/exceptions. */
export interface GateExceptionRequest {
  policy_id: number;
  asset_id: number;
  target_kind: GateExceptionTarget;
  finding_id?: number;
  leak_id?: number;
  component_key?: string;
  reason: IgnoreReason;
  note: string;
  expires_at?: string;
}

/** A policy a project or asset inherits, and what it did with it here. */
export interface InheritedGatePolicy extends GatePolicy {
  from: "organisation" | "project";
  state: "on" | "off" | "edit";
  copy_id?: number;
}

/** GET /projects/{id}/gate-policies and /assets/{id}/gate-policies. */
export interface ScopeGatePolicies {
  scope: { kind: "project" | "asset"; id: number; name: string; project_ids: number[] | null };
  can_manage: boolean;
  inherited: InheritedGatePolicy[];
  policies: GatePolicy[];
}

/** A threat notice's verdict (docs/threat-notices.md). */
export type ThreatVerdict = "found" | "covered" | "needs_connection" | "upgrade";

/** GET /threat-notices: one notice about a threat, with the caller's banner state. */
export interface ThreatNotice {
  id: number;
  threat_id: string;
  name: string;
  kind: "attack_tool" | "exploited_vuln" | "disclosed_vuln" | "campaign" | "practice";
  severity: string;
  summary: string;
  sources: string[];
  min_version: string;
  verdict: ThreatVerdict;
  notified_verdict: ThreatVerdict;
  findings: number;
  assets: number;
  connected: Record<string, number>;
  missing: string[];
  missing_connections: { connection: string; label: string; required: boolean; checks: string; help: string }[];
  /** The notice in words: the same as the email. */
  title: string;
  lines: string[];
  /** The banner's one button; null when nothing needs doing. */
  action: { label: string; link: string } | null;
  created_at: string;
  updated_at: string;
  banner_at: string;
  email_at: string | null;
  email_result: "" | "sent" | "no_mailer" | "no_recipients" | "failed";
  channels_at: string | null;
  channels_queued: number;
  /** You hid the banner for the current verdict. */
  dismissed: boolean;
}

// Website checks (docs/website-check.md).
export interface SiteCheckIssue {
  id: string;
  aliases?: string[];
  summary?: string;
  severity: string;
  score?: number;
  known_exploited: boolean;
  fixed_in?: string;
}
export interface SiteCheckSoftware {
  name: string;
  version: string;
  kind: "server" | "cms" | "plugin" | "library";
  where: string;
  ecosystem?: string;
  package?: string;
  lifecycle?: string;
  issues: SiteCheckIssue[];
  end_of_life: { product: string; cycle: string; ended: boolean; eol_date?: string; latest?: string; link?: string } | null;
  coverage?: string;
}
export interface SiteCheckFinding {
  id: string;
  severity: "critical" | "high" | "medium" | "low";
  category: string;
  title: string;
  detail: string;
  fix: string;
  where?: string[];
}
export interface SiteCheckReport {
  url: string;
  final_url: string;
  host: string;
  checked_at: string;
  status: number;
  tls: { version: string; issuer: string; subject: string; not_after: string; days_left: number; outdated: boolean } | null;
  software: SiteCheckSoftware[];
  headers: { name: string; present: boolean; advice?: string }[];
  /** Absent on reports stored before findings were added. */
  findings?: SiteCheckFinding[];
  summary: {
    software: number;
    issues: number;
    critical: number;
    high: number;
    known_exploited: number;
    end_of_life: number;
    headers_missing: number;
    findings?: number;
  };
  /** A to F with the deductions behind it. Absent on reports stored before grades were added. */
  grade?: SiteCheckGrade;
  notes: string[];
}
export interface SiteCheckGrade {
  letter: "A" | "B" | "C" | "D" | "F";
  score: number;
  deductions: { what: string; severity: string; points: number }[];
}
export interface SiteCheck {
  id: number;
  url: string;
  final_url: string;
  host: string;
  issues: number;
  known_exploited: number;
  end_of_life: number;
  created_by_name: string;
  via_api: boolean;
  created_at: string;
}
export interface SiteCheckWithReport extends SiteCheck {
  report: SiteCheckReport;
}
export const siteChecks = {
  list: () => api.get<{ items: SiteCheck[]; total: number }>("/site-checks", { limit: "50" }),
  get: (id: number) => api.get<SiteCheckWithReport>(`/site-checks/${id}`),
  run: (url: string) => api.post<SiteCheckWithReport>("/site-checks", { url }),
};
