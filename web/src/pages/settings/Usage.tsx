import { Link } from "react-router";
import { api, type AssetUsage, type PlanRuleKind, type PlanUsage, type RefusedAsset } from "../../api";
import { useAuth } from "../../auth";
import { useLoad } from "../../hooks";
import { Table, type Column } from "../../components/Table";
import { Card, EmptyState, ErrorBox, Loading, Notice, PageHeader, RelativeTime } from "../../components/ui";
import { absTime } from "../../format";
import { channelWord, limitOf, PLAN_LIMIT_WORDS } from "../../components/PlanLimit";
import { pickedReposWords, repoNames } from "../../ossPlan";

/** Plain words for asset kinds, as people count them. */
export const KIND_WORDS: Record<string, string> = {
  host: "Servers",
  application: "Applications",
  repository: "Repositories",
  image: "Container images",
  cluster: "Kubernetes clusters",
  managed_service: "Cloud services",
  sbom: "SBOMs",
  workload: "Kubernetes workloads",
};

/** Monitored assets (or, with noun, projects) against a limit, as a bar. */
export function UsageMeter({ used, limit, noun = "monitored assets" }: { used: number; limit: number | null; noun?: string }) {
  if (limit === null) {
    return (
      <p className="usage-figure">
        <strong>{used}</strong> {noun}. <span className="muted">No limit.</span>
      </p>
    );
  }
  const pct = limit > 0 ? Math.min(100, Math.round((used / limit) * 100)) : 100;
  const full = used >= limit;
  return (
    <div className="usage-meter">
      <p className="usage-figure">
        <strong>{used}</strong> of {limit} {noun}
        {full ? ": the limit is reached" : ""}
      </p>
      <div
        className={`meter${full ? " meter-full" : pct >= 80 ? " meter-near" : ""}`}
        role="meter"
        aria-valuemin={0}
        aria-valuemax={limit}
        aria-valuenow={used}
        aria-label={`${noun[0].toUpperCase()}${noun.slice(1)} against the limit`}
      >
        <span style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}

/**
 * Monitored assets on a plan that monitors picked repositories only (the
 * Open Source plan): its limit is the number picked, so no meter.
 */
export function PickedReposFigure({ count, onBillingPage = false }: { count: number; onBillingPage?: boolean }) {
  return (
    <p className="usage-figure">
      {pickedReposWords(count)}{" "}
      {onBillingPage ? (
        <span className="muted">Pick more in the Open Source plan section below.</span>
      ) : (
        <>
          <Link to="/settings/billing">Pick more</Link> under Plan and billing.
        </>
      )}
    </p>
  );
}

const refusedColumns: Column<RefusedAsset>[] = [
  { key: "kind", header: "Kind", cell: (r) => KIND_WORDS[r.kind] ?? r.kind },
  { key: "name", header: "Name", cell: (r) => <span className="break cell-name">{r.name}</span> },
  { key: "source", header: "Sent by", cell: (r) => <span className="break">{r.source || <span className="muted">unknown</span>}</span> },
  {
    key: "why",
    header: "Why",
    cell: (r) => <span className="small">{r.reason ? r.reason : <span className="muted">the asset limit was reached</span>}</span>,
  },
  { key: "attempts", header: "Attempts", cell: (r) => r.attempts, numeric: true },
  { key: "last", header: "Last tried", cell: (r) => <RelativeTime iso={r.last_refused_at} /> },
];

/** Settings, Usage (admins): monitored assets against the organisation's limit. */
export function UsagePage() {
  const { meta } = useAuth();
  const res = useLoad(() => api.usage(), []);
  const u = res.data;
  return (
    <>
      <PageHeader
        title="Usage"
        sub="How many assets and projects this organisation has, and its limits. At a limit new ones are refused; everything already here is kept and checked."
        actions={
          meta?.billing ? (
            <Link className="btn" to="/settings/billing">
              Plan and billing
            </Link>
          ) : undefined
        }
      />
      <ErrorBox error={res.error} title="Could not load usage" />
      {!u && !res.error && <Loading />}
      {u && <UsageDetails u={u} />}
    </>
  );
}

export function UsageDetails({ u }: { u: AssetUsage }) {
  // A plan that monitors some kinds or repositories only (the Open Source plan).
  const planOnly = !!(u.plan?.allowed_asset_kinds || u.plan?.allowed_repositories);
  const kinds = Object.entries(u.by_kind)
    .filter(([, n]) => n > 0)
    .sort((a, b) => b[1] - a[1]);
  return (
    <>
      {u.read_only && (
        <Notice kind="warn">
          <strong>This organisation is read-only</strong> since {absTime(u.read_only.since)}. {u.read_only.reason} Nothing new is collected and no
          notifications are sent.
        </Notice>
      )}
      {u.report_mode === "trial" && (
        <Notice kind="info">Reports and exports are trial versions: each list shows its first rows, with a watermark.</Notice>
      )}
      <Card title="Monitored assets" description="Every server, application, repository, image and cloud service Stackurity checks counts towards your plan's limit.">
        {u.plan?.allowed_repositories ? <PickedReposFigure count={u.monitored} /> : <UsageMeter used={u.monitored} limit={u.limit} />}
        {kinds.length > 0 && (
          <dl className="usage-kinds">
            {kinds.map(([k, n]) => (
              <div key={k}>
                <dt>{KIND_WORDS[k] ?? k}</dt>
                <dd>{n}</dd>
              </div>
            ))}
          </dl>
        )}
        {u.stale > 0 && (
          <p className="small">
            <Link to="/assets?status=stale">
              {u.stale} stale {u.stale === 1 ? "asset" : "assets"}
            </Link>{" "}
            stopped reporting. Stale assets count until deleted. Delete assets you no longer run to make room.
          </p>
        )}
        {(u.plan_excluded ?? 0) > 0 && (
          <Notice kind="info">
            <strong>
              {u.plan_excluded} {u.plan_excluded === 1 ? "asset is" : "assets are"} not included in your plan
            </strong>{" "}
            (
            {Object.entries(u.plan_excluded_by_kind ?? {})
              .map(([k, n]) => `${n} ${(KIND_WORDS[k] ?? k).toLowerCase()}`)
              .join(", ")}
            ): nothing new is collected for {u.plan_excluded === 1 ? "it" : "them"}, {u.plan_excluded === 1 ? "it is" : "they are"} not checked
            against new advisories, no alerts are sent and {u.plan_excluded === 1 ? "it does" : "they do"} not count towards the limit. Everything
            already collected is kept, and {u.plan_excluded === 1 ? "it resumes" : "they resume"} when your plan includes{" "}
            {u.plan_excluded === 1 ? "it" : "them"} again.
          </Notice>
        )}
        <p className="small muted">
          Kubernetes workloads are not counted{u.workloads > 0 ? ` (${u.workloads} here)` : ""}: they come with their cluster and the images they
          run.
        </p>
      </Card>
      <Card title="Projects" description="Projects group assets for a team or product. Your plan may limit how many you can have.">
        <UsageMeter used={u.projects} limit={u.project_limit} noun="projects" />
        <p className="small muted">
          Archived projects are not counted. At the limit new projects are refused; existing ones are always kept.{" "}
          <Link to="/projects">Projects</Link>
        </p>
      </Card>
      {u.plan && <PlanUsageCard plan={u.plan} />}
      <Card
        title={planOnly ? "Assets refused" : "New assets refused at the limit"}
        description={
          planOnly
            ? "Assets that tried to report while the organisation was full, or that your plan does not include. Why says which; what was collected before is kept."
            : "Assets that tried to report while the organisation was full. Make room and they are added the next time they report."
        }
      >
        {u.refused.length === 0 ? (
          <EmptyState title="Nothing refused">
            {planOnly ? "Assets are refused when the organisation is at its limit, or when your plan does not include them." : "New assets are refused only when the organisation is at its limit."}
          </EmptyState>
        ) : (
          <>
            <p className="small muted">
              {u.refused_recently} tried in the last 7 days. Those refused at the limit are added automatically the next time they report, once there is room.
            </p>
            <Table caption="Refused assets" columns={refusedColumns} rows={u.refused} rowKey={(r) => `${r.kind}:${r.name}`} />
          </>
        )}
      </Card>
    </>
  );
}

/** Settings → Usage: every limit of the plan against what is used. */
function PlanUsageCard({ plan }: { plan: PlanUsage }) {
  const kinds = (Object.keys(PLAN_LIMIT_WORDS) as (PlanRuleKind | "members")[]).filter((k) => {
    const u = limitOf(plan, k);
    return u && u.limit !== null;
  });
  if (
    kinds.length === 0 &&
    plan.read_only_projects.length === 0 &&
    !plan.allowed_channel_kinds &&
    plan.sbom_imports.limit === null &&
    (plan.site_checks?.limit ?? null) === null &&
    !plan.check_again_cooldown_seconds &&
    !plan.api_requests_per_hour &&
    !plan.history_days &&
    !plan.inactive_pause_days &&
    !plan.allowed_asset_kinds &&
    !plan.allowed_repositories &&
    plan.evidence_pack !== false
  )
    return null;
  return (
    <Card
      title={plan.plan ? `What your ${plan.plan} plan includes` : "What your plan includes"}
      description="How many rules, channels and members your plan allows. At a limit only new ones are refused: everything you have keeps working."
    >
      {kinds.map((k) => {
        const u = limitOf(plan, k)!;
        return <UsageMeter key={k} used={u.used} limit={u.limit} noun={PLAN_LIMIT_WORDS[k]} />;
      })}
      {plan.sbom_imports.limit !== null && <UsageMeter used={plan.sbom_imports.used} limit={plan.sbom_imports.limit} noun="SBOM imports this month" />}
      {plan.site_checks && plan.site_checks.limit !== null && (
        <UsageMeter used={plan.site_checks.used} limit={plan.site_checks.limit} noun="website checks this month" />
      )}
      {(plan.check_again_cooldown_seconds > 0 || plan.api_requests_per_hour > 0 || plan.history_days > 0 || plan.inactive_pause_days > 0) && (
        <p className="small">
          {plan.check_again_cooldown_seconds > 0 && <>Check again: once every {cooldownWords(plan.check_again_cooldown_seconds)} for each asset. </>}
          {plan.api_requests_per_hour > 0 && (
            <>API requests: {plan.api_requests_per_hour.toLocaleString()} an hour (what agents and CI send is not counted).</>
          )}
          {plan.history_days > 0 && <> History: the last {plan.history_days} days of resolved issues are shown (everything is kept).</>}
          {plan.inactive_pause_days > 0 && (
            <> Paused after {plan.inactive_pause_days} days without anyone signing in, with two email reminders first.</>
          )}
        </p>
      )}
      {plan.allowed_channel_kinds && (
        <p className="small">Notification channels on this plan: {plan.allowed_channel_kinds.map(channelWord).join(", ")}.</p>
      )}
      <PlanAssetsNote plan={plan} />
      {plan.read_only_projects.length > 0 && (
        <Notice kind="warn">
          {plan.read_only_projects.length === 1 ? "One project is" : `${plan.read_only_projects.length} projects are`} over your plan's project
          limit, so {plan.read_only_projects.length === 1 ? "its" : "their"} assets collect nothing new (everything already there can still be
          viewed). Archive a project you no longer need{plan.next_plan ? `, or upgrade to ${plan.next_plan}` : ""}.
        </Notice>
      )}
    </Card>
  );
}

/** A cooldown in plain words: "hour", "10 minutes". */
export function cooldownWords(seconds: number): string {
  if (seconds % 3600 === 0) return seconds === 3600 ? "hour" : `${seconds / 3600} hours`;
  if (seconds % 60 === 0) return seconds === 60 ? "minute" : `${seconds / 60} minutes`;
  return `${seconds} seconds`;
}

/** What a plan that monitors some kinds of asset, or some repositories, only includes (the Open Source plan). */
export function PlanAssetsNote({ plan }: { plan: PlanUsage }) {
  const kinds = plan.allowed_asset_kinds;
  const repos = plan.allowed_repositories ? repoNames(plan.allowed_repositories) : null;
  if (!kinds && !repos && plan.evidence_pack !== false) return null;
  return (
    <div className="small">
      {kinds && (
        <p>
          Monitored on this plan: {kinds.length === 0 ? "nothing" : kinds.map((k) => (KIND_WORDS[k] ?? k).toLowerCase()).join(", ")}
          {repos ? " (the repositories below)" : ""}. Anything else is not collected, and what was collected before is kept
          {kinds.includes("host") ? "." : "; servers cannot be enrolled."}
        </p>
      )}
      {repos && (
        <p>
          Repositories: {repos.length === 0 ? "none" : repos.join(", ")}. <Link to="/settings/billing">Change them</Link> under Plan and billing.
        </p>
      )}
      {plan.evidence_pack === false && <p>The evidence report and evidence pack are not included.</p>}
    </div>
  );
}
