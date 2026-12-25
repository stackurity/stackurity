import { VERIFICATION, verificationOf } from "../resolution";
import type { ReactNode } from "react";
import { humanize } from "../format";
import { assetPlatform } from "../assetPlatform.ts";
import { PLATFORM_LOGOS, type PlatformLogo } from "../platformLogos.ts";
import { IconDocument, IconInventory, IconLayers, IconPackage } from "./Icons";

export type Tone =
  | "good"
  | "warn"
  | "bad"
  | "muted"
  | "info"
  | "crit"
  | "orange"
  | "p1"
  | "p2"
  | "p3"
  | "p4";

// Status words used across assets, coverage, inventory confidence and jobs.
const TONES: Record<string, Tone> = {
  ok: "good",
  checked: "good",
  confirmed: "good",
  done: "good",
  enabled: "good",
  active: "good",
  partial: "warn",
  inferred: "warn",
  pending: "warn",
  stale: "bad",
  removed: "muted",
  failed: "bad",
  unknown: "bad",
  error: "bad",
  revoked: "bad",
  disabled: "muted",
  unsupported: "muted",
  limited: "muted",
  skipped: "muted",
  low: "muted",
  expired: "muted",
  needs_validation: "warn",
  never_synced: "warn",
  resolved: "good",
  open: "bad",
};

export function toneFor(status: string): Tone {
  return TONES[status] ?? "info";
}

/** A status label. The text is always shown; colour is only a secondary cue. */
export function Badge({
  status,
  tone,
  label,
  title,
}: {
  status: string;
  tone?: Tone;
  label?: string;
  title?: string;
}) {
  const t = tone ?? toneFor(status);
  return (
    <span className={`badge badge-${t}`} title={title}>
      <span className="badge-dot" aria-hidden="true" />
      {label ?? humanize(status)}
    </span>
  );
}

export function Chip({
  children,
  title,
}: {
  children: ReactNode;
  title?: string;
}) {
  return (
    <span className="chip" title={title}>
      {children}
    </span>
  );
}

const SEVERITY_TONES: Record<string, Tone> = {
  critical: "crit",
  high: "bad",
  medium: "warn",
  low: "muted",
  none: "muted",
  unknown: "info",
};

export const SEVERITY_EXPLAINED: Record<string, string> = {
  none: "Scored with no impact (CVSS 0.0) by its source.",
  unknown:
    "No definitive severity: either no source rated it, or the installed version is not confirmed.",
};

/** Severity with optional CVSS-style score, e.g. "high 7.5", or a count, e.g. "3 high". */
export function SeverityBadge({
  severity,
  score,
  count,
}: {
  severity: string;
  score?: number | null;
  count?: number;
}) {
  const sev = severity || "unknown";
  return (
    <span
      className={`badge badge-${SEVERITY_TONES[sev] ?? "info"} sev`}
      title={SEVERITY_EXPLAINED[sev]}
    >
      <span className="badge-dot" aria-hidden="true" />
      {count !== undefined && `${count.toLocaleString()} `}
      {sev}
      {score !== null && score !== undefined && (
        <span className="sev-score">{score.toFixed(1)}</span>
      )}
    </span>
  );
}

export function KevBadge() {
  return (
    <span
      className="badge badge-crit kev"
      title="Listed in the CISA Known Exploited Vulnerabilities catalog"
    >
      Known exploited
    </span>
  );
}

export const VERIFICATION_EXPLAINED: Record<string, string> = {
  confirmed:
    "The installed version was read from an authoritative source (package database or lockfile) and falls in an affected range. This is not proof that it can be exploited on this asset.",
  needs_validation:
    "The match cannot be relied on yet: the installed version is not confirmed (inferred or low-confidence inventory), or the independent second check disagreed. Check the issue page for what is missing.",
  stale:
    "The asset's inventory is stale: the component was affected when last seen, but nothing has reported the asset recently.",
  unknown:
    "The evidence could not be classified: no confirmed version and no recorded source.",
  rejected: "A person marked this a false positive.",
};

export function VerificationBadge({ verification }: { verification: string }) {
  return (
    <Badge
      status={verification}
      title={VERIFICATION_EXPLAINED[verification]}
      label={verification.replace(/_/g, " ")}
    />
  );
}

const UPDATE_TONES: Record<string, Tone> = {
  patch: "muted",
  minor: "info",
  major: "warn",
};

export function UpdateBadge({ type }: { type: string | undefined }) {
  if (!type) return null;
  return (
    <Badge
      status={type}
      tone={UPDATE_TONES[type] ?? "info"}
      label={`${type} update`}
      title={`A newer ${type} release is available`}
    />
  );
}

// --- Stage 3: priority, SOS, workflow state

// Priority badges have their own colour tokens (--p1 … --p4 in styles.css).
const PRIORITY_TONES: Record<string, Tone> = {
  P1: "p1",
  P2: "p2",
  P3: "p3",
  P4: "p4",
};
const PRIORITY_TITLES: Record<string, string> = {
  P1: "P1: act immediately",
  P2: "P2: high priority",
  P3: "P3: medium priority",
  P4: "P4: low priority",
};

export function PriorityBadge({
  priority,
  score,
}: {
  priority: string | undefined | null;
  score?: number | null;
}) {
  if (!priority) return <span className="muted small">no priority</span>;
  return (
    <span
      className={`badge badge-${PRIORITY_TONES[priority] ?? "info"} prio`}
      title={PRIORITY_TITLES[priority]}
    >
      {priority}
      {score !== undefined && score !== null && (
        <span className="sev-score">{score.toFixed(1)}</span>
      )}
    </span>
  );
}

export function SosBadge({ rule }: { rule?: string }) {
  return (
    <span
      className="badge badge-crit sos"
      title={
        rule
          ? `SOS rule: ${rule}`
          : "Matches an SOS rule: needs urgent attention"
      }
    >
      SOS
      {rule && <span className="sr-only">: {rule}</span>}
    </span>
  );
}

const STATE_TONES: Record<string, Tone> = {
  new: "warn",
  acknowledged: "warn",
  in_progress: "info",
  suppressed: "muted",
  risk_accepted: "muted",
  resolved: "good",
  mixed: "info",
};

export const STATE_EXPLAINED: Record<string, string> = {
  new: "Nobody has acknowledged it yet",
  acknowledged: "Someone has seen it; the fix deadline still applies",
  in_progress: "A fix is being worked on",
  suppressed: "Hidden until the expiry date (security decision)",
  risk_accepted:
    "Risk formally accepted until the expiry date (security decision)",
};

export function StateBadge({ state }: { state: string | undefined | null }) {
  const s = state || "new";
  return (
    <Badge
      status={s}
      tone={STATE_TONES[s] ?? "info"}
      label={s === "suppressed" ? "snoozed" : s.replace(/_/g, " ")}
      title={STATE_EXPLAINED[s]}
    />
  );
}

// --- 0.7: the seven states shown to people
// A state is not urgency (priority, SOS and deadlines are): only Regressed is red. See web/UI-PATTERNS.md.

const DISPLAY_STATE: Record<
  string,
  { label: string; tone: Tone; title: string }
> = {
  new: { label: "New", tone: "warn", title: "Nobody has looked at it yet" },
  to_do: {
    label: "To do",
    tone: "warn",
    title: "Someone has seen it; the fix deadline still applies",
  },
  in_progress: {
    label: "In progress",
    tone: "info",
    title: "A fix is being worked on",
  },
  fixed: {
    label: "Fixed",
    tone: "good",
    title: "The latest check no longer finds it",
  },
  regressed: {
    label: "Regressed",
    tone: "crit",
    title: "It was fixed and came back on this asset",
  },
  snoozed: {
    label: "Snoozed",
    tone: "muted",
    title: "Hidden for now; it comes back on its own",
  },
  accepted: {
    label: "Accepted",
    tone: "muted",
    title: "Ignored by a security decision, with a reason",
  },
};

export const IGNORE_REASON_LABEL: Record<string, string> = {
  accepted_risk: "Accepted risk",
  false_positive: "False positive",
  mitigated: "Mitigated",
  no_fix: "No fix",
};

/** The display state of a finding, from display_state or, for older servers, its stored state. */
export function displayStateOf(f: {
  display_state?: string;
  status?: string;
  state?: string;
  regressed_at?: string | null;
}): string {
  if (f.display_state) return f.display_state;
  if (f.status && f.status !== "open") return "fixed";
  switch (f.state) {
    case "suppressed":
      return "snoozed";
    case "risk_accepted":
      return "accepted";
    case "acknowledged":
      return f.regressed_at ? "regressed" : "to_do";
    case "in_progress":
      return "in_progress";
  }
  return f.regressed_at ? "regressed" : "new";
}

/**
 * One chip for a finding's state: New, To do, In progress, Fixed, Regressed,
 * Snoozed or Accepted. With detail, Accepted says why and Snoozed or
 * Accepted say when they wait for a fix.
 */
export function FindingStateBadge({
  f,
  detail,
}: {
  f: {
    display_state?: string;
    status?: string;
    state?: string;
    regressed_at?: string | null;
    until_fix?: boolean;
    ignore_reason?: string;
  };
  detail?: boolean;
}) {
  const s = displayStateOf(f);
  const d = DISPLAY_STATE[s] ?? {
    label: s.replace(/_/g, " "),
    tone: "info" as Tone,
    title: "",
  };
  let label = d.label;
  if (detail && s === "accepted" && f.ignore_reason)
    label += `: ${IGNORE_REASON_LABEL[f.ignore_reason] ?? f.ignore_reason}`;
  const waits = (s === "snoozed" || s === "accepted") && f.until_fix;
  if (detail && waits) label += ", until a fix ships";
  const title = waits
    ? `${d.title}. It comes back when a fixed version exists.`
    : d.title;
  return (
    <Badge status={`state-${s}`} tone={d.tone} label={label} title={title} />
  );
}

export function EscalationBadge({
  level,
}: {
  level: number | undefined | null;
}) {
  if (!level) return null;
  if (level >= 2)
    return (
      <Badge
        status="fix_overdue"
        tone="crit"
        label="Fix overdue"
        title="The fix deadline has passed"
      />
    );
  return (
    <Badge
      status="ack_overdue"
      tone="bad"
      label="Ack overdue"
      title="The acknowledgement deadline has passed"
    />
  );
}

const ASSET_KIND_TEXT: Record<string, string> = {
  host: "host",
  repository: "repository",
  image: "image",
  application: "application",
  managed_service: "managed service",
  sbom: "SBOM",
  cluster: "cluster",
  workload: "workload",
};

/** An asset's kind; label replaces the usual text ("Nomad workload" for a cluster or workload on another orchestrator). */
export function AssetKindBadge({
  kind,
  label,
}: {
  kind: string;
  label?: string | null;
}) {
  return (
    <Badge
      status={kind}
      tone={kind === "managed_service" || kind === "cluster" ? "info" : "muted"}
      label={label || (ASSET_KIND_TEXT[kind] ?? kind.replace(/_/g, " "))}
    />
  );
}

/** A brand's official mark in the text colour, sized to the text. */
export function PlatformMark({ logo }: { logo: PlatformLogo }) {
  return (
    <svg
      className="platform-mark"
      viewBox="0 0 24 24"
      width="16"
      height="16"
      aria-hidden="true"
      focusable="false"
    >
      <path fill="currentColor" d={PLATFORM_LOGOS[logo]} />
    </svg>
  );
}

/**
 * An asset's kind with what it runs on or lives in: the Ubuntu mark and
 * "Ubuntu 24.04" over "host", GitHub over "repository". When the collector
 * said nothing more, a plain icon and the kind.
 */
export function AssetKindCell({
  asset,
}: {
  asset: {
    kind: string;
    provider?: string;
    attributes: Record<string, string> | null;
  };
}) {
  const p = assetPlatform(asset);
  const kind = ASSET_KIND_TEXT[asset.kind] ?? asset.kind.replace(/_/g, " ");
  if (!p) {
    // Nothing more is known: a plain line icon and the kind, laid out the same.
    const Icon =
      asset.kind === "host"
        ? IconInventory
        : asset.kind === "repository"
          ? IconLayers
          : asset.kind === "sbom"
            ? IconDocument
            : IconPackage;
    return (
      <span className="asset-kind">
        <span className="platform-mark">
          <Icon size={16} />
        </span>
        <span className="asset-kind-platform">
          {kind.charAt(0).toUpperCase() + kind.slice(1)}
        </span>
      </span>
    );
  }
  const sub = p.cloud ? `${kind} · ${p.cloud}` : kind;
  return (
    <span className="asset-kind" title={`${p.label} · ${sub}`}>
      {p.logo ? (
        <PlatformMark logo={p.logo} />
      ) : (
        <span className="platform-mark">
          <IconPackage size={16} />
        </span>
      )}
      <span className="asset-kind-text">
        <span className="asset-kind-platform">{p.label}</span>
        <span className="small muted">{sub}</span>
      </span>
    </span>
  );
}

/** Whether an asset is reachable from outside: set by hand, reported by a
 * collector (Kubernetes Services, Ingresses, host ports), or inherited by an
 * image from the workloads running it. Nothing is shown when unknown. */
export function ExposureBadge({
  asset,
}: {
  asset: {
    exposed: boolean | null;
    internet_exposed: boolean | null;
    kind: string;
    attributes: Record<string, string> | null;
  };
}) {
  const at = asset.attributes ?? {};
  if (asset.exposed === null) {
    if (at.exposure === "unknown")
      return (
        <Badge
          status="exposure_unknown"
          tone="muted"
          label="exposure unknown"
          title="Services or Ingresses could not be read"
        />
      );
    return null;
  }
  if (!asset.exposed)
    return (
      <Badge
        status="internal"
        tone="muted"
        label="internal"
        title={
          asset.internet_exposed === false
            ? "Set by hand"
            : "Not reachable from outside the cluster"
        }
      />
    );
  const title =
    asset.internet_exposed === true
      ? "Set by hand"
      : at.exposed_via
        ? `Reachable from outside the cluster: ${at.exposed_via}`
        : asset.kind === "image"
          ? "Run by a workload that is reachable from outside its cluster"
          : "Reachable from outside";
  return <Badge status="exposed" tone="warn" label="exposed" title={title} />;
}

// --- Stage 6: operational signals

/** A Linux host running older code (kernel or libraries) than is installed. */
export function RebootBadge({ reason }: { reason?: string }) {
  return (
    <Badge
      status="reboot_required"
      tone="warn"
      label="Reboot pending"
      title={
        reason
          ? `Reboot needed: ${reason}`
          : "Running older code than is installed; a reboot is needed to load the updates"
      }
    />
  );
}

/** Software found outside the package manager (binary on disk). */
export function UnmanagedBadge({ title }: { title?: string }) {
  return (
    <Badge
      status="unmanaged"
      tone="info"
      label="outside package manager"
      title={title}
    />
  );
}

// --- Stage 7: applications discovered on hosts

/** Where an application's library was read from: its installed files or only a lockfile. */
export function AppSourceBadge({
  source,
  url,
  signature,
}: {
  source: string | undefined;
  url?: string;
  signature?: string;
}) {
  if (source === "installed")
    return (
      <Badge
        status="installed"
        tone="muted"
        label="installed"
        title="Read from the application's installed files"
      />
    );
  if (source === "lockfile")
    return (
      <Badge
        status="lockfile"
        tone="muted"
        label="from lockfile"
        title="Read from a lockfile only; the installed files were not found, so the deployed version may differ"
      />
    );
  if (source === "cdn")
    return (
      <Badge
        status="cdn"
        tone="muted"
        label="from CDN"
        title={`Loaded from a CDN address in the application's templates${url ? `: ${url}` : ""}`}
      />
    );
  if (source === "vendored")
    return (
      <Badge
        status="vendored"
        tone="muted"
        label="copied file"
        title="Read from the version banner of a library file kept in the application"
      />
    );
  if (source === "bundle")
    return (
      <Badge
        status="bundle"
        tone="muted"
        label="in bundle"
        title={`Found in compiled front-end output${signature ? ` by its ${signature}` : ""}; other code compiled into the bundle is not identifiable`}
      />
    );
  if (source === "source-map")
    return (
      <Badge
        status="source-map"
        tone="muted"
        label="from source map"
        title="Named with its version by a package path in a source map deployed next to a bundle"
      />
    );
  if (source === "flutter-build")
    return (
      <Badge
        status="flutter-build"
        tone="muted"
        label="Flutter build"
        title={`Read from the Flutter web build${signature ? ` (${signature})` : ""}; no vulnerability source covers the Flutter engine`}
      />
    );
  return null;
}

/** A library installed host-wide rather than in one application's directory. */
export function GlobalBadge() {
  return (
    <Badge
      status="global"
      tone="muted"
      label="global"
      title="Installed host-wide, shared by every application on the host"
    />
  );
}

const DRIFT_TONES: Record<string, Tone> = {
  behind: "warn",
  only_there: "warn",
  differs: "info",
  ahead: "muted",
  only_here: "muted",
};

export function DriftBadge({
  status,
  label,
  title,
}: {
  status: string;
  label: string;
  title?: string;
}) {
  return (
    <Badge
      status={status}
      tone={DRIFT_TONES[status] ?? "info"}
      label={label}
      title={title}
    />
  );
}

/** Verified closure: "Verified fixed", "Verified removed", "Disappeared (not verified)" or "Closed, not a fix", for a resolved finding. */
export function ClosureBadge({
  f,
}: {
  f: { status?: string; resolution_kind?: string };
}) {
  if (f.status !== "resolved") return null;
  const v = VERIFICATION[verificationOf(f.resolution_kind)];
  return (
    <Badge
      status={`closure-${verificationOf(f.resolution_kind)}`}
      tone={v.tone}
      label={v.label}
      title={v.title}
    />
  );
}
