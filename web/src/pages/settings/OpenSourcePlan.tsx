import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Link } from "react-router";
import { api, type AssetUsage } from "../../api";
import { useAuth } from "../../auth";
import { announcePlanChanged, useAction, useLoad } from "../../hooks";
import { Badge } from "../../components/Badge";
import { confirmAction } from "../../components/ConfirmDialog";
import { Card, CardFooter, CheckCard, ErrorBox, GoodToKnow, KeyValues, Notice } from "../../components/ui";
import {
  GRANT_STATUS_TONE,
  GRANT_STATUS_WORDS,
  TERMS_URL,
  appliedMessage,
  grantRepositories,
  initialSelection,
  needsGitHub,
  panelVisible,
  refusalOf,
  repoNote,
  toggle,
  whatStops,
  withRefusal,
  type OssApplyKind,
  type OssGrant,
  type OssRefusal,
  type OssStatus,
} from "../../ossPlan";

function day(iso: string | null | undefined): string {
  if (!iso) return "";
  return new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "long", year: "numeric" });
}

/**
 * Plan and billing: the Open Source plan (Stackurity Cloud). Hidden when the
 * program is off (GET /cloud/oss answers 404) or the organisation can neither
 * apply nor has had a grant.
 */
export function OpenSourcePlanCard({ onPlanChanged }: { onPlanChanged?: () => void } = {}) {
  const res = useLoad(() => api.get<OssStatus>("/cloud/oss"), []);
  const [s, setS] = useState<OssStatus | null>(null);
  useEffect(() => {
    if (res.data) setS(res.data);
  }, [res.data]);
  if (!panelVisible(s, res.error?.status === 404)) {
    // A program that is off, or a plan this organisation cannot have: say
    // nothing. Only when it should be there and failed, say so.
    if (res.error && res.error.status !== 404 && res.error.status !== 403) return <ErrorBox error={res.error} title="Could not load the Open Source plan" />;
    if (s && !s.available && s.grant === null && needsGitHub(s)) return <OpenSourceConnect s={s} />;
    return null;
  }
  const reload = () => {
    res.reload();
    // The plan this organisation is on changed: whatever shows it (the
    // Your plan card, the asset-limit banner) reads it again.
    onPlanChanged?.();
    announcePlanChanged();
  };
  return <OpenSourcePanel s={s!} onChanged={setS} reload={reload} />;
}

/** Not available because GitHub is not connected: the one step that opens it. */
function OpenSourceConnect({ s }: { s: OssStatus }) {
  return (
    <Card
      title="Open Source plan"
      description={`${s.plan.name} gives public open-source GitHub repositories Team features for free, for ${s.plan.months} months at a time.`}
    >
      <Notice kind="info">
        <Link to="/integrations">Connect GitHub</Link> with the Stackurity GitHub App and pick your public repositories there, then come back here.
      </Notice>
    </Card>
  );
}

function OpenSourcePanel({ s, onChanged, reload }: { s: OssStatus; onChanged: (s: OssStatus) => void; reload: () => void }) {
  const { can } = useAuth();
  const admin = can("admin");
  const g = s.grant;
  const active = g?.status === "active";
  const [selected, setSelected] = useState<string[]>(() => initialSelection(s));
  const [terms, setTerms] = useState(false);
  const [editing, setEditing] = useState(false);
  const [refusal, setRefusal] = useState<OssRefusal | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const usage = useLoad(() => api.usage().catch(() => null as AssetUsage | null), []);
  const apply = useAction();
  const cancel = useAction();
  const max = s.plan.max_repositories;
  const stops = whatStops(usage.data?.by_kind ?? {}, selected.length);
  const showForm = s.available && admin && (!active || editing || g?.renewable);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setDone(null);
    setRefusal(null);
    if (selected.length === 0 || !terms) return;
    // A second, explicit confirmation when something stops being collected
    // (servers, images, other kinds): nothing is deleted, but it goes quiet.
    if (stops.nonRepository > 0) {
      const ok = await confirmAction({
        title: "Stop collecting everything but these repositories?",
        message: `The Open Source plan monitors public repositories only. This organisation monitors ${stops.lines.join(", ")} now: nothing new is collected for ${
          stops.nonRepository === 1 ? "it" : "them"
        }, and agents cannot be enrolled.`,
        consequence: "What was collected is kept and can still be viewed. Choosing a paid plan later starts collecting again.",
        action: "Stop them and apply",
      });
      if (!ok) return;
    }
    const r = await apply.run(() =>
      api.post<{ grant: OssGrant; kind?: OssApplyKind }>("/cloud/oss/applications", { repositories: selected, accept_terms: true }),
    );
    if (!r) return;
    onChanged({ ...s, grant: r.grant });
    setEditing(false);
    setTerms(false);
    setDone(appliedMessage(r.kind, r.grant));
    reload();
  };
  useEffect(() => {
    if (apply.error) setRefusal(refusalOf(apply.error));
  }, [apply.error]);

  const doCancel = async () => {
    const ok = await confirmAction({
      title: "End the Open Source plan now?",
      message: "The organisation goes back to the plan it would otherwise have (its trial, or the Free plan), with that plan's limits.",
      consequence: "Its data is kept. You can apply again later while the repositories are eligible.",
      action: "End the plan",
      destructive: true,
      typeToConfirm: "end",
    });
    if (!ok) return;
    const r = await cancel.run(() => api.post<{ grant?: OssGrant }>("/cloud/oss/cancel", {}));
    if (r === undefined) return;
    if (r.grant) onChanged({ ...s, grant: r.grant });
    setDone("The Open Source plan has ended.");
    reload();
  };

  const repos = withRefusal(s.repositories, refusal);
  return (
    <Card
      title="Open Source plan"
      description={`Team features for free for public open-source GitHub repositories: up to ${max} repositories, ${s.plan.max_projects} projects${
        s.plan.max_members ? ` and ${s.plan.max_members} members` : ""
      }, for ${s.plan.months} months at a time. It monitors those repositories only.`}
      actions={
        active && admin ? (
          <button type="button" className="btn btn-sm btn-link-danger" onClick={() => void doCancel()} disabled={cancel.pending}>
            End plan
          </button>
        ) : undefined
      }
    >
      {done && <Notice kind="success">{done}</Notice>}
      <ErrorBox error={cancel.error} title="Could not end the plan" />
      {g && <GrantSummary g={g} />}
      {!s.available && s.reason && (
        <Notice kind="info">
          {s.reason}
          {needsGitHub(s) && (
            <>
              {" "}
              <Link to="/integrations">Connect GitHub</Link>
            </>
          )}
        </Notice>
      )}
      {active && !editing && s.available && admin && (
        <p>
          <button type="button" className="btn" onClick={() => setEditing(true)}>
            Change repositories
          </button>{" "}
          <span className="small muted">Changing them keeps the same end date{g?.renewable ? "" : "; renewal opens 30 days before it"}.</span>
        </p>
      )}
      {showForm && (
        <form className="form" onSubmit={submit}>
          {refusal && (
            <Notice kind="warn">
              <strong>Not applied.</strong> {refusal.message}
            </Notice>
          )}
          <fieldset className="oss-repos">
            <legend>
              Repositories ({selected.length} of {max} picked)
            </legend>
            {repos.length === 0 ? (
              <p className="muted">
                No repositories are connected. <Link to="/integrations">Connect GitHub</Link> and pick your public repositories there.
              </p>
            ) : (
              repos.map((r) => (
                <CheckCard
                  key={r.full_name}
                  checked={selected.includes(r.full_name)}
                  onChange={() => setSelected(toggle(selected, r.full_name, max))}
                  disabled={!r.eligible && !selected.includes(r.full_name)}
                  label={r.full_name}
                  badge={r.eligible ? <Badge status="eligible" tone="good" label="Eligible" /> : <Badge status="not_eligible" tone="muted" label="Not eligible" />}
                  description={repoNote(r)}
                />
              ))
            )}
          </fieldset>
          <WhatStopsNote stops={stops} />
          <CheckCard
            checked={terms}
            onChange={setTerms}
            label="I accept the Open Source plan terms"
            description={
              <>
                Read the <a href={TERMS_URL} target="_blank" rel="noopener noreferrer">Open Source plan terms</a>. The repositories are checked on GitHub now
                and every day: one made private, archived or no longer open source leaves the plan.
              </>
            }
          />
          <ErrorBox error={apply.error && !refusal ? apply.error : null} title="Could not apply" />
          <CardFooter
            status={
              selected.length === 0
                ? "Pick at least one eligible repository."
                : stops.nonRepository > 0
                  ? `Applying stops collecting ${stops.lines.join(", ")}: you will be asked to confirm.`
                  : `${selected.length} ${selected.length === 1 ? "repository" : "repositories"} picked.`
            }
          >
            {editing && (
              <button type="button" className="btn" onClick={() => (setEditing(false), setSelected(initialSelection(s)))} disabled={apply.pending}>
                Cancel
              </button>
            )}
            <button type="submit" className="btn btn-primary" disabled={apply.pending || selected.length === 0 || !terms}>
              {apply.pending ? "Checking…" : active ? (g?.renewable && !editing ? "Renew" : "Save repositories") : "Apply"}
            </button>
          </CardFooter>
        </form>
      )}
      {!admin && s.available && !active && <p className="small muted">An admin of this organisation can apply.</p>}
      <GoodToKnow>
        Applying is checked on GitHub and approved at once when every repository is public, not a fork, not archived, pushed to in the last year and under an
        open-source licence. A repository can be in one organisation's plan. Servers, container images, the evidence pack and the Compliance add-on are not
        included.
      </GoodToKnow>
    </Card>
  );
}

function GrantSummary({ g }: { g: OssGrant }) {
  const entries: [string, ReactNode][] = [
    ["Status", <Badge key="s" status={g.status} tone={GRANT_STATUS_TONE[g.status]} label={GRANT_STATUS_WORDS[g.status] ?? g.status} />],
    ["Repositories", grantRepositories(g)],
    [g.status === "active" ? "Ends" : "Was until", day(g.granted_until)],
  ];
  if (g.ended_reason) entries.push(["Why it ended", g.ended_reason]);
  if (g.reapply_after) entries.push(["Can apply again from", day(g.reapply_after)]);
  return (
    <>
      {g.status === "active" && g.renewable && (
        <Notice kind="warn">
          The Open Source plan ends on {day(g.granted_until)}. Renew it below: the repositories are checked again.
        </Notice>
      )}
      <KeyValues entries={entries} />
    </>
  );
}

/** Exactly what stops being collected on the Open Source plan (nothing is deleted). */
export function WhatStopsNote({ stops }: { stops: ReturnType<typeof whatStops> }) {
  if (stops.nonRepository === 0 && stops.otherRepositories === 0) return null;
  return (
    <Notice kind="warn">
      <strong>What stops on this plan.</strong>{" "}
      {stops.nonRepository > 0 && (
        <>
          Nothing new is collected for {stops.lines.join(", ")}, and agents cannot be enrolled.{" "}
        </>
      )}
      {stops.otherRepositories > 0 && <>Repositories you do not pick stop being collected too. </>}
      What was collected is kept and can still be viewed.
    </Notice>
  );
}

