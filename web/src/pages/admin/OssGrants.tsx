import { useState, type FormEvent } from "react";
import { api } from "../../api";
import { useAction, useLoad } from "../../hooks";
import { Badge } from "../../components/Badge";
import { Table, type Column } from "../../components/Table";
import { confirmAction, promptText } from "../../components/ConfirmDialog";
import { Card, EmptyState, ErrorBox, Loading, Notice, PageHeader, RelativeTime } from "../../components/ui";
import { GRANT_STATUS_TONE, GRANT_STATUS_WORDS, blockRequest, type OssAdminGrant, type OssBlockedAccount } from "../../ossPlan";

/**
 * Instance administration on Stackurity Cloud: every Open Source plan
 * grant, with Revoke. Approval is automatic; this is where a grant that
 * should not have been is ended.
 */
export function OssGrantsPage() {
  const res = useLoad(() => api.get<{ items: OssAdminGrant[] }>("/admin/oss/grants"), []);
  const revoke = useAction();
  const [done, setDone] = useState<string | null>(null);

  const doRevoke = async (g: OssAdminGrant) => {
    const note = await promptText({
      title: `Revoke the Open Source plan of ${g.workspace_name || `workspace #${g.workspace_id}`}?`,
      message: "It ends now: the organisation's admins are emailed, its limits go back to its other plan, and it cannot apply again for 30 days.",
      label: "Reason (sent to the organisation's admins and kept with the grant)",
      action: "Revoke grant",
    });
    if (note === null) return;
    setDone(null);
    const r = await revoke.run(() => api.post(`/admin/oss/grants/${g.id}/revoke`, { note: note.trim().slice(0, 500) }));
    if (r === undefined) return;
    setDone(`Grant #${g.id} revoked.`);
    res.reload();
  };

  const columns: Column<OssAdminGrant>[] = [
    {
      key: "org",
      header: "Organisation",
      cell: (g) => (
        <>
          {g.workspace_name || "Workspace"} <span className="muted small">#{g.workspace_id}</span>
        </>
      ),
    },
    { key: "status", header: "Status", cell: (g) => <Badge status={g.status} tone={GRANT_STATUS_TONE[g.status]} label={GRANT_STATUS_WORDS[g.status] ?? g.status} /> },
    { key: "repos", header: "Repositories", cell: (g) => <span className="break small">{g.repositories.join(", ") || <span className="muted">none</span>}</span> },
    { key: "granted", header: "Granted", cell: (g) => <RelativeTime iso={g.granted_at} /> },
    {
      key: "until",
      header: "Until",
      cell: (g) => (
        <>
          <RelativeTime iso={g.granted_until} />
          {g.ended_reason && <div className="small muted">{g.ended_reason}</div>}
        </>
      ),
    },
    {
      key: "actions",
      header: <span className="sr-only">Actions</span>,
      cell: (g) =>
        g.status === "active" ? (
          <button type="button" className="btn btn-sm btn-link-danger" onClick={() => void doRevoke(g)} disabled={revoke.pending}>
            Revoke
          </button>
        ) : null,
    },
  ];

  return (
    <>
      <PageHeader
        title="Open Source plan"
        sub="Organisations on the free Open Source plan, newest first. Grants are approved automatically when every repository passes the checks on GitHub, and are re-checked daily; revoke one that should not have it."
        actions={
          <button type="button" className="btn" onClick={res.reload}>
            Refresh
          </button>
        }
      />
      {done && <Notice kind="success">{done}</Notice>}
      <ErrorBox error={revoke.error} title="Could not revoke" />
      {res.error?.status === 404 ? (
        <Notice kind="info">The Open Source plan is not offered on this server.</Notice>
      ) : (
        <ErrorBox error={res.error} title="Could not load the grants" />
      )}
      {!res.data && !res.error && <Loading />}
      {res.data && (
        <Card title="Grants" description="Each organisation's grant: its repositories, when it started and when it ends, and why an ended one ended.">
          {res.data.items.length === 0 ? (
            <EmptyState title="No grants yet">Organisations apply from Plan and billing.</EmptyState>
          ) : (
            <Table caption="Open Source plan grants" columns={columns} rows={res.data.items} rowKey={(g) => g.id} />
          )}
        </Card>
      )}
      {res.data && <BlockedAccounts />}
    </>
  );
}

/** GitHub accounts kept out of the Open Source plan: applications with their repositories are refused, and grants lose them at the next re-check. */
function BlockedAccounts() {
  const res = useLoad(() => api.get<{ items: OssBlockedAccount[] }>("/admin/oss/blocked-accounts"), []);
  const act = useAction();
  const [who, setWho] = useState("");
  const [note, setNote] = useState("");
  const [done, setDone] = useState<string | null>(null);
  const req = blockRequest(who, note);

  const block = async (e: FormEvent) => {
    e.preventDefault();
    if (!req) return;
    setDone(null);
    const r = await act.run(() => api.post<{ account_id: number }>("/admin/oss/blocked-accounts", req));
    if (!r) return;
    setDone(`GitHub account ${who.trim()} blocked.`);
    setWho("");
    setNote("");
    res.reload();
  };
  const unblock = async (b: OssBlockedAccount) => {
    const ok = await confirmAction({
      title: `Unblock ${b.login || `GitHub account ${b.account_id}`}?`,
      message: "Its repositories can be applied for again.",
      action: "Unblock",
    });
    if (!ok) return;
    setDone(null);
    const r = await act.run(() => api.del(`/admin/oss/blocked-accounts/${b.account_id}`).then(() => true));
    if (r) {
      setDone(`${b.login || `GitHub account ${b.account_id}`} unblocked.`);
      res.reload();
    }
  };
  const columns: Column<OssBlockedAccount>[] = [
    { key: "login", header: "GitHub account", cell: (b) => <>{b.login || <span className="muted">unknown login</span>} <span className="muted small">#{b.account_id}</span></> },
    { key: "note", header: "Why", cell: (b) => <span className="small">{b.note || <span className="muted">no note</span>}</span> },
    { key: "since", header: "Since", cell: (b) => <RelativeTime iso={b.created_at} /> },
    {
      key: "actions",
      header: <span className="sr-only">Actions</span>,
      cell: (b) => (
        <button type="button" className="btn btn-sm btn-link-danger" onClick={() => void unblock(b)} disabled={act.pending}>
          Unblock
        </button>
      ),
    },
  ];
  return (
    <Card
      title="Blocked GitHub accounts"
      description="GitHub accounts (repository owners) kept out of the Open Source plan. Applications with their repositories are refused, and grants lose them at the next daily re-check."
    >
      {done && <Notice kind="success">{done}</Notice>}
      <ErrorBox error={act.error} title="Could not change the blocked accounts" />
      <ErrorBox error={res.error} title="Could not load the blocked accounts" />
      {res.data &&
        (res.data.items.length === 0 ? (
          <EmptyState title="No account is blocked">Block one below when it should not have the plan.</EmptyState>
        ) : (
          <Table caption="Blocked GitHub accounts" columns={columns} rows={res.data.items} rowKey={(b) => b.account_id} />
        ))}
      <form className="form" onSubmit={block}>
        <div className="field">
          <label htmlFor="oss-block-who">GitHub account id or login</label>
          <input id="oss-block-who" value={who} maxLength={100} onChange={(e) => setWho(e.target.value)} aria-describedby="oss-block-who-hint" />
          <p className="hint" id="oss-block-who-hint">
            The numeric id is best: it stays when the account is renamed. A login works for an account a grant has covered.
          </p>
        </div>
        <div className="field">
          <label htmlFor="oss-block-note">Why (kept with the block, one line)</label>
          <input id="oss-block-note" value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} />
        </div>
        <button type="submit" className="btn" disabled={act.pending || !req}>
          Block account
        </button>
      </form>
    </Card>
  );
}
