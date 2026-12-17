/** The collectors that are the Stackurity agent; their collections carry the agent's version. */
export const AGENT_COLLECTORS = ["linux-agent", "macos-agent", "windows-agent"];

export interface AgentVersion {
  /** "0.20.58", without a leading v. */
  version: string;
  /** The server's version is a newer release than the agent's. */
  outdated: boolean;
}

interface CollectionLike {
  collector_id: string;
  collector_version: string;
}

const RELEASE = /^v?(\d+)\.(\d+)\.(\d+)$/;

/**
 * Whether release agent is older than release server ("0.20.58" < "v0.20.62").
 * False when either is not a plain release (a development build, "dev",
 * "0.20.58-3-gabc"): those are not compared.
 */
export function olderRelease(agent: string, server: string): boolean {
  const a = RELEASE.exec(agent.trim());
  const s = RELEASE.exec(server.trim());
  if (!a || !s) return false;
  for (let i = 1; i <= 3; i++) {
    const d = Number(a[i]) - Number(s[i]);
    if (d !== 0) return d < 0;
  }
  return false;
}

/**
 * The version of the agent that last reported, from an asset's collections
 * (newest first), and whether the server runs a newer release. Null when no
 * agent reported a version (a scan, an integration or an upload).
 */
export function agentVersion(collections: CollectionLike[], serverVersion: string | undefined): AgentVersion | null {
  const c = collections.find((c) => AGENT_COLLECTORS.includes(c.collector_id) && c.collector_version.trim() !== "");
  if (!c) return null;
  const version = c.collector_version.trim().replace(/^v/, "");
  return { version, outdated: olderRelease(version, serverVersion ?? "") };
}
