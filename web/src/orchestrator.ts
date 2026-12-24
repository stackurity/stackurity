// What a cluster or workload asset runs on (#811). Without the
// `orchestrator` attribute, or with "kubernetes", cluster and workload
// assets are Kubernetes, as the Kubernetes plugin reports them; a collector
// plugin for another orchestrator (Nomad, Docker Swarm, …) sets it, and the
// asset is then labelled with that name and shown without the Kubernetes card.

interface OrchestratedAsset {
  kind: string;
  attributes: Record<string, string> | null;
}

const KNOWN: Record<string, string> = {
  nomad: "Nomad",
  "docker-swarm": "Docker Swarm",
  swarm: "Docker Swarm",
  ecs: "Amazon ECS",
  mesos: "Mesos",
  "cloud-foundry": "Cloud Foundry",
};

/** The orchestrator a cluster or workload runs on, when it is not Kubernetes; otherwise null. */
export function orchestratorOf(a: OrchestratedAsset): string | null {
  if (a.kind !== "cluster" && a.kind !== "workload") return null;
  const v = a.attributes?.orchestrator?.trim();
  if (!v || v === "kubernetes") return null;
  return v;
}

/** How an orchestrator is written: a known product's name, otherwise the value as sent. */
export function orchestratorName(v: string): string {
  // Own keys only: "constructor" passes the server's pattern and is on every object's prototype.
  return Object.hasOwn(KNOWN, v) ? KNOWN[v] : v;
}

/** True when the asset is a Kubernetes cluster or workload (the Kubernetes card applies). */
export function isKubernetes(a: OrchestratedAsset): boolean {
  return (
    (a.kind === "cluster" || a.kind === "workload") &&
    orchestratorOf(a) === null
  );
}

/** The kind badge text: "Nomad cluster", "Nomad workload", or null for the usual label. */
export function orchestratedKindLabel(a: OrchestratedAsset): string | null {
  const o = orchestratorOf(a);
  return o ? `${orchestratorName(o)} ${a.kind}` : null;
}
