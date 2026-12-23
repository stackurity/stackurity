import { test } from "node:test";
import assert from "node:assert/strict";
import {
  isKubernetes,
  orchestratedKindLabel,
  orchestratorName,
  orchestratorOf,
} from "./orchestrator.ts";

const asset = (kind: string, orchestrator?: string) => ({
  kind,
  attributes: orchestrator === undefined ? null : { orchestrator },
});

test("a cluster or workload without an orchestrator is Kubernetes, as before (#811)", () => {
  for (const a of [
    asset("cluster"),
    asset("workload"),
    asset("cluster", "kubernetes"),
    asset("workload", ""),
  ]) {
    assert.equal(orchestratorOf(a), null);
    assert.equal(isKubernetes(a), true);
    assert.equal(orchestratedKindLabel(a), null);
  }
});

test("a Nomad job is labelled Nomad and gets no Kubernetes card (#811)", () => {
  const job = asset("workload", "nomad");
  assert.equal(orchestratorOf(job), "nomad");
  assert.equal(isKubernetes(job), false);
  assert.equal(orchestratedKindLabel(job), "Nomad workload");
  assert.equal(
    orchestratedKindLabel(asset("cluster", "nomad")),
    "Nomad cluster",
  );
  assert.equal(
    orchestratedKindLabel(asset("cluster", "docker-swarm")),
    "Docker Swarm cluster",
  );
});

test("an orchestrator Stackurity does not know is shown as the collector sent it", () => {
  assert.equal(orchestratorName("k3s-edge"), "k3s-edge");
  assert.equal(
    orchestratedKindLabel(asset("workload", "k3s-edge")),
    "k3s-edge workload",
  );
});

test("other kinds are never orchestrated, whatever their attributes", () => {
  assert.equal(orchestratorOf(asset("host", "nomad")), null);
  assert.equal(isKubernetes(asset("host")), false);
  assert.equal(orchestratedKindLabel(asset("image", "nomad")), null);
});
