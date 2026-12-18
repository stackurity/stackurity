import { test } from "node:test";
import assert from "node:assert/strict";
import { agentVersion, olderRelease } from "./agentVersion.ts";

test("an agent older than the server is outdated", () => {
  assert.equal(olderRelease("0.20.58", "v0.20.62"), true);
  assert.equal(olderRelease("0.9.4", "0.20.0"), true);
  assert.equal(olderRelease("0.20.62", "v0.20.62"), false);
  assert.equal(olderRelease("0.21.0", "0.20.62"), false);
});

test("development builds are not compared", () => {
  assert.equal(olderRelease("dev", "0.20.62"), false);
  assert.equal(olderRelease("0.20.58-3-gabc1234", "0.20.62"), false);
  assert.equal(olderRelease("0.20.58", "dev"), false);
  assert.equal(olderRelease("0.20.58", ""), false);
});

test("the newest agent collection gives the version", () => {
  const cols = [
    { collector_id: "linux-docker", collector_version: "0.20.62" },
    { collector_id: "linux-agent", collector_version: "0.20.58" },
    { collector_id: "linux-agent", collector_version: "0.20.50" },
  ];
  assert.deepEqual(agentVersion(cols, "v0.20.62"), { version: "0.20.58", outdated: true });
  assert.deepEqual(agentVersion([{ collector_id: "windows-agent", collector_version: "v0.20.62" }], "0.20.62"), { version: "0.20.62", outdated: false });
});

test("assets no agent reported have no agent version", () => {
  assert.equal(agentVersion([{ collector_id: "lockfile-scanner", collector_version: "0.20.58" }], "0.20.62"), null);
  assert.equal(agentVersion([{ collector_id: "linux-agent", collector_version: "" }], "0.20.62"), null);
  assert.equal(agentVersion([], "0.20.62"), null);
});
