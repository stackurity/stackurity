import { test } from "node:test";
import assert from "node:assert/strict";
import { editablePlugin, pluginEditBody, sourceLink, sourcesStart, pluginStartLink } from "./integrationEdit.ts";

const plugin = {
  id: 7,
  kind: "plugin",
  name: "nomad prod",
  config: { plugin: "nomad", config: { address: "https://nomad.example:4646" } },
  secret_ref: "secret:nomad",
  schedule_minutes: 360,
};

test("a source in the hub opens that integration, not the bare list (#811)", () => {
  assert.equal(sourceLink(7), "/integrations/sources?id=7");
});

test("a plugin card links to the Add plugin form with the plugin chosen (#811)", () => {
  assert.equal(pluginStartLink("my-nomad"), "/integrations/sources?add=plugin&plugin=my-nomad");
});

test("the Sources page reads what to open from its address", () => {
  const p = (s: string) => sourcesStart(new URLSearchParams(s), true);
  assert.deepEqual(p("add=plugin&plugin=nomad"), { creating: "plugin", plugin: "nomad", show: null });
  assert.deepEqual(p("add=container"), { creating: "container", plugin: "", show: null });
  assert.deepEqual(p("add=git"), { creating: "git_repository", plugin: "", show: null });
  assert.deepEqual(p("id=7"), { creating: null, plugin: "", show: 7 });
  assert.deepEqual(p("id=x"), { creating: null, plugin: "", show: null });
  // Only administrators add integrations; anyone who can see the page sees one's settings.
  assert.deepEqual(sourcesStart(new URLSearchParams("add=plugin&id=3"), false), { creating: null, plugin: "", show: 3 });
});

test("only plugin integrations are edited in place", () => {
  assert.equal(editablePlugin(plugin), true);
  assert.equal(editablePlugin({ ...plugin, kind: "github_app" }), false);
  assert.equal(editablePlugin({ ...plugin, kind: "plugin", config: {} }), false);
});

test("an edit sends only what changed and keeps the plugin", () => {
  const same = { name: "nomad prod", schedule: "360", secret_ref: "secret:nomad" };
  assert.deepEqual(pluginEditBody(plugin, same, { address: "https://nomad.example:4646" }), {});
  assert.deepEqual(pluginEditBody(plugin, { ...same, schedule: "60" }, { address: "https://nomad.example:4646" }), { schedule_minutes: 60 });
  assert.deepEqual(pluginEditBody(plugin, { ...same, name: " nomad " }, { address: "https://nomad.example:4646" }), { name: "nomad" });
  // Cleared secret reference is sent as empty, so it is removed.
  assert.deepEqual(pluginEditBody(plugin, { ...same, secret_ref: "" }, { address: "https://nomad.example:4646" }), { secret_ref: "" });
  // A config change sends the whole wrapper, plugin unchanged, other wrapper keys kept.
  const withScans = { ...plugin, config: { ...plugin.config, image_scans: 10 } };
  assert.deepEqual(pluginEditBody(withScans, same, { address: "https://nomad.internal:4646" }), {
    config: { plugin: "nomad", image_scans: 10, config: { address: "https://nomad.internal:4646" } },
  });
  assert.deepEqual(pluginEditBody(withScans, same, { address: "https://nomad.example:4646" }, 0), {
    config: { plugin: "nomad", image_scans: 0, config: { address: "https://nomad.example:4646" } },
  });
});
