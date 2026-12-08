import { test } from "node:test";
import assert from "node:assert/strict";
import { appliedMessage, blockRequest, grantRepositories, initialSelection, needsGitHub, panelVisible, pickedReposWords, refusalOf, repoNames, repoNote, toggle, whatStops, withRefusal, type OssStatus } from "./ossPlan.ts";

const status = (o: Partial<OssStatus> = {}): OssStatus => ({
  available: true,
  plan: { name: "Open Source", max_repositories: 25, max_projects: 10, max_members: 15, months: 12 },
  grant: null,
  repositories: [
    { full_name: "acme/lib", eligible: true, reasons: [], license: "MIT" },
    { full_name: "acme/secret", eligible: false, reasons: ["private"], license: "" },
  ],
  ...o,
});
const grant = { id: 1, status: "active" as const, repositories: ["acme/lib", "acme/gone"], granted_at: "2026-11-30T00:00:00Z", granted_until: "2027-11-30T00:00:00Z", renewable: false, ended_reason: "" };

test("the panel shows only when the program answers and the organisation can apply or had a grant", () => {
  assert.equal(panelVisible(status(), false), true);
  assert.equal(panelVisible(status(), true), false, "404: the program is off");
  assert.equal(panelVisible(null, false), false);
  assert.equal(panelVisible(status({ available: false, reason: "paid plan" }), false), false);
  assert.equal(panelVisible(status({ available: false, reason: "paid plan", grant: { ...grant, status: "revoked" } }), false), true);
  assert.equal(needsGitHub(status({ available: false, reason: "Connect GitHub first." })), true);
  assert.equal(needsGitHub(status({ available: false, reason: "This organisation is on a paid plan." })), false);
});

test("picking repositories stops at the plan's maximum", () => {
  assert.deepEqual(toggle([], "a/b", 2), ["a/b"]);
  assert.deepEqual(toggle(["a/b"], "a/b", 2), []);
  assert.deepEqual(toggle(["a/b", "c/d"], "e/f", 2), ["a/b", "c/d"]);
  // The active grant's repositories that are still connected.
  assert.deepEqual(initialSelection(status({ grant })), ["acme/lib"]);
  assert.deepEqual(initialSelection(status({ grant: { ...grant, status: "ended" } })), []);
});

test("what stops: every asset that is not a repository, and repositories not picked", () => {
  const w = whatStops({ host: 3, image: 1, repository: 4, workload: 9, sbom: 0 }, 2);
  assert.deepEqual(w.lines, ["3 servers", "1 container image"]);
  assert.equal(w.nonRepository, 4, "workloads ride with their cluster and are not counted");
  assert.equal(w.otherRepositories, 2);
  assert.deepEqual(whatStops({ repository: 1 }, 3), { lines: [], nonRepository: 0, otherRepositories: 0 });
});

test("refusals: the contract's shape, the error object's shape, and 409 sentences", () => {
  const repos = [{ full_name: "acme/secret", eligible: false, reasons: ["private"], license: "" }];
  const a = refusalOf({ status: 422, code: "http_422", message: "Request failed (422 Unprocessable Entity)", body: { error: "not_eligible", repositories: repos } });
  assert.equal(a.code, "not_eligible");
  assert.match(a.message, /nothing was changed/);
  assert.deepEqual(a.repositories, repos);
  const b = refusalOf({
    status: 422,
    code: "not_eligible",
    message: "Not every repository can be in the Open Source plan; nothing was changed.",
    data: { code: "not_eligible", repositories: repos },
    body: { error: { code: "not_eligible", repositories: repos } },
  });
  assert.equal(b.repositories.length, 1);
  assert.equal(b.message, "Not every repository can be in the Open Source plan; nothing was changed.");
  for (const code of ["repository_taken", "user_in_other_org", "account_in_other_org", "revoked_recently", "too_many_changes"]) {
    const r = refusalOf({ status: 409, code, message: `Request failed (409 Conflict)` });
    assert.notEqual(r.message, "The application was not accepted.", code);
    assert.doesNotMatch(r.message, /409/);
  }
  assert.match(refusalOf({ status: 409, code: "repository_taken", message: "" }).message, /another organisation's Open Source plan/);
  assert.match(refusalOf({ status: 429, code: "rate_limited", message: "" }).message, /Too many attempts/);
  // Reasons go next to each repository.
  const shown = withRefusal(status().repositories, a);
  assert.deepEqual(shown[1].reasons, ["private"]);
  assert.equal(repoNote(shown[1]), "private");
  assert.equal(repoNote(shown[0]), "Eligible (MIT)");
});

test("plan repositories are shown by name", () => {
  assert.deepEqual(repoNames(["acme/lib#101", "x/y#2"]), ["acme/lib", "x/y"]);
});

test("a 409's retry_at is said as a date", () => {
  const r = refusalOf({ status: 409, code: "http_409", message: "Request failed (409 Conflict)", body: { error: "revoked_recently", retry_at: "2026-12-30T00:00:00Z" } });
  assert.equal(r.code, "revoked_recently");
  assert.equal(r.retryAt, "2026-12-30T00:00:00Z");
  assert.match(r.message, /try again from .*2026/);
  const n = refusalOf({ status: 409, code: "too_many_changes", message: "", body: { error: { code: "too_many_changes", retry_at: "nonsense" } } });
  assert.equal(n.retryAt, null);
  // A server sentence that already says when is not repeated.
  const own = refusalOf({ status: 409, code: "too_many_changes", message: "Try again from 30 December 2026.", body: { error: { code: "too_many_changes" }, retry_at: "2026-12-30T00:00:00Z" } });
  assert.equal(own.message, "Try again from 30 December 2026.");
});

test("revoked_recently, email_not_proven and github_unavailable read the same whatever the server says", () => {
  const rev = refusalOf({ status: 409, code: "revoked_recently", message: "This organisation's plan was revoked.", body: { error: { code: "revoked_recently" }, retry_at: "2026-12-30T00:00:00Z" } });
  assert.match(rev.message, /^One of these repositories, this GitHub account or you were part of an Open Source plan that was ended for misuse less than 30 days ago/);
  assert.match(rev.message, /try again from .*2026/);
  const sso = refusalOf({ status: 403, code: "email_not_proven", message: "x" });
  assert.match(sso.message, /sign in once with Google, Microsoft or GitHub, or with a sign-up link/);
  const gh = refusalOf({ status: 502, code: "github_unavailable", message: "GitHub could not be asked", body: { error: { code: "github_unavailable" }, retry_at: "2026-12-30T00:00:00Z" } });
  assert.equal(gh.message, "GitHub isn't answering, try again in a minute.");
  assert.match(refusalOf({ status: 403, code: "account_blocked", message: "" }).message, /not accepted/);
});

test("what an application did, and what members see of a grant", () => {
  const g = { ...grant, repositories: ["acme/lib"] };
  assert.match(appliedMessage("granted", g), /^The Open Source plan is on until .* for 1 repository\.$/);
  assert.match(appliedMessage("renewed", g), /renewed until/);
  assert.match(appliedMessage("changed", g), /The end date stays the same: /);
  assert.equal(grantRepositories(g), "acme/lib");
  assert.equal(grantRepositories({ ...grant, repositories: [], repository_count: 3 }), "3 repositories");
  assert.equal(grantRepositories({ ...grant, repositories: [], repository_count: 0 }), "none");
  assert.match(appliedMessage("changed", { ...grant, repositories: [], repository_count: 2 }), /covers 2 repositories/);
});

test("blocking a GitHub account: an id or a login, a one-line note", () => {
  assert.deepEqual(blockRequest(" 12345 ", "spam"), { account_id: 12345, note: "spam" });
  assert.deepEqual(blockRequest("Octo-Cat", ""), { login: "octo-cat", note: "" });
  for (const [w, n] of [["", ""], ["-bad", ""], ["a--b", ""], ["octo cat", ""], ["octo", "two\nlines"], ["octo", "<b>"]]) {
    assert.equal(blockRequest(w, n), null, `${w} / ${n}`);
  }
});

test("pickedReposWords counts picked repositories in plain words", () => {
  assert.equal(pickedReposWords(1), "1 picked repository monitored on the Open Source plan.");
  assert.equal(pickedReposWords(0), "0 picked repositories monitored on the Open Source plan.");
  assert.equal(pickedReposWords(25), "25 picked repositories monitored on the Open Source plan.");
});
