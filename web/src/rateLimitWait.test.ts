import { test } from "node:test";
import assert from "node:assert/strict";
import { rateLimitWait } from "./rateLimitWait.ts";

const tooMany = (retryAfter?: number) => ({ status: 429, code: "rate_limited", message: "slow down", retryAfter });

test("a 429 waits as long as Retry-After says", () => {
  assert.equal(rateLimitWait(tooMany(12), 0), 12);
  assert.equal(rateLimitWait(tooMany(0.2), 0), 1);
});

test("a 429 without Retry-After waits 5 s, and never more than a minute", () => {
  assert.equal(rateLimitWait(tooMany(), 0), 5);
  assert.equal(rateLimitWait(tooMany(3600), 0), 60);
});

test("other errors and used-up tries are not retried", () => {
  assert.equal(rateLimitWait({ status: 401 }, 0), 0);
  assert.equal(rateLimitWait({ status: 500 }, 0), 0);
  assert.equal(rateLimitWait(new Error("network"), 0), 0);
  assert.equal(rateLimitWait(null, 0), 0);
  assert.equal(rateLimitWait(tooMany(5), 4), 5);
  assert.equal(rateLimitWait(tooMany(5), 5), 0);
});
