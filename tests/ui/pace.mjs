// Keeps the browser checks under the server's per-caller API limit.
//
// The server allows each signed-in caller 600 API requests per clock minute
// (limitAPICaller in internal/api/default_limits.go; the window starts on the
// minute). These scripts sign in as one user and open every page far faster
// than a person, so the layout walk alone passed the limit and got 429s, and a
// 429 on /auth/me sent the next sign-in back to the login page. They count
// their own API requests here and wait for the next minute before reaching the
// limit. The count is kept in a file so the scripts CI runs one after another
// share it.
import { readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const BUDGET = 450; // of 600: leaves room for one page's burst of requests
const file = join(tmpdir(), "stackurity-ui-pace.json");
const thisMinute = () => Math.floor(Date.now() / 60000);

let minute = -1;
let n = 0;
try {
  ({ minute, n } = JSON.parse(readFileSync(file, "utf8")));
} catch {
  // first script of the run
}

// count records one API request (call it for requests made outside a
// browser context, such as page.request).
export function count() {
  const m = thisMinute();
  if (m !== minute) {
    minute = m;
    n = 0;
  }
  n++;
  try {
    writeFileSync(file, JSON.stringify({ minute, n }));
  } catch {
    // the count is a courtesy; a lost write only means less waiting
  }
}

// track counts every API request a browser context sends.
export function track(ctx) {
  ctx.on("request", (req) => {
    if (new URL(req.url()).pathname.startsWith("/api/")) count();
  });
  return ctx;
}

// pace waits for the next minute when this minute's budget is used up. Call
// it before each navigation.
export async function pace() {
  if (thisMinute() !== minute || n < BUDGET) return;
  const wait = 60000 - (Date.now() % 60000) + 500;
  console.log(`pace: ${n} API requests this minute; waiting ${Math.round(wait / 1000)} s for the next (limit 600 a minute)`);
  await new Promise((resolve) => setTimeout(resolve, wait));
}
