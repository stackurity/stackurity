// Every <form> uses one of the shared layouts in styles.css, so a new page
// gets the same control height, spacing and error placement as the rest of
// the dashboard (UI-PATTERNS.md, "Forms"). A bare <form> or a page-only class
// left the Website check input and button misaligned and the error box
// touching them; this stops the next one.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const src = fileURLToPath(new URL(".", import.meta.url));

// Shared form layouts. Add to this list only with a matching block in
// styles.css and a line in UI-PATTERNS.md.
const shared = new Set(["form", "filters", "input-row"]);
// Older one-off forms with their own styled block, kept as they are.
const legacy = new Set(["ask-form", "aws-inline", "limit-editor"]);

function tsxFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) return tsxFiles(p);
    return p.endsWith(".tsx") ? [p] : [];
  });
}

test("every form uses a shared form layout", () => {
  const bad: string[] = [];
  for (const file of tsxFiles(src)) {
    const text = readFileSync(file, "utf8");
    // Attributes up to the tag's closing ">", stepping over "=>" in handlers.
    for (const m of text.matchAll(/<form\b((?:=>|[^>=]|=(?!>))*)>/g)) {
      // The header search box is styled by .global-search form.
      if (m[1].includes('role="search"')) continue;
      const cls = m[1].match(/className="([^"]*)"/)?.[1].split(/\s+/) ?? [];
      if (!cls.some((c) => shared.has(c) || legacy.has(c))) {
        const line = text.slice(0, m.index).split("\n").length;
        bad.push(`${relative(src, file)}:${line} className="${cls.join(" ")}"`);
      }
    }
  }
  assert.deepEqual(bad, [], `use className "form", "filters" or "input-row" (see UI-PATTERNS.md):\n${bad.join("\n")}`);
});

test("the shared form layouts are styled", () => {
  const css = readFileSync(join(src, "styles.css"), "utf8");
  for (const c of [...shared, ...legacy]) assert.match(css, new RegExp(`^\\.${c} \\{`, "m"), `.${c} has no block in styles.css`);
});
