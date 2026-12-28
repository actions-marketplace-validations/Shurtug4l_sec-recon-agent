// Contract tests for the palette registry (src/lib/commands.ts): on /r the
// report on screen came from a link, while the triage context still holds the
// visitor's own history selection and its query (possibly an internal SBOM or
// Nmap XML). Nothing the palette lists there may read that selection.
//
//   npm run test:contracts

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { registerHooks } from "node:module";
import { test } from "node:test";

// commands.ts is written for the bundler: the "@/" alias, extensionless and
// JSON imports, one .tsx icon. ts-resolve.mjs gives Node the same resolution
// and the hook below loads the last two, so the test reads the real registry
// instead of a copy of its predicates.
import "./ts-resolve.mjs";

registerHooks({
  load(url, context, nextLoad) {
    if (url.endsWith(".json")) {
      const source = `export default ${readFileSync(new URL(url), "utf8")};`;
      return { format: "module", shortCircuit: true, source };
    }
    if (url.endsWith(".tsx")) {
      return { format: "module", shortCircuit: true, source: "export const GithubLogo = () => null;" };
    }
    return nextLoad(url, context);
  },
});

const { COMMANDS, routeOf } = await import("../src/lib/commands.ts");

// The predicates read only whether the selection exists and which sections it
// carries.
const FULL = { grounding: { status: "grounded" }, ssvc: { decision: "Act" } };
const BARE = { grounding: null, ssvc: null };
const SELECTIONS = { none: null, full: FULL, bare: BARE };

const PRINTABLE = "printable-report";
const GROUNDING = "grounding-section";
const TRACE = "ssvc-decision-trace";

const ctxFor = (pathname, report, page = []) => ({
  router: { push() {} },
  pathname,
  report,
  query: report ? "internal-sbom.json" : undefined,
  pageHas: (id) => page.includes(id),
  runTriage() {},
});

// Same filter as the palette (command-palette.tsx).
const listed = (ctx) => COMMANDS.filter((c) => !c.visible || c.visible(ctx));
const reportActions = (ctx) =>
  listed(ctx)
    .filter((c) => c.group === "Report actions")
    .map((c) => c.id);

const OWN = ["report:copy-link", "report:export-md", "report:export-json"];
const PDF = "report:export-pdf";
const SHOW_GROUNDING = "report:show-grounding";
const SHOW_TRACE = "report:show-decision-trace";

test("on /r a history selection lists no export and no share link", () => {
  const ids = reportActions(ctxFor("/r", FULL, [PRINTABLE, GROUNDING, TRACE]));
  assert.deepEqual(ids, [PDF, SHOW_GROUNDING, SHOW_TRACE]);
});

test("the demo build's trailing slash resolves to the same routes", () => {
  assert.equal(routeOf("/r/"), "/r");
  assert.equal(routeOf("/triage/"), "/triage");
  assert.equal(routeOf("/r"), "/r");
  assert.equal(routeOf("/"), "/");
  // The registry guard holds for a pathname the caller did not normalize.
  const ids = reportActions(ctxFor("/r/", FULL, [PRINTABLE, GROUNDING, TRACE]));
  assert.deepEqual(ids, [PDF, SHOW_GROUNDING, SHOW_TRACE]);
});

test("on /r the page actions follow the page, not the selection", () => {
  const pages = [
    { page: [], want: [] },
    { page: [PRINTABLE], want: [PDF] },
    { page: [PRINTABLE, GROUNDING], want: [PDF, SHOW_GROUNDING] },
    { page: [PRINTABLE, TRACE], want: [PDF, SHOW_TRACE] },
    { page: [PRINTABLE, GROUNDING, TRACE], want: [PDF, SHOW_GROUNDING, SHOW_TRACE] },
  ];
  for (const { page, want } of pages) {
    for (const [name, report] of Object.entries(SELECTIONS)) {
      assert.deepEqual(reportActions(ctxFor("/r", report, page)), want, `selection ${name}, page [${page}]`);
    }
  }
});

test("on /r nothing the palette lists reads the selection", (t) => {
  const ctx = ctxFor("/r", null, [PRINTABLE, GROUNDING, TRACE]);
  for (const key of ["report", "query"]) {
    Object.defineProperty(ctx, key, {
      get() {
        throw new Error(`ctx.${key} read on /r`);
      },
    });
  }
  const calls = [];
  globalThis.window = {
    print: () => calls.push("print"),
    matchMedia: () => ({ matches: true }),
    dispatchEvent: (event) => calls.push(event.type),
  };
  globalThis.document = {
    getElementById: (id) => ({ scrollIntoView: () => calls.push(id) }),
  };
  t.after(() => {
    delete globalThis.window;
    delete globalThis.document;
  });

  // Every command's predicate runs here, not only the report actions.
  const actions = listed(ctx).filter((c) => c.group === "Report actions");
  for (const action of actions) action.run(ctx);
  assert.deepEqual(calls, ["print", GROUNDING, "sec-recon:ssvc-trace"]);
});

test("on /triage the report actions follow the selection", () => {
  // The page is ignored there, so both extremes must agree.
  for (const page of [[], [PRINTABLE, GROUNDING, TRACE]]) {
    assert.deepEqual(reportActions(ctxFor("/triage", FULL, page)), [...OWN, PDF, SHOW_GROUNDING, SHOW_TRACE]);
    assert.deepEqual(reportActions(ctxFor("/triage", BARE, page)), [...OWN, PDF]);
    assert.deepEqual(reportActions(ctxFor("/triage", null, page)), []);
  }
});

test("off the report view only the selection's own exports are listed", () => {
  for (const pathname of ["/", "/dashboard", "/docs"]) {
    assert.deepEqual(reportActions(ctxFor(pathname, FULL, [PRINTABLE, GROUNDING, TRACE])), OWN);
    assert.deepEqual(reportActions(ctxFor(pathname, null)), []);
  }
});
