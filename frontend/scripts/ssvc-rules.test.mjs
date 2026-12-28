// Contract tests for the shared-report consistency check (src/lib/ssvc-rules.ts).
// On /r the verdict is whatever the link says; the check recomputes it from the
// CVE fields the same link carries and says whether the two agree. It is a
// consistency check and never a verification: the link wrote the fields too.
//
// The mirror is held to the backend by tests/fixtures/ssvc_vectors.json, which
// tests/agent/test_ssvc_vectors.py runs against agent/ssvc.py and this file
// runs against the mirror.
//
//   npm run test:contracts

import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";

import {
  SSVC_RULES,
  bandForScore,
  checkSharedVerdict,
  decideForSignals,
  describeSharedVerdict,
  recomputeVerdict,
  signalsFromLink,
} from "../src/lib/ssvc-rules.ts";

const fixturesDir = new URL("../src/demo/fixtures/", import.meta.url);
const VECTORS = JSON.parse(
  readFileSync(new URL("../../tests/fixtures/ssvc_vectors.json", import.meta.url), "utf8"),
);

// A CVE with no signal at all: every rule but the last is false for it.
const cve = (id, signals = {}) => ({
  cve_id: id,
  summary: "A flaw.",
  cvss_v3_score: 3.1,
  severity: "low",
  exploits_public: false,
  affected_products: [],
  nvd_url: `https://nvd.nist.gov/vuln/detail/${id}`,
  in_kev_catalog: false,
  kev_due_date: null,
  known_ransomware_use: null,
  epss_probability: null,
  epss_percentile: null,
  ...signals,
});

const claim = (decision, rule, driving_cve, extra = {}) => ({
  decision,
  rule,
  rationale: "As the link wrote it.",
  driving_cve,
  ...extra,
});

// The signals that reach each rule and no rule above it.
const RULE_FIXTURES = {
  ransomware: { in_kev_catalog: true, known_ransomware_use: true },
  "kev-active-exploitation": { in_kev_catalog: true, known_ransomware_use: false },
  "public-exploit+high-epss": { exploits_public: true, epss_probability: 0.7 },
  "public-exploit": { exploits_public: true, epss_probability: 0.2 },
  "high-epss": { epss_probability: 0.01, epss_percentile: 0.96 },
  "elevated-epss": { epss_probability: 0.2, severity: "low" },
  "high-severity-no-exploitation": { severity: "high" },
  baseline: {},
};

const KEV_RANSOMWARE = cve("CVE-2021-44228", { ...RULE_FIXTURES.ransomware, severity: "critical" });
const QUIET = cve("CVE-2024-35195");
const UNLISTED = "CVE-2024-3094";
// What a verdict computed over a trajectory carries, with nothing unverified.
const TRAJECTORY = { basis: "evidence", unverified_signals: [] };

const UNDETERMINED_TITLE = "The signals in this link do not determine the verdict.";
const DANGER_TITLE = "Dangerous mismatch: the claimed verdict is lower than this link's own signals give.";

const noteFor = (report) => describeSharedVerdict(checkSharedVerdict(report));

// --- the mirror, against the vectors the backend also runs ------------------

test("vectors: no section of the fixture is empty", () => {
  // The loops below register no test for an empty section, and nothing fails.
  for (const section of ["bands", "decide", "reduce", "runs"]) {
    assert.ok(VECTORS[section].length > 0, section);
  }
});

test("vectors: a CVSS score lands in the backend's band", () => {
  for (const [score, band] of VECTORS.bands) assert.equal(bandForScore(score), band, `${score}`);
});

for (const vector of VECTORS.decide) {
  test(`vectors, one CVE: ${vector.name}`, () => {
    assert.deepEqual(decideForSignals(vector.signals), { decision: vector.decision, rule: vector.rule });
  });
}

test("vectors: they reach every rule of the table, and name no other", () => {
  assert.deepEqual(
    new Set(VECTORS.decide.map((vector) => vector.rule)),
    new Set(SSVC_RULES.map((rule) => rule.id)),
  );
});

// A report CVE carrying the vector's signals, read the way a verdict with no
// `basis` reads it: every signal from its field.
const cveFromSignals = (id, signals) =>
  cve(id, {
    in_kev_catalog: signals.in_kev,
    known_ransomware_use: signals.known_ransomware,
    exploits_public: signals.exploit_public,
    epss_probability: signals.epss_probability,
    epss_percentile: signals.epss_percentile,
    severity: signals.severity,
  });

for (const vector of VECTORS.reduce) {
  test(`vectors, several CVEs: ${vector.name}`, () => {
    const cves = vector.items.map(([id, signals]) => cveFromSignals(id, signals));
    assert.deepEqual(recomputeVerdict(cves), {
      decision: vector.decision,
      rule: vector.rule,
      driving_cve: vector.driving_cve,
    });
  });
}

// The backend test builds the tool returns these fields were copied from and
// asserts the server stamps `vector.ssvc`. Here: that report, shared as a link.
for (const vector of VECTORS.runs) {
  test(`vectors, a server verdict as a link: ${vector.name}`, () => {
    const cves = vector.cves.map((fields) => cve(fields.cve_id, fields));
    const check = checkSharedVerdict({ cves, ssvc: { rationale: "As the server wrote it.", ...vector.ssvc } });
    assert.equal(check.kind, vector.link);
    if (check.kind === "undetermined") assert.equal(check.reason, "omitted-driver");
  });
}

test("every rule of the table is reached by a fixture", () => {
  assert.deepEqual(Object.keys(RULE_FIXTURES), SSVC_RULES.map((rule) => rule.id));
  for (const rule of SSVC_RULES) {
    assert.deepEqual(recomputeVerdict([cve("CVE-2024-0001", RULE_FIXTURES[rule.id])]), {
      decision: rule.outcome,
      rule: rule.id,
      driving_cve: "CVE-2024-0001",
    });
  }
});

// --- where a CVE's severity comes from ---------------------------------------

test("an evidence or mixed verdict reads severity from the CVSS score, not the model's field", () => {
  const severity = (fields, extra) =>
    signalsFromLink(cve("CVE-2024-0001", fields), claim("Track", "baseline", null, extra)).severity;
  for (const basis of ["evidence", "mixed"]) {
    assert.equal(severity({ cvss_v3_score: null, severity: "critical" }, { basis }), null);
    assert.equal(severity({ cvss_v3_score: 6.5, severity: "high" }, { basis }), "medium");
    assert.equal(severity({ cvss_v3_score: 8.1, severity: "medium" }, { basis }), "high");
  }
});

test("severity is the model's field when the verdict says it fell back to it", () => {
  const fields = { cvss_v3_score: null, severity: "critical" };
  const severity = (extra) =>
    signalsFromLink(cve("CVE-2024-0001", fields), claim("Track", "baseline", null, extra)).severity;
  assert.equal(severity({ basis: "mixed", unverified_signals: ["CVE-2024-0001:severity"] }), "critical");
  // Another CVE's severity, or another signal of this CVE, is not this fallback.
  assert.equal(severity({ basis: "mixed", unverified_signals: ["CVE-2024-0002:severity"] }), null);
  assert.equal(severity({ basis: "mixed", unverified_signals: ["CVE-2024-0001:kev"] }), null);
});

test("severity is the model's field with no trajectory, and on a verdict older than basis", () => {
  const subject = cve("CVE-2024-0001", { cvss_v3_score: null, severity: "critical" });
  assert.equal(signalsFromLink(subject, claim("Track", "baseline", null, { basis: "report" })).severity, "critical");
  assert.equal(signalsFromLink(subject, claim("Track", "baseline", null)).severity, "critical");
  assert.equal(signalsFromLink(subject, null).severity, "critical");
});

test("no v3 score and a model-written critical is consistent with Track on an evidence verdict", () => {
  const subject = cve("CVE-2024-0001", {
    cvss_v3_score: null,
    severity: "critical",
    epss_probability: 0.02,
    epss_percentile: 0.4,
  });
  const report = (extra) => ({ cves: [subject], ssvc: claim("Track", "baseline", subject.cve_id, extra) });
  assert.equal(checkSharedVerdict(report({ basis: "evidence", unverified_signals: [] })).kind, "consistent");
  // The same fields under a report-basis verdict give Track*: there the claim is low.
  assert.equal(checkSharedVerdict(report({ basis: "report" })).direction, "lower");
});

// --- the check ---------------------------------------------------------------

test("a forged downgrade is a dangerous mismatch", () => {
  const forged = { cves: [KEV_RANSOMWARE], ssvc: claim("Track", "baseline", KEV_RANSOMWARE.cve_id) };
  const check = checkSharedVerdict(forged);
  assert.deepEqual(check, {
    kind: "mismatch",
    direction: "lower",
    claimed: "Track",
    recomputed: { decision: "Act", rule: "ransomware", driving_cve: KEV_RANSOMWARE.cve_id },
  });
  const note = describeSharedVerdict(check);
  assert.equal(note.tone, "danger");
  assert.equal(note.title, DANGER_TITLE);
  assert.ok(note.text.includes("The link claims Track."));
  assert.ok(
    note.text.includes(
      "gives Act (rule ransomware, driven by CVE-2021-44228), which is more urgent than the claimed Track.",
    ),
  );
  assert.ok(note.text.includes("Do not rely on the claimed verdict."));
  assert.ok(note.text.includes("so a real report's verdict can disagree with its own fields."));
  assert.ok(
    note.text.endsWith(
      "Seen through a link, such a report cannot be told apart from one whose verdict was edited.",
    ),
  );
});

test("a downgrade by one step is still the dangerous direction", () => {
  const forged = { cves: [KEV_RANSOMWARE], ssvc: claim("Attend", "public-exploit", KEV_RANSOMWARE.cve_id) };
  assert.equal(checkSharedVerdict(forged).direction, "lower");
});

test("a decision edited alone, its rule and driver left in place, is a mismatch", () => {
  // The rule and the driver are still what the table gives: only the decision
  // tells the claim from the recomputed verdict.
  for (const basis of [{}, TRAJECTORY, { basis: "mixed", unverified_signals: [] }]) {
    const where = JSON.stringify(basis);
    const lowered = { cves: [KEV_RANSOMWARE], ssvc: claim("Track", "ransomware", KEV_RANSOMWARE.cve_id, basis) };
    const down = checkSharedVerdict(lowered);
    assert.equal(down.kind, "mismatch", where);
    assert.equal(down.direction, "lower", where);
    assert.equal(describeSharedVerdict(down).tone, "danger", where);

    const raised = { cves: [QUIET], ssvc: claim("Act", "baseline", QUIET.cve_id, basis) };
    const up = checkSharedVerdict(raised);
    assert.equal(up.kind, "mismatch", where);
    assert.equal(up.direction, "higher", where);
    assert.equal(describeSharedVerdict(up).tone, "warning", where);
  }
});

test("an unverified_signals entry does not hide a downgrade", () => {
  // The entries name signals the server took from the report fields, the very
  // fields a link carries: such a verdict is compared like any other.
  for (const unverified_signals of [[""], ["CVE-2021-44228:kev"], ["CVE-2021-44228:severity"], []]) {
    for (const basis of ["mixed", "report", "evidence", undefined]) {
      const forged = {
        cves: [KEV_RANSOMWARE],
        ssvc: claim("Track", "baseline", KEV_RANSOMWARE.cve_id, { basis, unverified_signals }),
      };
      const note = noteFor(forged);
      assert.equal(note.tone, "danger", `${basis} ${JSON.stringify(unverified_signals)}`);
      assert.equal(note.title, DANGER_TITLE);
    }
  }
});

test("a forgery that rewrites its signals too reads as consistent", () => {
  // By design, and the reason the note never says more than "consistent": the
  // link carries the signals as well as the verdict, so whoever lowers both
  // passes. The check catches the downgrade that leaves the signals in place.
  const laundered = cve(KEV_RANSOMWARE.cve_id);
  const forged = { cves: [laundered], ssvc: claim("Track", "baseline", laundered.cve_id) };
  const check = checkSharedVerdict(forged);
  assert.equal(check.kind, "consistent");
  const note = describeSharedVerdict(check);
  assert.equal(note.tone, "neutral");
  assert.equal(note.title, "Consistent with the signals in this link.");
  assert.doesNotMatch(`${note.title} ${note.text}`, /verif|valid|confirm|correct|genuine|authentic/i);
});

test("a claim above the signals, or by another rule or CVE, is a mismatch without the danger", () => {
  const higher = checkSharedVerdict({ cves: [QUIET], ssvc: claim("Act", "ransomware", QUIET.cve_id) });
  assert.equal(higher.direction, "higher");
  const higherNote = describeSharedVerdict(higher);
  assert.match(higherNote.title, /^Mismatch: the claimed verdict is higher/);
  assert.ok(higherNote.text.includes("which is less urgent than the claimed Act."));

  const otherRule = checkSharedVerdict({
    cves: [KEV_RANSOMWARE],
    ssvc: claim("Act", "kev-active-exploitation", KEV_RANSOMWARE.cve_id),
  });
  const otherDriver = checkSharedVerdict({
    cves: [KEV_RANSOMWARE, cve("CVE-2024-0004", RULE_FIXTURES.ransomware)],
    ssvc: claim("Act", "ransomware", "CVE-2024-0004"),
  });
  for (const check of [higher, otherRule, otherDriver]) {
    assert.equal(check.kind, "mismatch");
    assert.equal(describeSharedVerdict(check).tone, "warning");
  }
  assert.equal(otherRule.direction, "same");
  assert.equal(otherDriver.direction, "same");
});

test("a verdict that names no driver is compared on decision and rule", () => {
  const check = checkSharedVerdict({ cves: [KEV_RANSOMWARE], ssvc: claim("Act", "ransomware", null) });
  assert.equal(check.kind, "consistent");
  const empty = { cves: [], ssvc: claim("Track", "no-cves", null) };
  assert.equal(checkSharedVerdict(empty).kind, "consistent");
});

// --- cannot tell ---------------------------------------------------------------

test("cannot tell: the link has no verdict", () => {
  const check = checkSharedVerdict({ cves: [KEV_RANSOMWARE], ssvc: null });
  assert.deepEqual(check, { kind: "undetermined", reason: "no-verdict" });
  const note = describeSharedVerdict(check);
  assert.equal(note.tone, "neutral");
  assert.equal(note.title, UNDETERMINED_TITLE);
  assert.doesNotMatch(note.text, /mismatch|consistent/i);
});

test("cannot tell: an unlisted CVE claims a verdict above every listed one", () => {
  // The one shape a server emits with a driver the report leaves out.
  const report = { cves: [QUIET], ssvc: claim("Act", "kev-active-exploitation", UNLISTED, TRAJECTORY) };
  const check = checkSharedVerdict(report);
  assert.deepEqual(check, {
    kind: "undetermined",
    reason: "omitted-driver",
    driver: UNLISTED,
    claimed: "Act",
    recomputed: { decision: "Track", rule: "baseline", driving_cve: QUIET.cve_id },
  });
  const note = describeSharedVerdict(check);
  assert.equal(note.tone, "neutral");
  assert.equal(note.title, UNDETERMINED_TITLE);
  assert.doesNotMatch(note.text, /mismatch|consistent/i);
  assert.ok(note.text.includes(`names ${UNLISTED} as its driver`));
  assert.ok(
    note.text.includes(
      "give Track (rule baseline, driven by CVE-2024-35195), which is less urgent than the claimed Act.",
    ),
  );
});

test("an unlisted driver is cannot-tell only for a rule an omitted CVE can bring", () => {
  // ssvc.py::omitted_cves: Attend or higher, or Track* on EPSS. A high CVSS
  // alone never puts an omitted CVE in the verdict, and Track is never above.
  const omittable = [
    "ransomware",
    "kev-active-exploitation",
    "public-exploit+high-epss",
    "public-exploit",
    "high-epss",
    "elevated-epss",
  ];
  for (const rule of SSVC_RULES) {
    const ssvc = claim(rule.outcome, rule.id, UNLISTED, TRAJECTORY);
    const check = checkSharedVerdict({ cves: [QUIET], ssvc });
    assert.equal(check.kind, omittable.includes(rule.id) ? "undetermined" : "mismatch", rule.id);
  }
  // The same claim about a CVE the report does list, or about none, is not an
  // omitted-CVE claim: the listed fields decide it.
  for (const driver of [QUIET.cve_id, null]) {
    const ssvc = claim("Act", "kev-active-exploitation", driver, TRAJECTORY);
    const check = checkSharedVerdict({ cves: [QUIET], ssvc });
    assert.equal(check.kind, "mismatch", `${driver}`);
    assert.equal(check.direction, "higher", `${driver}`);
  }
});

test("an unlisted driver is cannot-tell only on a verdict that says it had a trajectory", () => {
  // ssvc.py::assess_ssvc looks for omitted CVEs only over a trajectory: with
  // none (basis report), and before `basis` existed, the driver is always listed.
  const report = (extra) => ({ cves: [QUIET], ssvc: claim("Act", "kev-active-exploitation", UNLISTED, extra) });
  for (const basis of ["evidence", "mixed"]) {
    assert.equal(checkSharedVerdict(report({ basis })).kind, "undetermined", basis);
  }
  for (const extra of [{ basis: "report" }, {}]) {
    const check = checkSharedVerdict(report(extra));
    assert.equal(check.kind, "mismatch", JSON.stringify(extra));
    assert.equal(check.direction, "higher", JSON.stringify(extra));
  }
});

test("an unlisted driver does not hide a downgrade", () => {
  // No server emits this: it lists the report's CVEs first, so a verdict driven
  // by an omitted CVE is always above every listed one.
  // Under a trajectory basis the last two are claims an omitted CVE could make
  // if it were above the listed ones: only the comparison with the listed
  // fields keeps them out of "cannot tell".
  for (const basis of [TRAJECTORY, { basis: "mixed", unverified_signals: [] }, {}]) {
    for (const [decision, rule] of [
      ["Track", "baseline"],
      ["Track*", "elevated-epss"],
      ["Attend", "public-exploit"],
    ]) {
      const where = `${rule} ${JSON.stringify(basis)}`;
      const forged = { cves: [KEV_RANSOMWARE], ssvc: claim(decision, rule, UNLISTED, basis) };
      const check = checkSharedVerdict(forged);
      assert.equal(check.kind, "mismatch", where);
      assert.equal(check.direction, "lower", where);
      const note = describeSharedVerdict(check);
      assert.equal(note.tone, "danger", where);
      assert.equal(note.title, DANGER_TITLE);
      assert.ok(note.text.includes(`which is more urgent than the claimed ${decision}.`));
    }
  }
});

test("an unlisted driver that only ties the listed CVEs, or misnames its rule, is a mismatch", () => {
  // On a tie the server keeps the listed CVE, trajectory or not.
  for (const basis of [TRAJECTORY, { basis: "mixed", unverified_signals: [] }, {}]) {
    const ssvc = claim("Act", "ransomware", UNLISTED, basis);
    const tie = checkSharedVerdict({ cves: [KEV_RANSOMWARE], ssvc });
    assert.equal(tie.kind, "mismatch", JSON.stringify(basis));
    assert.equal(tie.direction, "same", JSON.stringify(basis));
  }
  // A rule that does not give the claimed decision, or is not in the table.
  for (const rule of ["elevated-epss", "public-exploit", "no-cves", "![](https://evil.example/)"]) {
    const check = checkSharedVerdict({ cves: [QUIET], ssvc: claim("Act", rule, UNLISTED, TRAJECTORY) });
    assert.equal(check.kind, "mismatch", rule);
    assert.equal(check.direction, "higher", rule);
  }
});

// --- known limits ----------------------------------------------------------------
// Today's behaviour, pinned so that a change to it is a decision. Not a
// guarantee: the first two tests each show a downgrade the check does not catch.
// The severity source is picked by `basis` and by a "<CVE-ID>:severity" entry,
// and the link writes both.

const HIGH_SEVERITY = "high-severity-no-exploitation";

test("known limit: naming the severity as unverified, or dropping the trajectory, turns Track* into a consistent Track", () => {
  // The score bands high, the model wrote medium: over a trajectory the server
  // reads the score and stamps Track*.
  const subject = cve("CVE-2024-0001", { cvss_v3_score: 8.1, severity: "medium" });
  const report = (decision, rule, extra) => ({
    cves: [subject],
    ssvc: claim(decision, rule, subject.cve_id, extra),
  });
  assert.equal(checkSharedVerdict(report("Track*", HIGH_SEVERITY, TRAJECTORY)).kind, "consistent");
  // Lowering the verdict alone is caught.
  assert.equal(checkSharedVerdict(report("Track", "baseline", TRAJECTORY)).direction, "lower");
  // Each of these moves the severity to the model's field, with no CVE field touched.
  for (const extra of [
    { basis: "evidence", unverified_signals: ["CVE-2024-0001:severity"] },
    { basis: "mixed", unverified_signals: ["CVE-2024-0001:severity"] },
    { basis: "report", unverified_signals: [] },
    {},
  ]) {
    assert.equal(checkSharedVerdict(report("Track", "baseline", extra)).kind, "consistent", JSON.stringify(extra));
  }
});

test("known limit: claiming a trajectory turns a report-basis Track* into a consistent Track", () => {
  // No v3 score, the model wrote critical: with no trajectory the server reads
  // the model's field and stamps Track*.
  const subject = cve("CVE-2024-0001", { cvss_v3_score: null, severity: "critical" });
  const report = (decision, rule, extra) => ({
    cves: [subject],
    ssvc: claim(decision, rule, subject.cve_id, extra),
  });
  assert.equal(checkSharedVerdict(report("Track*", HIGH_SEVERITY, { basis: "report" })).kind, "consistent");
  assert.equal(checkSharedVerdict(report("Track", "baseline", { basis: "report" })).direction, "lower");
  for (const basis of ["evidence", "mixed"]) {
    const check = checkSharedVerdict(report("Track", "baseline", { basis, unverified_signals: [] }));
    assert.equal(check.kind, "consistent", basis);
  }
});

test("the severity switch reaches no further than a Track* that rests on severity alone", () => {
  const switches = [
    { basis: "evidence", unverified_signals: [] },
    { basis: "evidence", unverified_signals: ["CVE-2024-0001:severity"] },
    { basis: "mixed", unverified_signals: ["CVE-2024-0001:severity"] },
    { basis: "report", unverified_signals: [] },
    {},
  ];
  for (const fields of [
    // Field and score agree: there is nothing to switch between.
    { cvss_v3_score: 8.1, severity: "high" },
    // They disagree, but another signal holds the verdict at Track* or above.
    { cvss_v3_score: 8.1, severity: "medium", epss_probability: 0.2 },
    { cvss_v3_score: 8.1, severity: "medium", exploits_public: true },
    { cvss_v3_score: 8.1, severity: "medium", in_kev_catalog: true },
  ]) {
    const subject = cve("CVE-2024-0001", fields);
    for (const extra of switches) {
      const check = checkSharedVerdict({
        cves: [subject],
        ssvc: claim("Track", "baseline", subject.cve_id, extra),
      });
      assert.equal(check.direction, "lower", `${JSON.stringify(fields)} ${JSON.stringify(extra)}`);
    }
  }
});

// --- the words -----------------------------------------------------------------

test("the rule the link claims never reaches the statement", () => {
  // Free text an author controls: the page and the Markdown export share these
  // words, so the only link values in them are a validated decision and CVE id.
  const hostile = "![](https://evil.example/)";
  for (const report of [
    { cves: [KEV_RANSOMWARE], ssvc: claim("Track", hostile, KEV_RANSOMWARE.cve_id) },
    { cves: [KEV_RANSOMWARE], ssvc: claim("Act", hostile, KEV_RANSOMWARE.cve_id) },
    { cves: [QUIET], ssvc: claim("Act", hostile, UNLISTED, TRAJECTORY) },
  ]) {
    const note = noteFor(report);
    assert.equal(`${note.title} ${note.text}`.includes("evil.example"), false);
  }
});

test("every statement is plain ASCII", () => {
  const reports = [
    { cves: [KEV_RANSOMWARE], ssvc: null },
    { cves: [QUIET], ssvc: claim("Act", "kev-active-exploitation", UNLISTED, TRAJECTORY) },
    { cves: [KEV_RANSOMWARE], ssvc: claim("Act", "ransomware", KEV_RANSOMWARE.cve_id) },
    { cves: [KEV_RANSOMWARE], ssvc: claim("Track", "baseline", KEV_RANSOMWARE.cve_id) },
    { cves: [QUIET], ssvc: claim("Act", "ransomware", QUIET.cve_id) },
    { cves: [KEV_RANSOMWARE], ssvc: claim("Act", "kev-active-exploitation", KEV_RANSOMWARE.cve_id) },
  ];
  const tones = new Set();
  for (const report of reports) {
    const note = noteFor(report);
    tones.add(`${note.tone}: ${note.title}`);
    assert.match(`${note.title} ${note.text}`, /^[\x20-\x7e]+$/);
  }
  // Every title the check can give.
  assert.equal(tones.size, 5);
});

test("every committed demo capture is consistent with its own signals", () => {
  // Real server verdicts: a share link minted from the demo must not warn.
  const files = readdirSync(fixturesDir).filter((f) => f.endsWith(".json"));
  assert.ok(files.length > 0);
  for (const file of files) {
    const fixture = JSON.parse(readFileSync(new URL(file, fixturesDir), "utf8"));
    const final = fixture.frames.find((f) => f.event === "final");
    assert.equal(checkSharedVerdict(final.data).kind, "consistent", file);
  }
});
