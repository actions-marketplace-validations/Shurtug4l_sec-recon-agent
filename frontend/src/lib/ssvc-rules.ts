// The frontend's one copy of the SSVC rule table, and the consistency check a
// shared report gets from it. src/sec_recon_agent/agent/ssvc.py is the
// authority: `decide_for_signals` for the rules, `assess_from_signals` for the
// reduction over CVEs, `_derive_signals` and `omitted_cves` for what a verdict
// was computed from. Keep this file in step with it: both sides run
// tests/fixtures/ssvc_vectors.json (tests/agent/test_ssvc_vectors.py there,
// scripts/ssvc-rules.test.mjs here), so a drift fails one of them.
//
// No value imports on purpose: the test runs this file directly under Node,
// with no bundler or path aliases.

import type { CVEReference, Severity, SsvcAssessment, SsvcDecision, TriageReport } from "./types";

const EPSS_HIGH_PROBABILITY = 0.5;
const EPSS_HIGH_PERCENTILE = 0.95;
const EPSS_WATCH_PROBABILITY = 0.1;

export interface SsvcSignals {
  in_kev: boolean;
  known_ransomware: boolean | null;
  exploit_public: boolean;
  epss_probability: number | null;
  epss_percentile: number | null;
  severity: Severity | null;
}

export interface SsvcRule {
  id: string;
  outcome: SsvcDecision;
  when: string; // plain-language condition, in the LLM-free voice of the code
  signal: string; // the mono predicate, mirroring the guard in the code
  holds: (sig: SsvcSignals) => boolean;
}

function epssHigh(sig: SsvcSignals): boolean {
  return (
    (sig.epss_probability !== null && sig.epss_probability >= EPSS_HIGH_PROBABILITY) ||
    (sig.epss_percentile !== null && sig.epss_percentile >= EPSS_HIGH_PERCENTILE)
  );
}

// First match wins, top to bottom.
export const SSVC_RULES: SsvcRule[] = [
  {
    id: "ransomware",
    outcome: "Act",
    when: "Associated with known ransomware campaigns (CISA's top escalator on a KEV entry).",
    signal: "known_ransomware = true",
    holds: (sig) => sig.known_ransomware === true,
  },
  {
    id: "kev-active-exploitation",
    outcome: "Act",
    when: "On the CISA KEV catalog: exploitation in the wild is confirmed, not predicted.",
    signal: "in_kev = true",
    holds: (sig) => sig.in_kev,
  },
  {
    id: "public-exploit+high-epss",
    outcome: "Act",
    when: "Public exploit code exists and EPSS predicts high near-term exploitation: effectively imminent.",
    signal: "exploit_public AND epss_high",
    holds: (sig) => sig.exploit_public && epssHigh(sig),
  },
  {
    id: "public-exploit",
    outcome: "Attend",
    when: "A public exploit or proof-of-concept exists, without an active-exploitation or high-EPSS signal.",
    signal: "exploit_public",
    holds: (sig) => sig.exploit_public,
  },
  {
    id: "high-epss",
    outcome: "Attend",
    when: "EPSS predicts high near-term exploitation, with no known public exploit yet.",
    signal: "epss_high",
    holds: epssHigh,
  },
  {
    id: "elevated-epss",
    outcome: "Track*",
    when: "EPSS is elevated but below the high-risk threshold: worth watching, not yet attending.",
    signal: "epss_probability >= 0.10",
    holds: (sig) => sig.epss_probability !== null && sig.epss_probability >= EPSS_WATCH_PROBABILITY,
  },
  {
    id: "high-severity-no-exploitation",
    outcome: "Track*",
    when: "High or critical CVSS severity with no exploitation signal observed yet.",
    signal: "severity in {critical, high}",
    holds: (sig) => sig.severity === "critical" || sig.severity === "high",
  },
  {
    id: "baseline",
    outcome: "Track",
    when: "No active-exploitation, public-exploit, or high-EPSS signal observed.",
    signal: "default",
    holds: () => true,
  },
];

// The rule id the server stamps when no CVE was assessed.
export const NO_CVES_RULE = "no-cves";

const DECISION_RANK: Record<SsvcDecision, number> = { Track: 0, "Track*": 1, Attend: 2, Act: 3 };

export interface Verdict {
  decision: SsvcDecision;
  rule: string;
  driving_cve: string | null;
}

export function decideForSignals(sig: SsvcSignals): { decision: SsvcDecision; rule: string } {
  // The last rule always holds.
  const rule = SSVC_RULES.find((r) => r.holds(sig)) as SsvcRule;
  return { decision: rule.outcome, rule: rule.id };
}

// NVD qualitative band for a CVSS base score (ssvc.py::band_for_score).
export function bandForScore(score: number): Severity {
  if (score >= 9.0) return "critical";
  if (score >= 7.0) return "high";
  if (score >= 4.0) return "medium";
  if (score >= 0.1) return "low";
  return "info";
}

// Whether the claimed verdict says it was computed over a trajectory
// (ssvc.py::assess_ssvc stamps "report" when it had none).
function overTrajectory(claimed: SsvcAssessment | null): claimed is SsvcAssessment {
  return claimed?.basis === "evidence" || claimed?.basis === "mixed";
}

// One CVE's signals as the claimed verdict says it read them, from the fields
// a link carries. For every signal but severity the report field is the
// model's copy of the tool return, or the value the server fell back to.
// Severity has two sources (ssvc.py::_derive_signals): a verdict computed over
// a trajectory (basis "evidence" or "mixed") bands the CVSS v3 score of the NVD
// record, with no severity at all when the record has no score, and reads the
// model-written `severity` only when no record came back, which it names as
// "<CVE-ID>:severity" in unverified_signals. A verdict with no trajectory
// (basis "report") reads the model-written field (ssvc.py::signals_from_report),
// and so did every verdict stamped before `basis` existed. Both switches are
// the link's own words, so a link can pick the source: where one of the two is
// high or critical and the other is not (a missing score is neither) it can
// move a Track* by high-severity-no-exploitation to Track, or back, and still
// read as consistent.
export function signalsFromLink(cve: CVEReference, claimed: SsvcAssessment | null): SsvcSignals {
  const banded =
    overTrajectory(claimed) &&
    !claimed.unverified_signals?.includes(`${cve.cve_id.toUpperCase()}:severity`);
  const score = cve.cvss_v3_score;
  return {
    in_kev: cve.in_kev_catalog,
    known_ransomware: cve.known_ransomware_use,
    exploit_public: cve.exploits_public,
    epss_probability: cve.epss_probability,
    epss_percentile: cve.epss_percentile,
    severity: banded ? (score === null ? null : bandForScore(score)) : cve.severity,
  };
}

// The most urgent CVE decides; on a tie the first one listed keeps the verdict.
// `claimed` only says where each severity comes from (signalsFromLink).
export function recomputeVerdict(cves: CVEReference[], claimed: SsvcAssessment | null = null): Verdict {
  let best: Verdict = { decision: "Track", rule: NO_CVES_RULE, driving_cve: null };
  let bestRank = -1;
  for (const cve of cves) {
    const { decision, rule } = decideForSignals(signalsFromLink(cve, claimed));
    if (DECISION_RANK[decision] > bestRank) {
      bestRank = DECISION_RANK[decision];
      best = { decision, rule, driving_cve: cve.cve_id };
    }
  }
  return best;
}

// What the rule table says about a shared report's verdict, from the fields the
// link carries and nothing else. The server decides from tool returns and can
// count a CVE the report leaves out; a link holds neither, so "consistent" means
// the verdict matches the link's own inputs, never that the inputs are true.
// `unverified_signals` does not get in the way: it names the signals the server
// took from the report fields, which are the fields a link carries. One entry
// does more: on a verdict with basis "evidence" or "mixed", "<CVE-ID>:severity"
// moves that CVE's severity to the model-written field (signalsFromLink).
// `basis` itself is the other switch; together they are the one known limit.
export type SharedVerdictCheck =
  | { kind: "consistent"; recomputed: Verdict }
  | {
      kind: "mismatch";
      // The claimed decision against the recomputed one. "lower" is the
      // dangerous direction: less urgent than the link's own signals.
      direction: "lower" | "higher" | "same";
      claimed: SsvcDecision;
      recomputed: Verdict;
    }
  | { kind: "undetermined"; reason: "no-verdict" }
  | {
      kind: "undetermined";
      reason: "omitted-driver";
      driver: string;
      claimed: SsvcDecision;
      recomputed: Verdict;
    };

// Whether the claimed verdict is one a CVE the report leaves out can bring.
// ssvc.py::assess_ssvc looks for such CVEs only over a trajectory (with none
// it reduces the report's CVEs and returns), and ssvc.py::omitted_cves keeps
// one only when it decides Attend or higher, or Track* on EPSS (`urgent or
// rule == "elevated-epss"`): a high CVSS alone, or nothing at all, never counts.
function omittedCveCanDecide(claimed: SsvcAssessment): boolean {
  return (
    overTrajectory(claimed) &&
    SSVC_RULES.some(
      (rule) =>
        rule.id === claimed.rule &&
        rule.outcome === claimed.decision &&
        (DECISION_RANK[rule.outcome] >= DECISION_RANK.Attend || rule.id === "elevated-epss"),
    )
  );
}

export function checkSharedVerdict(report: Pick<TriageReport, "ssvc" | "cves">): SharedVerdictCheck {
  const claimed = report.ssvc;
  if (!claimed) return { kind: "undetermined", reason: "no-verdict" };
  const recomputed = recomputeVerdict(report.cves, claimed);
  const gap = DECISION_RANK[claimed.decision] - DECISION_RANK[recomputed.decision];
  const driver = claimed.driving_cve;
  // The server reduces the listed CVEs first and keeps the first on a tie
  // (ssvc.py::assess_ssvc builds `items` listed-first, assess_from_signals
  // compares with a strict `>`), so a CVE the report omits drives a verdict only
  // when it is more urgent than every listed one. A link cannot recompute that
  // claim. Any other verdict naming an unlisted driver is a shape no server
  // emits, and is compared like the rest.
  const unlisted = driver !== null && !report.cves.some((cve) => cve.cve_id === driver);
  if (unlisted && gap > 0 && omittedCveCanDecide(claimed)) {
    return {
      kind: "undetermined",
      reason: "omitted-driver",
      driver,
      claimed: claimed.decision,
      recomputed,
    };
  }
  if (gap === 0 && claimed.rule === recomputed.rule && (!driver || driver === recomputed.driving_cve)) {
    return { kind: "consistent", recomputed };
  }
  return {
    kind: "mismatch",
    direction: gap < 0 ? "lower" : gap > 0 ? "higher" : "same",
    claimed: claimed.decision,
    recomputed,
  };
}

export interface SharedVerdictNote {
  tone: "neutral" | "warning" | "danger";
  title: string;
  text: string;
}

function phrase(verdict: Verdict): string {
  const driver = verdict.driving_cve ? `, driven by ${verdict.driving_cve}` : "";
  return `${verdict.decision} (rule ${verdict.rule}${driver})`;
}

const NOT_REPRODUCIBLE =
  "A live run decides from its tool returns, which a link does not carry, so a real report's verdict can disagree with its own fields. Seen through a link, such a report cannot be told apart from one whose verdict was edited.";

// The same words on the page and in the Markdown export. Plain text built from
// validated enums and ids only: the claimed rule is free text and stays out.
export function describeSharedVerdict(check: SharedVerdictCheck): SharedVerdictNote {
  if (check.kind === "consistent") {
    return {
      tone: "neutral",
      title: "Consistent with the signals in this link.",
      text: `The fixed rule table, applied to the CVE fields this link carries, gives the claimed verdict: ${phrase(check.recomputed)}. The link wrote those fields too, so this only says the verdict matches its own inputs. It does not say the inputs are true.`,
    };
  }
  if (check.kind === "mismatch") {
    const given = `The fixed rule table, applied to the CVE fields this same link carries, gives ${phrase(check.recomputed)}`;
    if (check.direction === "lower") {
      return {
        tone: "danger",
        title: "Dangerous mismatch: the claimed verdict is lower than this link's own signals give.",
        text: `The link claims ${check.claimed}. ${given}, which is more urgent than the claimed ${check.claimed}. Do not rely on the claimed verdict. ${NOT_REPRODUCIBLE}`,
      };
    }
    if (check.direction === "higher") {
      return {
        tone: "warning",
        title: "Mismatch: the claimed verdict is higher than this link's own signals give.",
        text: `The link claims ${check.claimed}. ${given}, which is less urgent than the claimed ${check.claimed}. ${NOT_REPRODUCIBLE}`,
      };
    }
    return {
      tone: "warning",
      title: "Mismatch: the claimed rule or driving CVE is not what this link's own signals give.",
      text: `The link claims ${check.claimed}. ${given}: the same decision, reached by a different rule or CVE than the link names. ${NOT_REPRODUCIBLE}`,
    };
  }
  const title = "The signals in this link do not determine the verdict.";
  if (check.reason === "no-verdict") {
    return {
      tone: "neutral",
      title,
      text: "This link carries no SSVC verdict, so there is nothing to compare its CVE fields with.",
    };
  }
  return {
    tone: "neutral",
    title,
    text: `The verdict names ${check.driver} as its driver, and the report in this link does not list that CVE. A server counts a CVE its tools flagged even when the report leaves it out; a link carries none of that tool evidence, so the claim cannot be recomputed here. On their own, the CVE fields in this link give ${phrase(check.recomputed)}, which is less urgent than the claimed ${check.claimed}.`,
  };
}
