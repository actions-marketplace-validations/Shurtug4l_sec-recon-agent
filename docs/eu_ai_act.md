# EU AI Act position

Where `sec-recon-agent` sits under Regulation (EU) 2024/1689 (the AI Act), with the reasoning shown and the open points named.

Sources. Both texts were read on EUR-Lex on 2026-11-30: the Regulation as published in the Official Journal on 2024-07-12, and Regulation (EU) 2026/1744 (the "Digital Omnibus on AI", published 2026-07-24), which amended it. The amending act's point on Article 113 was read again on 2026-12-01. Quotations of Articles 3(14), 4, 5(1)(bb), 6(1a), 6(1b), 25(2) and 111(4), and the dates in Article 113, third paragraph, points (a) and (c), are from the amending act. Every other quotation is from the 2024 text, and so are the dates in Article 113's second paragraph and third-paragraph point (b), which the amending act does not touch. The amending act's list of amendments was read to see which provisions it touches: it leaves Articles 2(10), 2(12), 3(1), 3(3), 3(4), 3(9) to 3(11), 3(66), 6(1) to 6(4) (paragraphs 1a to 1c are inserted), 12, 14, 25(1), 27(1), 50(1) to 50(6), 53 and Annex III as they were. Guidance, delegated acts and case law were not consulted.

What this document **is**:

- The author's reading of which provisions reach this system, written so a reviewer can check each step against the text.
- A list of what would change the answer.

What this document is **not**:

- Legal advice, or a conformity assessment.
- A claim of compliance. Four questions below are left open on purpose, because they turn on interpretation the text does not settle.

## The system in the Act's terms

The triage agent is an AI system in the sense of Article 3(1): it "infers, from the input it receives, how to generate outputs such as predictions, content, recommendations, or decisions". Its output is a report for a human analyst. It takes no action on any system: it reads public vulnerability feeds and writes a prioritized recommendation.

The SBOM gate (`sec-recon-gate`) runs fixed rules with no model in the loop. This document concerns the triage agent.

The agent calls a third-party general-purpose model over an API. The obligations for general-purpose AI models sit with the model's provider, who must "make available information and documentation to providers of AI systems who intend to integrate the general-purpose AI model into their AI systems" (Article 53(1)(b)). A system built on such a model is not itself a general-purpose AI system unless it "has the capability to serve a variety of purposes" (Article 3(66)); this one serves a single purpose.

## Intended purpose

The triage agent is intended to produce prioritized vulnerability recommendations for a security analyst, who decides and acts. It is not intended for use in the management and operation of critical digital infrastructure, road traffic, or the supply of water, gas, heating or electricity (Annex III, point 2). It is not designed, documented or tested for high-risk use.

To the extent the author is its provider (see the scope section), the author specifies, for the purposes of Article 25(2) of Regulation (EU) 2024/1689, that this AI system is not to be changed into a high-risk AI system.

## Classification

**Not a prohibited practice.** The practices listed in Article 5(1), points (a) to (h), concern manipulation of persons, exploitation of their vulnerabilities, social scoring, risk assessment of natural persons for criminal offences, facial-recognition databases, emotion inference, biometric categorisation and real-time remote biometric identification. Points (ba) and (bb), added by Regulation (EU) 2026/1744, concern realistic intimate or sexually explicit material of identifiable persons generated without their consent, and "material or performance within the meaning of Article 2, points (c) and (e), of Directive 2011/93/EU". The system's inputs are CVE identifiers, software inventories and network scan output; it produces text about software and no assessment of a person.

**Not high-risk.** Article 6 gives two routes:

- Article 6(1), a safety component of a product, or a product, "covered by the Union harmonisation legislation listed in Annex I". The system is neither.
- Article 6(2), a system "referred to in Annex III". The areas in Annex III concern decisions about natural persons (biometrics, education, employment, essential services, law enforcement, migration, justice), with one exception, point 2: "Critical infrastructure: AI systems intended to be used as safety components in the management and operation of critical digital infrastructure, road traffic, or in the supply of water, gas, heating or electricity."

Point 2 is the only one close to this system. The author's reading is that it does not reach it, for the reasons below.

Article 3(14), as replaced in 2026, defines a safety component as "a component of a product or of an AI system which fulfils a safety function for that product or AI system, or the failure or malfunctioning of which endangers the health and safety of persons or property". It goes on: "for the purposes of this definition, a component fulfils a safety function where its intended purpose is to prevent or mitigate risks to health and safety of persons or property". The definition has two limbs.

On the first, the triage agent is a separate tool that reads public feeds and writes a report. It is a component of no product or AI system that runs the infrastructure. Its intended purpose is to inform patch prioritization. The author's reading is that this is not an intended purpose "to prevent or mitigate risks to health and safety of persons or property", though it can be argued that lowering the risk of a compromise mitigates a risk to property.

On the second, its failure is a wrong priority, which can contribute to harm only through an analyst's decision and a later attack. The author's reading is that this does not endanger "the health and safety of persons or property" in the sense of Article 3(14), and is not the case Article 6(1b) brings back in: "Notwithstanding paragraph 1a, AI systems the failure or malfunctioning of which would endanger health and safety shall qualify as safety components."

Article 6(1a) applies "For the purposes of this Regulation, including paragraph 1 of this Article", so it reaches Annex III as well. It says that systems "solely used for non-safety related aspects of user assistance, performance optimisation, service efficiency, automation or convenience or quality control shall not qualify as safety components". It supports the reading only together with recital 55, which puts cybersecurity on the non-safety side: safety components "are systems used to directly protect the physical integrity of critical infrastructure or the health and safety of persons and property", and "Components intended to be used solely for cybersecurity purposes should not qualify as safety components." A recital guides interpretation and does not bind, so the argument rests on the wording of Annex III and Article 3(14) and uses the recital as support.

The weak point of this reading is the indirect path. Neither Article 3(14) nor Article 6(1b) says whether harm that passes through a person's decision counts as a failure that endangers health and safety, and at an operator of critical infrastructure a vulnerability left unpatched can end there. The author reads both provisions as covering failures that endanger directly, and recital 55 supports that: safety components are "used to directly protect", and their failure "might directly lead to risks". On a wider reading, use at such an operator is the case that could fall under Annex III, point 2. The intended purpose above excludes it, so that use is a change of intended purpose under Article 25(1)(c), covered below.

Article 6(3), the derogation for Annex III systems that pose no significant risk, is not invoked. It applies to systems that are listed in Annex III, and relying on it would concede the listing and bring the documentation and registration duties of Article 6(4) with it.

## Transparency (Article 50)

Article 50 does not depend on the risk class.

- **Article 50(1)** covers "AI systems intended to interact directly with natural persons", who must be informed "unless this is obvious from the point of view of a natural person who is reasonably well-informed, observant and circumspect". The exception takes "into account the circumstances and the context of use". The user is a security analyst working with a tool presented as an LLM triage agent, and the interface labels the fields the model wrote as written by the LLM. The author's reading is that, in that context, this is obvious, so the exception applies and the duty to inform does not arise.
- **Article 50(2)** is an open point. Providers of systems "generating synthetic audio, image, video or text content" must ensure that outputs "are marked in a machine-readable format and detectable as artificially generated or manipulated"; their technical solutions must be "effective, interoperable, robust and reliable as far as this is technically feasible". The obligation "shall not apply to the extent the AI systems perform an assistive function for standard editing or do not substantially alter the input data provided by the deployer or the semantics thereof". The report's summary, recommended action and reasoning chain are text the model wrote; so are the overall severity and confidence, and the choice of which CVEs to list. The per-CVE fields are written by the model too, from what the tools returned. Each listed CVE carries a model-written summary of up to 1000 characters, and the grounding verifier re-checks its signal fields (KEV, ransomware, EPSS, CVSS, public exploit) against the tool returns. Code computes the SSVC verdict and the grounding assessment and derives the reference URLs from the validated ids. No field carries the query, and the feed data is fetched by the system: the deployer provides only the query. Whether, and to what extent, that substantially alters the input data provided by the deployer is arguable both ways, and this document does not resolve it.

What the system does today: the model identifier is exposed by `GET /v1/meta` and recorded in each audit row. Neither travels with the output: the `TriageReport` and its SARIF and OpenVEX exports carry no field that marks them as AI-generated.

Article 111(4), added by Regulation (EU) 2026/1744, sets a date: providers of systems "generating synthetic audio, image, video or text content, that have been placed on the market before 2 August 2026 shall take the necessary steps in order to comply with Article 50(2) by 2 December 2026." The transition covers systems placed on the market. It does not cover one that was only put into service (see the provider question below).

## Scope: open source and "placed on the market"

Article 2(12): "This Regulation does not apply to AI systems released under free and open-source licences, unless they are placed on the market or put into service as high-risk AI systems or as an AI system that falls under Article 5 or 50."

The repository is MIT-licensed. The exclusion is lost if the system is placed on the market or put into service as one that "falls under Article 5 or 50". Article 5 does not reach it (above). Article 50 may, and this is the second open point. The agent is intended to interact directly with its user, which is the scope of Article 50(1), and the obviousness exception lifts the duty to inform without, on the plain words, taking the system out of Article 50. Read that way, a deployment falls under Article 50 and the exclusion does not shelter it, whatever the answer on Article 50(2). The other reading, that a system Article 50 imposes nothing on does not fall under it, is arguable. This document does not settle it.

The third open point sits underneath. The obligations of a provider attach to someone who "places it on the market or puts the AI system into service under its own name or trademark, whether for payment or free of charge" (Article 3(3)). "Placing on the market" is "the first making available" on the Union market (Article 3(9)), and "making available on the market" is supply "in the course of a commercial activity, whether in return for payment or free of charge" (Article 3(10)). Whether publishing a free repository with no service attached is a commercial activity is not settled by the text. Recital 103 says of the open-source exceptions: "The fact of making AI components available through open repositories should not, in itself, constitute a monetisation." The author's reading is that this project is not placed on the market.

## Who is who when someone runs it

- A person or organization that runs the stack for its own professional use is a **deployer**: "using an AI system under its authority except where the AI system is used in the course of a personal non-professional activity" (Article 3(4)). The Act does not apply to "obligations of deployers who are natural persons using AI systems in the course of a purely personal non-professional activity" (Article 2(10)).
- Use of a system by the party that made it can be "putting into service": supply "for first use directly to the deployer or for own use in the Union for its intended purpose" (Article 3(11)).
- Whether the author is a **provider** depends on the third open point and on a fourth, the other route in Article 3(3): whether the author's development and evaluation runs are use "for its intended purpose" (Article 3(11)) under the author's own name. This document does not settle that either. If they are, Article 111(4) does not help the author, and Article 50(2), where it applies, has applied since 2026-08-02 (Article 113, second paragraph).

Where the Act covers the system (see the scope section), Article 4 (AI literacy), as replaced by Regulation (EU) 2026/1744, applies to its providers and deployers: they "shall take measures to support the development of AI literacy of their staff and other persons dealing with the operation and use of AI systems on their behalf". For a deployer of this tool, that is the analysts who read its reports.

## Dates

| Date | What applies | Source |
|---|---|---|
| 2025-02-02 | Chapters I and II (definitions, AI literacy, prohibited practices), except Article 5(1), points (ba) and (bb), and Article 5(1a) and (1b) | Article 113, third paragraph, point (a), as replaced |
| 2025-08-02 | Chapter III, Section 4; Chapters V, VII and XII (general-purpose AI models, governance, penalties), Article 101 excepted; Article 78 | Article 113, third paragraph, point (b) |
| 2026-08-02 | General application, Article 50 included | Article 113, second paragraph |
| 2026-12-02 | Article 5(1), points (ba) and (bb), and Article 5(1a) and (1b); Article 50(2) for systems placed on the market before 2026-08-02 | Article 113, third paragraph, point (a), as replaced; Article 111(4), as added |
| 2027-12-02 | High-risk obligations for Annex III systems | Article 113, third paragraph, point (c)(i), as replaced |
| 2028-08-02 | High-risk obligations for Annex I products | Article 113, third paragraph, point (c)(ii), as replaced |

## What would change the answer

**A fork that takes actions.** This system recommends and a person decides. A fork wired to automated containment does not become high-risk by that fact alone. Under Annex III, point 2, it would be high-risk if its intended purpose became use as a safety component in the management and operation of critical infrastructure. Containment of IT assets is a cybersecurity purpose, and recital 55 keeps components used solely for such purposes out of the safety components. But a fork that acts with no person in between removes the human step the reading above relies on, and Article 6(1b) then asks whether its failure or malfunctioning would endanger health and safety. At an operator of critical infrastructure it may. Such a fork needs its own classification.

If a fork did become high-risk, Article 25(1)(c) makes its provider whoever modified "the intended purpose of an AI system, including a general-purpose AI system, which has not been classified as high-risk and has already been placed on the market or put into service in such a way that the AI system concerned becomes a high-risk AI system". Under Article 25(2) the provider that initially placed the system on the market or put it into service "shall no longer be considered to be a provider of that specific AI system" and must cooperate with the new one. Article 25(2), as replaced in 2026, ends: "This paragraph shall not apply in cases where the initial provider has clearly specified that its AI system is not to be changed into a high-risk AI system and therefore does not fall under the obligation to cooperate with the new providers and hand over the documentation." The specification is in the "Intended purpose" section above.

Human oversight under Article 14 is a requirement for high-risk systems ("High-risk AI systems shall be designed and developed in such a way [...] that they can be effectively overseen by natural persons"). On the reading above it has no legal force here. The design keeps a person in the loop anyway: the agent has no tool that acts on the systems it triages.

**A commercial offer.** The author's reading is that paid hosting supplies the system "in the course of a commercial activity" (Article 3(10)); paid support alone is less clear. A party that supplies it that way places it on the market or puts it into service, and is its provider if it does so under its own name or trademark, having developed the system or had it developed (Article 3(3)). Recital 103 adds that components "provided against a price or otherwise monetised, including through the provision of technical support or other services" should not benefit from the open-source exceptions (transactions between microenterprises excepted). Under the operative words of Article 2(12) the exclusion is lost when the system falls under Article 5 or 50, the question left open above. If the offering party is the provider, the provider duties of Article 50 fall on it. Who the provider is when a third party hosts the unmodified system is not settled here.

## What the repository does that the Act does not require of it

These are engineering choices, listed because a reader may map them to high-risk requirements. None of them is claimed as compliance.

- **Record-keeping.** Article 12 requires that "High-risk AI systems shall technically allow for the automatic recording of events (logs)". On the reading above this system is not high-risk; it keeps a hash-chained audit trail by choice (`audit/`, see [design.md](design.md#audit-trail)).
- **Transparency to the operator.** `GET /v1/meta` returns the literal system prompt, the model identifier and the tool inventory.
- **A verdict the model cannot write.** The priority verdict and the grounding assessment are computed by code after the model returns (see [design.md](design.md)).

## Out of scope

- Technical documentation under Annex IV, conformity assessment and notified bodies: high-risk systems only.
- A fundamental rights impact assessment: Article 27(1) addresses deployers of high-risk systems "referred to in Article 6(2)".
- A data protection impact assessment: that is a GDPR question (Regulation (EU) 2016/679), which the AI Act leaves where it is. Nmap output and SBOMs can carry hostnames or author names; an operator who feeds them in decides that under GDPR.

## Cross-reference

- [`docs/iso_42001.md`](iso_42001.md) - the management-system mapping, including the impact assessment on individuals.
- [`docs/design.md`](design.md) - threat model, decisions log, residual risks.
- [`SECURITY.md`](../SECURITY.md) - disclosure policy.
