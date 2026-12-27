# Where Strongroom fits, and what to do next

A decision document for the project owner. Research date: 2026-12-26.

Marks: **[opened]** the page was read. **[search]** search-result summary only. **[inference]** the researcher's judgement. **[unmarked]** the research cites the source without a mark.

## Decision

Build a small proved verifier library with an honest write-up, and fund the deletion design with a grant. Not a product or hosted service yet. [inference]

## The one differentiated claim

Proofs that stay valid after one tenant's data is provably deleted. Merkle logs themselves are a commodity. No mature open-source project was found that combines RFC 9162-style proofs, signed checkpoints and per-tenant shredding. [inference]

This is a design goal, not a built feature.

## Existing tools

| Tool | What it is | Gap | Source |
|---|---|---|---|
| Trillian | Log server, Apache-2.0, maintenance mode | No tenant keys or deletion | [search] https://github.com/google/trillian |
| Tessera | Tile-based log library, active | Same | [unmarked] https://github.com/transparency-dev/tessera |
| Rekor | Supply-chain log | Public metadata, not private events | [unmarked] https://github.com/sigstore/rekor |
| immudb | Database with proofs, BSL 1.1 | Not OSI open source | [opened] https://github.com/codenotary/immudb/blob/master/LICENSE |
| CloudTrail validation | Signed, chained hourly digests | AWS API logs only, per file | [opened] https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html |
| WorkOS Audit Logs | Paid audit log service | Sells export and UX, not proof | [search] https://workos.com/pricing |
| SCITT | IETF standard for receipts | A format to be compatible with | [search] https://www.rfc-editor.org/rfc/rfc9943.html |

Amazon QLDB, a managed ledger, reached end of support on 31 July 2025 [search] https://www.infoq.com/news/2024/07/aws-kill-qldb. This suggests "verifiable ledger" alone does not hold a market. [inference]

## Who pays, and why

Budgets follow integrity rules. This is a feature inside compliance products, not a standalone market. [inference] No evidence was found that buyers pay for erasure-compatible proofs.

- US broker-dealers: records kept with a complete time-stamped audit trail, or in a non-erasable format. [opened] https://www.law.cornell.edu/cfr/text/17/240.17a-4
- US health data: mechanisms to corroborate that it was not altered or destroyed. [opened] https://www.law.cornell.edu/cfr/text/45/164.312
- EU AI Act: automatic event logs, kept at least six months. [search] https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-19

**Erasure.** EDPB blockchain guidelines say deleting a key makes data unintelligible, at least until the algorithm is broken, and that encrypted personal data is still personal data. A salted or keyed hash also counts as personal data; after the key or salt is deleted it should not be linkable, with conditions. [opened] https://www.edpb.europa.eu/system/files/2026-07/edpb_guidelines_202502_blockchain_v2_en.pdf

So key deletion is a conditional mitigation [inference]. Leaves should be keyed commitments or hashes of ciphertext whose key dies with the tenant. A plain SHA-256 of a plaintext event stays personal data. [inference]

## Recommended path

### 1. Verifier and write-up

1. Prove an RFC 9162 inclusion and consistency verifier against a written spec. Look for public test vectors and check real CT or Rekor proofs.
2. Publish "what is proved, what is trusted", including known holes in AnTT, the trusted front end and the hand-written SHA-256.
3. Ship a plain Rust (or Go) twin with differential tests, so nobody must deploy Rattle.

[inference]

### 2. Grant for the deletion design

NLnet grants run from 5,000 to 50,000 euro, individuals may apply, and an OSI licence is required. [opened] https://nlnet.nl/funding/ The Restack call has security and formal proofs in scope. [opened] https://nlnet.nl/restack/ Eligibility pages were not opened, so fit is unconfirmed.

1. Write the construction as a short spec mapped to EDPB paragraphs 51 to 53 and 104.
2. Read the eligibility page, then apply by **3 March 2027**. The 3 January deadline is too close. Budget an external crypto review.
3. Set milestones: checkpoints, consistency proofs, the shredding proof.

### 3. Paid pilots, later

1. Target software vendors with EU customers that need both integrity and erasure: health, fintech, AI logging.
2. Offer a fixed-price pilot on the conventional-language twin, with proofs as assurance evidence.
3. Turn two pilots into retainers before open-core or hosting.

[inference] Skip for now: hosted service, Sovereign Tech Fund, Alpha-Omega, sponsorship. There are no users or dependants yet.

## Promotion

Rattle attracts attention now: its launch drew 815 points on Hacker News [opened] https://news.ycombinator.com/item?id=50953345. A thread on bugs in a verified Rattle parser drew 586 [opened] https://news.ycombinator.com/item?id=50958822. Publish soon, and expect scrutiny. [inference]

| Where | What to show [inference] |
|---|---|
| Hacker News, Lobsters, r/rust | "What I proved and what the proof caught", with commands |
| transparency-dev community and summit ([search] https://transparency.dev/summit2026) | Interop demo with Tessera or Rekor checkpoints |
| IETF SCITT list ([search] https://www.rfc-editor.org/rfc/rfc9943.html) | Note on erasure-compatible receipts |
| Formal-methods and compliance venues | Experience report, design note mapped to EDPB |

## Objections

- **Hand-written crypto.** Fair. Limit it to SHA-256, test against NIST vectors and a standard library, never hand-write encryption or signatures for deployment, and pay for review.
- **Rattle is not for production.** True: unmaintained research preview, not security audited, known holes. [opened] https://github.com/anthropics/rattle Claim only "proved to meet this spec, assuming X". Do not call unproved code verified.
- **Trillian, Rekor and immudb exist.** Compete only on proofs that survive tenant deletion, and interoperate.
- **Regulators do not accept crypto-shredding as erasure.** Largely true. Say "supports erasure obligations by design", never "GDPR compliant". The guidance above is about blockchains.
- **One person, no users.** Hence a small checkable library and grant money first.
- **The Rattle wave will pass.** Likely. [inference] Keep lasting value in the spec, test vectors and portable twin.

## What this research did not check

- SOX, SOC 2, ISO 27001, NIS2, FINRA, eIDAS.
- PCI DSS and DORA beyond secondary summaries.
- NLnet's detailed eligibility pages.
- Revenue of any solo-run verifiable-log product: none found.
- A market size for immutable audit trails: none found.
- CompCert, CertiKOS, Zelkova, Galois.
- Formal-methods venues and compliance communities as channels.
- The current status of LogSentinel.
- The quality of third-party Rattle projects.
