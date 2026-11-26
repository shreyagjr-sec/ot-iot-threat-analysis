# Results, supported claims and remaining work

This guide separates software verification, small controlled experiments and unresolved public-data assessment. A passing test is not evidence of research novelty or industrial detection accuracy.

## What was measured

| Evidence | Recorded result | What it supports |
| --- | --- | --- |
| Authored demo | 14 requests; 12 scored, six prohibited and six permitted; two excluded | Correct outcomes for those laboratory cases |
| Persistent connections | Sequential and pipelined 50 → 101 → 60; only 101 flagged | Multiple transactions retain their identity on the tested connection |
| Synthetic coverage capture | Six reference observations reconstructed; no missed/duplicate observations; two unassessed | Explicit accounting for these edge cases |
| Equivalent-rule Suricata comparison | Both engines assessed 22 comparable writes and flagged nine; zero observed FP/FN | Agreement within the authored common scope |
| Capture accounting | Custom path 26 observations; Suricata 25 request-bearing observations | Incomplete-tail accounting differs; not proof of better detection |
| Transport experiment | 30 runs, 3,000 replay submissions saved; all 15 paired databases matched | Measured delivery and latency of these deployed implementations |
| Controlled recovery | Two identical Kafka results, one unique SQLite finding | At-least-once output can require downstream deduplication |
| Small-model pilot | Three of six main policy conclusions reversed | That pilot is unsuitable as an authoritative explanation source |
| Latest software suite | 51 tests passed on November 26, 2026 | Regression checks passed; historical performance experiments were not rerun |

## Reading the latency results

Pooled median / p95 milliseconds from submission to successful SQLite commit:

| Offered events/s | HTTP | Kafka |
| --- | --- | --- |
| 10 | 59.20 / 98.11 | 62.36 / 122.05 |
| 50 | 15.92 / 109.84 | 897.84 / 2,292.02 |
| 200 | 295.94 / 2,091.12 | 2,769.57 / 5,070.01 |

Capture, reconstruction and startup are excluded. HTTP concurrency and the Kafka worker's serial acknowledgement/commit behavior confound a pure protocol comparison. Five repeats per cell and short replay bursts do not establish maximum sustained throughput. The HTTP median inversion appeared in every repeat; its physical cause remains unproven.

See [benchmark methods](TRANSPORT-BENCHMARK.md) and [read-only review](TRANSPORT-BENCHMARK-REVIEW.md).

## Public-data boundary

Two CIC candidates were inspected without running either detector. The external candidate's logs lack target/transaction identity. The SCADA candidate produced zero unique matches for the selected 20 calibration anchors at each predeclared offset. Source-authorization policy and register limits remain unknown.

Consequently, CIC attack accuracy and final common-cohort engine coverage are **unmeasured**, not zero. A tshark SYN-format bug was corrected and regression-tested; corrected evidence supersedes the old SYN count. That correction did not resolve log alignment.

See [assessment](CIC-MODBUS-ASSESSMENT.md) and the [machine-readable claim boundary](paper/CIC-CLAIM-BOUNDARY.json).

## Research contribution and next work

The current candidate contribution is an auditable case study of transaction identity, unsupported/incomplete evidence, response uncertainty and repeated transport results. Static Modbus rules, Kafka integration and a Python simulator are not themselves new research.

Remaining work:

1. Obtain supervisor agreement on the question, contribution and publication scope.
2. Extend related-work assessment before claiming novelty.
3. Either resolve public-data matching under a separately documented protocol or retain the bounded feasibility audit; never invent missing labels.
4. Consolidate a clean reproduction package with explicit local-only artifact boundaries.
5. Finish IEEE template formatting, references, author/affiliation decisions and final presentation.

The [working draft](paper/PAPER-DRAFT.md) and [literature review](paper/LITERATURE-REVIEW.md) are review materials, not an accepted paper. Automatic defensive feedback remains future work.
