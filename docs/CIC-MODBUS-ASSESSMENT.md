# CIC Modbus 2023: bounded subset assessment

## Current state — 2026-11-07

**The official inventory is registration-gated, and no actual sample has arrived in the designated E: folder yet.** The official browse endpoint returned `Registration required. Please go back and register.` No personal-information form was submitted and no restricted alternate download path was probed. The user chose to register and save a sample locally.

Consequently, **timestamp alignment, transaction matching on real CIC files, an actual subset freeze, and detector comparison have not been performed**. Counts for eligible/unsupported/ambiguous/missed/duplicate CIC observations are `null` (not measured), not zero. [Status](evidence/cic-modbus-assessment/status.json) distinguishes the frozen preparation protocol from an actual data/evaluation freeze. No conveyor policy has been applied to CIC traffic.

Prepared material is concrete: a bounded inventory/preflight CLI, neutral CSV/TCP/MBAP matching helpers, an observation-only Suricata rule template, nine new tests, and the hashed [assessment protocol](evidence/cic-modbus-assessment/protocol.json). The [preparation freeze](evidence/cic-modbus-assessment/preparation-freeze.json) is deliberately **not** named or represented as a completed subset freeze.

## Source, citation and candidate selection

The [CIC publication](https://www.unb.ca/cic/datasets/modbus-2023.html) describes simulated substation captures and timestamped attack logs. It identifies an external attack scenario with logs under `external-attacker`, and describes sequential capture chunks of about 100 MB. Its documented CSV fields include timestamp, target IP, attack name and transaction ID. It distinguishes device roles, but does not publish a per-target write-authorization table or engineering register limits on that page. These publication-level facts are not transaction labels.

Actual filenames and file sizes cannot be verified until the authenticated inventory or local files are available. The following are **candidate selection criteria**, not invented file names:

| Candidate | Selection criterion | Reason / limitation |
|---|---|---|
| One external brute-force-write capture chunk | One target-device or bridge capture vantage, original file name/date retained | Closest candidate to attempted-write analysis; actual FC06/FC16 content must be checked |
| Its corresponding attacker log | Same-session/date CSV with write-attack records | Needed for time/endpoint/transaction association; not proof of normative limits |
| Optional benign chunk | Same capture vantage and comparable operation | Provides published capture context; unmatched attack logs do not establish benignness |
| Small README/register-map/authorization documentation, if offered | Original publisher documentation accompanying these files | Could resolve labeling gaps; do not download a large archive merely to search for it |

Limit the sample to **two PCAPs, four CSVs, and 250,000,000 total bytes**. Avoid bulk archives. Preserve original hierarchy/names and record URLs, sizes and SHA-256. Do not count the same traffic from both a device NIC and bridge as independent observations. If complete session context is unavailable at a capture boundary, report that rather than inventing a preceding request or a benign label.

The [publisher's usage terms](https://www.unb.ca/cic/datasets/modbus-2023.html#license) allow redistribution with dataset/paper citation. Cite **CIC Modbus Dataset 2023**, and Boakye-Boateng, Ghorbani and Lashkari, *Securing Substations with Trust, Risk Posture and Multi-Agent Systems: A Comprehensive Approach*, PST 2023. Raw sample files will remain under ignored runtime; publish bounded manifests/results with that citation.

## What labels the available evidence can support

| Label question | Evidence required | Assessment before actual file inspection |
|---|---|---|
| A particular transaction is associated with a published attack record | Unique target/transaction/time match, plus any actual source/unit/function fields | Potentially supported; not validated yet |
| A capture is published as benign | Publisher directory/manifest context | Capture-level context only |
| A source is authorized to write this target/unit/register | Explicit authorization/control specification | **Not established** by published roles or observed benign traffic |
| A register is writable by this source | Target-specific register access specification | **Not established** by observed addresses or attack-category names |
| A value violates an engineering-safe range | Target/register-specific bounds, units, interpretation and provenance | **Not established**; conveyor speed 0..100 is inapplicable without independent justification |
| A write was acknowledged by the protocol | Correctly correlated valid reply | Can be examined after capture reconstruction; not physical-effect proof |
| An unmatched request is benign | Additional ground truth beyond absence of a match | **Unsupported** |

The inspected public page supplies attacker/device roles, not a normative per-source allowlist. A compromised legitimate-role device can attack while retaining the same IP. “Attack tool issued this transaction” and “this violates our source/register/value policy” are different labels. Even a confidently matched attack record may describe a read, flooding, response modification, replay or another function outside the current policy detector's scope.

Actual bundled documentation may supply information not present on the page; that has not been inspected. If authorization/register bounds remain missing, report policy labels as unknown and withhold policy precision/recall/accuracy. Do not estimate “safe” limits from observed minima/maxima, label every attack log row a value violation, or silently carry the loopback conveyor configuration into this substation domain.

## Timestamp alignment protocol

The publication describes UTC CSV timestamps and an ADT display context for captures. Classic libpcap timestamps are UTC values and Wireshark display conversion is separate ([Wireshark timezone documentation](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvTimezones.html)); timestamp precision and accuracy also depend on capture format/system ([timestamp documentation](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvTimestamps.html)). Therefore an automatic three-hour addition to `frame.time_epoch` could double-correct an already valid epoch.

Before detector execution:

1. Extract numeric epoch timestamps; retain subsecond precision and original packet identity. Read CSV directly without spreadsheet round-tripping.
2. Accept full ISO timestamps. An explicit offset is respected; a naive full timestamp is interpreted as UTC with that assumption recorded. Missing date/hour or unreviewed precision is a parse failure, not an inferred date based on a filename.
3. Test **only the predeclared offsets 0, +10,800 and -10,800 seconds**, using a **500 ms** absolute tolerance and target/transaction identity, plus available source/unit/function fields.
4. Select up to 20 earliest candidate log anchors overlapping the inspected capture windows under those hypotheses. Require at least five anchors and at least 90% unique one-to-one matches for **exactly one** offset. Preserve every candidate's counts and exact calibration row IDs; these calibration rows are excluded from final labeled metrics.
5. If no single offset passes, mark alignment unresolved. Do not pick the offset that yields the best detector score or broaden tolerance until it matches. A different observed offset requires documented clock evidence and a separately revised pre-execution protocol.

This protocol is prepared, **not a claim of actual alignment**. The nine synthetic tests include explicit UTC/ADT equivalence and rejection of a blind extra shift.

## Transaction identity and coverage accounting

The neutral preflight inspects visible IPv4/TCP traffic on port 502, orders relative TCP sequence bytes, and reads MBAP envelopes without running `otlab.protocol.decode`, `evaluate`, or Suricata. It preserves repeated identical ADUs at different byte offsets. It stops at a TCP gap/conflicting overlap or invalid framing instead of fabricating continuity. Fully or partially overlapping bytes are recorded separately from tshark's retransmission flag. The resource bound is one MiB of contiguous bytes per direction/stream; bytes beyond that bound are outside the inspected scope, not detector misses. A final cohort must explicitly record that bound/window and any omitted scope.

Each occurrence has capture-hash + stream + direction + byte-offset identity. Match a log only when its candidate set contains one request and that request has one candidate log. Never join on transaction ID alone, collapse identical payloads, force a nearest neighbor, or infer requests from response-only records. Repeated log fields are counted, not silently removed; duplicates that destroy one-to-one association remain ambiguous.

Source/unit/function constrain a match only if actually present in the log schema. Partial frames, invalid MBAP, non-IPv4/multiple headers, direction ambiguity, missing client SYN, conflicting bytes and scope limits remain explicit. A missing SYN alone does not prove that a visible full ADU is invalid, but missing session context must be reviewed before freezing eligibility. Unsupported function codes are not treated as benign. Missing/wrong-ID responses do not erase attempted writes.

Use separate denominators and counters:

- Raw packets and packet-level retransmission/overlap indicators.
- Neutral request occurrences and inspected-scope omissions.
- Complete common-scope FC03/FC06/FC16 requests, with further semantic validity determined only after the subset freeze.
- Unsupported/malformed/incomplete observations and ambiguous stream/response identities.
- Matched, unmatched and ambiguous log rows, plus duplicate log row fields.
- Eligible requests observed, missed, ambiguously associated or duplicated by each engine.
- Unique policy findings, raw policy-rule records and observer-only records, with unknown policy labels excluded from policy accuracy.

An unmatched attack-log row can mean an uncaptured attempt, timing/schema uncertainty or missing context. It is not automatically a detector false negative. An engine miss is a frozen eligible neutral reference occurrence absent from that engine's output. Duplicate observations are repeated emitted identities, not repeated legitimate transactions or retransmitted bytes. Ambiguous associations must remain separate from both unique matches and confidently missed identities.

## Required actual subset freeze and comparison

After files and preflight results are available, create an **actual `subset-freeze.json`** containing:

- Original PCAP/log URLs, paths, sizes/hashes and single-vantage provenance; exact selected packet/session/observation scope.
- Parsed source log row IDs, UTC assumptions, calibration anchors/offset decision, held-out evaluation rows and all unsupported/ambiguous exclusions.
- Neutral occurrence identities/bytes and the supported label matrix, including unknown authorization/bounds.
- Detector/policy/adapter/Suricata rule/configuration hashes and versions; no parameter adjustment based on final results.

Only then run both engines on the **same selected captures and eligible occurrence list**. Whole-capture engine output outside that list must be reported as outside scope, not added to either detector's denominator. The current [cic-coverage.rules](../config/cic-coverage.rules) is an observation-only template using all-function and common-function SIDs; multiple observer SIDs for one native transaction are not duplicate findings. It has not been syntax-validated/executed on a CIC sample yet.

Do not use the old Suricata rules' loopback destination, source 127.0.0.2, unit/register/value assumptions as CIC rules. If no publisher-backed policy emerges, the legitimate comparison is **protocol/transaction coverage and support**, with policy decisions unassessed; that is not an attack-detector accuracy result. A scenario-signature demonstration would require its own clearly named target and could not be presented as authorization/register-limit validation of our detector.

## Commands and verified preparation

Save authenticated sample files under:

```text
E:\Ot IoT Security Project\repository\runtime\cic-modbus-assessment\inputs
```

Run the neutral steps only:

```powershell
Set-Location 'E:\Ot IoT Security Project\repository'
& 'E:\Ot IoT Security Project\.venv\Scripts\python.exe' assess_cic_subset.py inventory
& 'E:\Ot IoT Security Project\.venv\Scripts\python.exe' assess_cic_subset.py preflight
```

`inventory` enforces the small-sample bounds before hashing; `preflight` refuses to proceed without a bounded PCAP/CSV sample. Inspection outputs stay under E: runtime. Preflight does **not** freeze the actual final subset or execute a detector; human review of provenance, clock evidence and scope remains required before the exact-data freeze.

Verification so far: **44 tests passed**, preserving the previous 35 and adding nine neutral parser/matcher tests. They cover timestamp precision and missing-date rejection; unique/ambiguous offsets; reused IDs and duplicate log records; optional identity constraints; distinct identical writes; TCP byte overlap; and partial/conflicting data. These tests use synthetic fixtures and existing earlier lab fixtures, **not CIC observations**. Saved test output is in [tests.txt](evidence/cic-modbus-assessment/tests.txt).

No actual CIC filenames, alignment offsets, matched attack counts, supported register bounds or detector results are asserted. Source access and the local sample are the remaining prerequisites. Prior frozen transport and Suricata experiments remain intact.
