# CIC Modbus 2023: bounded subset assessment

## November 24 SYN correction and paper claim boundary

Independent tshark field inspection showed SYN flags as True/False. The original scanner accepted only 1, so its missing-SYN counts were wrong. The corrected scanner accepts both forms and has a regression test. A fresh SCADA inspection reports zero missing-SYN observations rather than 102,225, with every other observation field unchanged. Original files are preserved. Corrected evidence is in scada-candidate-review-syn-corrected.json and syn-correction-audit.json under docs/evidence/cic-modbus-assessment. The 20-anchor alignment gate still fails at every predeclared offset.

For the paper draft, CIC is explicitly bounded to a candidate feasibility audit. Attack/policy accuracy and common-cohort engine coverage are unmeasured; no CIC detector execution or final comparison freeze has occurred. See docs/paper/CIC-CLAIM-BOUNDARY.json. This is a scope boundary, not a claim that the entire dataset is unsuitable. Earlier missing-SYN statements below are superseded by this correction.

## November 24, 2026 — Alternative SCADA candidate

An exploratory alternative was selected after external traffic proved dominated by unsupported FC05 coil writes. This extends the initial candidate-selection plan; it is not an outcome-selected detector comparison. Selected the first IED1A capture chunk, preserved its original file/hash, then selected March 15 logs based on numeric capture epochs. A March 12 log selected initially does not overlap and remains explicitly recorded as context. This candidate contains one approximately 100 MB PCAP and four CSVs, under the candidate file/byte limits; it is stored separately from the original external sample. No bulk extraction occurred.

The capture contains 1,087,381 packets and 102,225 neutral request envelopes: 102,153 complete and 72 incomplete. Function counts: FC01 20,200; FC02 10,242; FC03 17,040; FC04 10,303; FC05 44,232; FC06 136; FC16 zero. The 17,176 complete FC03/FC06 envelopes in non-gap/non-conflicting streams are candidates for further semantic review, not frozen eligible observations. All observations currently report no client SYN seen; connection-context handling requires independent inspection before eligibility is established.

Request epochs span March 15 02:01:05.333506 through March 16 03:47:54.189511 UTC. Directory dates alone did not reliably predict individual log contents: some files under March 15 contain March 16 timestamps. Actual CSV fields include TargetIP and TransactionID. However, completion records include out-of-range IDs and many rows repeat matching fields. Those records were reported, not silently reinterpreted or removed.

Under the unchanged preparation procedure, the first 20 overlap-selected calibration rows yielded zero unique matches at each of 0, +10,800 and -10,800 seconds. Alignment is unresolved. These results are calibration failures, not detector false negatives. No detector executed, no final subset was frozen, and policy accuracy remains unmeasured. Exact calibration IDs, errors and counts are in the [SCADA candidate review](evidence/cic-modbus-assessment/scada-candidate-review.json). Reproduce the summary from saved neutral inspection with `python review_cic_scada_candidate.py` in the configured E: environment.

Next work is independent review of SYN visibility and log start/completion/transaction semantics. If reliable transaction labels remain unavailable, freeze an explicitly unlabeled parser-coverage cohort with clear exclusions rather than claiming policy accuracy. Source authorization and engineering bounds remain unknown even if attack association becomes possible. Original preparation hashes and measured benchmark results remain unchanged.


## November 24, 2026 — Actual external-candidate inspection

The downloaded archive is available and a 54,237,811-byte candidate sample is on E:. Neutral tshark/MBAP inspection found 538,875 capture packets and 65,633 bounded request-side envelope observations: 65,632 complete and one incomplete. Function counts are FC01: 6, FC02: 22, FC03: 3, FC04: 45, FC05: 65,556; the incomplete header has no function. These are neutral framing observations, not semantically validated detector transactions. The capture has 65,594 streams, 14 tshark-marked retransmission packets, and visible request source/target 185.175.0.7 → 185.175.0.4. Stream integrity and eligibility still need cohort-level review; these totals are not an eligible comparison denominator.

Request observation timestamps span February 1, 2023, 03:51:37.648697–13:22:13.415262 UTC. All 131,187 valid February log rows fall in that window at offset zero. However, 131,121 also fall in the shifted +3-hour window, so broad window overlap does not establish a unique clock offset. The January 2 and December 30 logs do not overlap under any predeclared offset. Naive CSV timestamps were interpreted as UTC under the existing protocol; this assumption is not independently established by overlap.

Actual external logs contain only Timestamp and Attack, preventing the frozen target/transaction-based matching procedure. The dominant FC05 coil writes are outside the current FC06/FC16 register-write detector scope. No detector ran and no policy accuracy or successful transaction-label alignment is claimed. Source-authorization and engineering register limits remain unknown. The bundled README does not resolve those normative policy gaps.

Read-only ZIP spot checks found Timestamp, TargetIP, Attack and TransactionID in the March 12 compromised-SCADA and March 23 compromised-IED log headers. These are alternative candidates, not yet selected or matched. Sample SCADA completion rows contain IDs such as 1048575, which exceed an on-wire 16-bit Modbus transaction ID; start and completion semantics require review rather than treating every CSV row as a request. No extra candidate files have been extracted.

Detailed neutral reconstructed observations remain local at runtime/cic-modbus-assessment/capture-inspection.json. The compact [candidate review](evidence/cic-modbus-assessment/external-candidate-review.json) records counts and limitations. Existing preparation hashes/protocol are preserved; no actual evaluation subset freeze has been created.


## Historical preparation state — 2026-11-07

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
