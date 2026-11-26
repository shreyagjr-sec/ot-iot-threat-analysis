# Progress

## 2026-11-08 — CIC Modbus 2023 assessment prepared; registered sample pending

- Inspected the official CIC publication and its linked download page. The file browser returned `Registration required. Please go back and register.` No personal-information form was submitted, no restricted alternate file paths were probed, and no bulk dataset was downloaded. The user chose to register and save a small sample on E:.
- Candidate criteria are documented, not actual verified filenames: one external brute-force-write PCAP chunk with its same-date/session external-attacker CSV, optionally one comparable benign chunk from the same capture vantage and small publisher documentation. Budget is two PCAPs/four CSVs and 250,000,000 total bytes. Mixing simultaneous NIC/bridge captures as independent observations is excluded.
- Added `docs/CIC-MODBUS-ASSESSMENT.md`, fixed `docs/evidence/cic-modbus-assessment/protocol.json`, and a hashed **preparation-only** freeze of the protocol, neutral inspection/matching code, tests and observation-rule template. Protocol SHA-256: `751695d6eb7b30b04af9ef244c867073750a7adb309c6c7865bc3d38db9bb3e2`. This is **not** an actual subset/evaluation freeze; no `subset-freeze.json` exists yet.
- Added `assess_cic_subset.py inventory/preflight` and `otlab/cic_matching.py`. The preflight inventories/hashes bounded local files, inspects visible IPv4/TCP port-502 bytes/MBAP envelopes, preserves distinct identical writes, reports partial/conflicting/gapped or scope-limited data, and keeps TCP byte overlap separate from transaction identity. It does not call the policy evaluator or execute Suricata.
- Timestamp method: retain numeric PCAP epochs and CSV subsecond precision. Do not blindly add three hours to already-UTC capture epochs. Test fixed offsets 0/+10800/-10800 seconds with 500 ms tolerance, at least five anchors, up to 20 calibration rows, and at least 90% mutually unique matches for exactly one candidate. Incomplete dates/hours are not guessed. Freeze calibration evidence separately before any final detector execution; actual alignment remains unmeasured.
- Log matching requires target IP, transaction ID and calibrated time, plus source/unit/function only where actually supplied. TID alone, forced nearest-neighbor matching, payload deduplication, and treating unmatched requests as benign are excluded. Duplicate log fields, ambiguous many-to-one/one-to-many associations, unsupported frames, missed eligible engine observations and repeated emitted identities have distinct planned counters.
- Label limitation: inspected published material describes attack associations/device roles, not a per-target source-authorization policy, writable register map or engineering value limits. Bundled documentation may supply more but has not been inspected. Conveyor source 127.0.0.2/registers 0/1/speed 0..100 are **not** public-dataset ground truth. If those labels remain missing, compare parser coverage/support and report policy labels unassessed; no policy precision/recall claim is supported.
- Prepared observation-only `config/cic-coverage.rules`; no policy attack alerts are implied. It is not yet syntax-validated/executed on a CIC sample. The exact-data freeze must first record source hashes, selected observations/packets, calibration, eligible labels, rule/configuration and code versions. Only afterward can either engine run on the same eligible cohort; outside-cohort output must remain separate.
- Nine new synthetic neutral matching tests pass; previous 35 tests preserved: **44 tests passed**. Tests cover UTC/ADT equivalence, unique/ambiguous alignment, missing-date rejection, source/unit/function constraints, duplicate logs, repeated writes, TCP overlap/gaps and partial data. These are preparation tests on synthetic/earlier lab fixtures, not CIC results.
- Last inventory: **zero local PCAPs and zero CSVs** in `E:\Ot IoT Security Project\repository\runtime\cic-modbus-assessment\inputs`. No CIC timestamp matching or detector run was performed. Actual eligible/unsupported/ambiguous/missed/duplicate counts are **null/not measured**, not zero; this is recorded in `docs/evidence/cic-modbus-assessment/status.json`.
- Ready commands: `& 'E:\Ot IoT Security Project\.venv\Scripts\python.exe' assess_cic_subset.py inventory`, then `... assess_cic_subset.py preflight` after the registered sample arrives. Exact source names and actual subset/evaluation freeze remain pending that sample. All project work/artifacts stay on E:; previous frozen experiments remain unchanged.

## 2026-11-07 — Read-only review of the transport latency inversion

- Reviewed `docs/TRANSPORT-BENCHMARK.md`, frozen ingestion/measurement code, and the original 30-run raw samples without changing or rerunning the experiment. Added `review_transport_benchmark.py`, a separate `docs/TRANSPORT-BENCHMARK-REVIEW.md` addendum, and derived JSON/CSV/event diagnostics under `docs/evidence/transport-benchmark-review-20261107/`.
- Verified all 30 original per-run median/p95, achieved-rate and maximum-backlog values from the raw timestamps. Checked SHA-256 before/after for **370 original files**, including the original report, frozen source/input/plan, result JSON, raw measurements/databases and archive. All original bytes remain unchanged. Broker segment data were neither modified nor reprocessed. No API, Kafka worker/broker, load run, timer microbenchmark, or existing test fixture was executed/changed for this review.
- HTTP inversion appears in every repeat: 10/s run medians **54.45–60.96 ms**, versus **9.54–31.09 ms** at 50/s. Pooled medians remain **59.20 / 15.92 ms**. Fast completions below 20 ms increase from **95/500 (19.0%)** to **283/500 (56.6%)**; completions above 50 ms decrease from **281/500 (56.2%)** to **88/500 (17.6%)**. This explains the location of the median, not the physical cause of the distribution shift. Pooled p95 is slightly worse at 50/s (**109.84 versus 98.11 ms**).
- Achieved HTTP rates: **9.99928–9.99988/s** and **49.94490–49.99789/s**. Scheduler-lag p95: **1.4800 / 1.1419 ms**; maxima **6.5651 / 2.5053 ms**. No catch-up intervals below half the nominal period in either group. Primary latency begins after scheduler sleep; target-to-save diagnostic medians still differ (**59.62 / 16.54 ms**). Gross offered-load scheduling does not account for the approximately 43 ms median gap; enqueue-to-thread/handler execution delay remains unmeasured.
- Measured HTTP overlap: a prior submitted record remains unsaved at **5.0% / 57.8%** of submissions for 10/s / 50/s, with **0 / 76** adjacent save-order reversals. This supports different concurrent-pipeline behavior, but is not a direct measurement of SQLite lock waiting. A separate post-hoc first-ten-request sensitivity check preserves the inversion; it does not replace any original score.
- Full addendum tables report achieved rate, median/p95, peak backlog, backlog at last actual submission and durable drain for **all 30 runs**. HTTP 10/s peak backlog **1–2**, drain **15.18–94.20 ms**; HTTP 50/s peak **2–8**, drain **13.08–76.03 ms**. Drain means last first-save minus last actual submission, including any older stragglers; it excludes later Kafka result/offset completion and shutdown. All original runs drain to zero.
- Checked candidate mechanisms: frozen HTTP/store code has one transaction/commit per event and no intentional batch endpoint/group commit; Kafka polling does not run in the HTTP path, and its 500 ms poll timeout is not an obligatory delay. Kafka observed median save gaps at 50/s are **31.57–35.90 ms**. Installed producer defaults have zero linger; actual network batch sizes were not recorded.
- Windows timing qualification: configured `Event.wait(0.05)` yields recorded per-run median sampler intervals **61.95–62.92 ms**, not an exact 50 ms cadence. This is evidence of observer wait/scheduling behavior, not proof that the primary QPC timestamps are rounded or that a fixed Windows tick caused the inversion. Submission-phase diagnostics show the 50/s low median across all four sampled phase quartiles. Version-pinned Python/Microsoft timer references are in the addendum.
- Physical attribution remains unresolved: concurrency/locking interactions, filesystem/runtime warmth, CPU idle/power behavior and background load are possibilities, not measured causes. All 10/s runs precede 50/s runs, so load and chronology/cache state are confounded despite alternating transport order. No sender-entry/handler-entry/lock-acquisition/commit-phase times or Windows thread/disk/power trace exists. The review makes no claim that increasing load intrinsically reduces latency.
- Reproduce the derived review only: `& 'E:\Ot IoT Security Project\.venv\Scripts\python.exe' review_transport_benchmark.py`. The separate analysis preserves the original frozen results and keeps all new work on E:; no new performance result is claimed.

## 2026-11-05 — Frozen direct HTTP / Kafka replay benchmark and publication-window recovery

- Froze the benchmark plan before execution: `docs/evidence/transport-benchmark/plan.json`, SHA-256 `65731cc3448597832d5ca27d01c9c7d57446f899aab5c49635930034e2aee109`. Frozen inputs include the 21 replay templates, policy, shared detector/storage/API/worker code and measurement harness. No plan, offered-load, evidence, detector, or SQLite settings were tuned after seeing performance results.
- Input is **replayed normalized evidence**, not new/live Modbus traffic: 14 saved legacy captured transactions, 3 saved sequential persistent transactions, 4 decoded synthetic edge observations. Unsupported/incomplete inputs remain in the earlier coverage study and are excluded from this valid-ingestion workload. Repetition of template content is intentional; distinct replay submissions have distinct IDs, with the exact same ordered IDs/payloads within each HTTP/Kafka pair.
- Completed **30 measured runs, 3,000 submissions**, with offered loads 10, 50 and 200/s, 100 measured events/run, **five repetitions per load per transport**, and alternating transport order across all 15 pairs. One warm-up per run is excluded. Every pair used fresh separate SQLite databases; all **15 paired database result sets matched exactly**.
- Both transports call the same `Store.ingest` and policy with verified DELETE journal, FULL synchronous (2), busy timeout 10,000 ms, identical schema/connection behavior, and E: storage. Added optional store factory and worker observation callbacks while preserving default API/worker behavior. Kafka topics/groups are isolated per run; one native local broker is shared, idle during HTTP trials.
- Timing is same-host monotonic **scheduler submission -> successful Store return after SQLite COMMIT**. It includes client queueing, serialization, transport, validation/detection and database contention/write/commit. It excludes live traffic generation, capture/windowing, tshark/reassembly, template preparation, cold startup/warm-up/shutdown, post-save telemetry writing, this record's subsequent Kafka result publication/input offset commit, downstream consumers, AI and physical actuation. Older records' post-save worker operations can delay later submissions and remain in their latency. Durability is software-visible SQLite commit, not power-loss validation.
- Pooled event latency **median / p95 ms**, 500 observations per cell: at 10/s HTTP **59.20 / 98.11**, Kafka **62.36 / 122.05**; at 50/s HTTP **15.92 / 109.84**, Kafka **897.84 / 2,292.02**; at 200/s HTTP **295.94 / 2,091.12**, Kafka **2,769.57 / 5,070.01**. Nearest-rank quantiles are defined in the report; per-run quantiles and statistics of run medians/p95s are also retained separately.
- Median durable throughput including drain (HTTP / Kafka findings per second): 10/s **10.07 / 10.04**; 50/s **49.54 / 27.81**; 200/s **38.83 / 17.96**. Largest exact submitted-minus-durably-saved backlog (HTTP / Kafka): **2 / 6**, **8 / 65**, **75 / 94**. Every backlog drained to zero. Actual submission-rate and scheduler-lag records verify the offered load; these short bursts do not establish sustained maximum capacity.
- Measured runs: **zero durable delivery failures, send exceptions, repeated save attempts, or duplicate database findings**. Kafka produced 1,500 measured result records with 1,500 unique result keys and no repeated results in fault-free load trials. Warm-ups and the separate fault experiment are excluded from those counts.
- CPU and memory sampled every 50 ms using native Windows process counters, including the harness, actual backend, Python launcher and (Kafka only) Java broker; backend/broker roles are also separate. Across load-level medians, full-stack CPU is HTTP **15.83–49.25% of one core**, Kafka **50.70–61.55%**; median peak summed working set HTTP **132.23–142.34 MiB**, Kafka **527.24–544.10 MiB**. Private bytes, CPU seconds, raw samples and resource-window padding are preserved. Summed working sets can double-count shared pages; observer overhead is included.
- Cold startup is separate: broker formatting/start/topic readiness **4,189.21 ms** (one observation). Across 15 processes per transport, backend readiness median/p95 HTTP **2,029.72 / 2,486.44 ms**, Kafka **2,328.40 / 3,579.50 ms**. Full pre-workload setup median/p95 HTTP **2,070.37 / 2,588.56 ms**, Kafka **2,786.03 / 4,087.72 ms**. Producer/topic/first warm-up timings remain separate; OS caches were not flushed.
- Added the requested fault point **after the result send future acknowledges, before input-offset commit**. Real-broker evidence records result partition 0/offset 0, injected exit code 86, input offset still absent, and one committed finding. Same-group/database recovery yields **two identical Kafka result records, one unique result identity, one repeated result, one unique database finding, one duplicate ingestion attempt**, and input committed offset advancing to 1. This is a controlled worker exception with auto-commit disabled, not broker/power failure.
- Downstream consumers must persistently deduplicate immutable `(event_id, policy_sha256)` identities and verify content, atomically with local state changes; external side effects need an outbox/idempotency key. Never deduplicate by source/Modbus transaction ID alone. SQLite idempotence does not prevent repeated Kafka results; there is no end-to-end exactly-once claim.
- Preserved the excluded preflight attempt `runtime/transport-benchmark-cc4af99188/` and `freeze-attempt1.json`. It exposed Windows venv-launcher PID sampling and an unsupported result-reader option in installed kafka-python. The implementation correction identified actual backend PIDs, sampled launchers separately, removed that reader option, and saved raw primary samples earlier. The full unchanged plan was then rerun; excluded measurements are not pooled. No benchmark-related processes remain running.
- Verified run: `runtime/transport-benchmark-d128f26323/`. Review copies in `docs/evidence/transport-benchmark/` include results, cold-start/fault reports, input/freeze, a 384-member **raw-measurements.zip** (737,946 bytes), per-file/archive SHA-256 inventory, commands, resource/backlog/latency/ack samples, SQLite databases, Kafka records and final frozen sources. Broker segment data also remain under E: runtime. Archive SHA-256: `e70d986cf30a7d48dde91de36d84c816580e86f82751b47d9a8575744e9f241e`.
- Independent arithmetic/consistency code rechecked all 3,000 timing rows, 30 SQLite integrity checks, actual backend PIDs/settings, quantiles/backlog, paired databases/order, and raw fault ordering/results. This is an internal audit, not external validation. All earlier tests preserved, four new timing/resource/fault-order regressions added: **35 tests passed**; saved test output is in the review folder.
- Commands: `& 'E:\Ot IoT Security Project\.venv\Scripts\python.exe' benchmark_transports.py run`; `... verify_benchmark_measurements.py runtime/transport-benchmark-d128f26323`; `... -m unittest discover -s tests -v`. Versions: Python **3.13.14**, SQLite **3.50.4**, Kafka **4.1.2**, kafka-python **3.0.12**, FastAPI **0.142.2**, uvicorn **0.54.0**, Java **26.0.1**, Windows 11 build 26200, 20 logical CPUs. Existing dependencies were reused; all project work/artifacts remain on E:.
- Limits: previously used short authored replay, five runs per cell, ascending load-level order, shared process/cache state, non-isolated host, observer I/O, differing HTTP/Kafka wrapper validation/concurrency, HTTP connection setup versus persistent producer, single-replica broker and SQLite serialization. Higher Kafka backlog is a result of this existing single-message acknowledged-publication/offset-commit worker configuration, not a general Kafka capacity claim. See `docs/TRANSPORT-BENCHMARK.md` for tables, exact timing definitions, cold-start details and reproduction.

## 2026-11-05 — Frozen Suricata baseline against the same saved captures

- Availability: Suricata absent from PATH and checked install directories; WSL reports not installed; Docker/Podman unavailable. Prepared native Windows x64 **Suricata 8.0.8 RELEASE** by administrative-image extraction of the official publisher-signed MSI into E: `runtime/tools/suricata/image/PFiles/Suricata/`. No service, distro, container engine, or capture driver installation. Existing Npcap is reused through process-local PATH; wpcap DLL version 1.10.6. Tshark **4.6.8**, Python **3.13.14**.
- Official MSI SHA-256 `7c6b302e51a166c5b87b383ff2550406bc72faba9d690bd3a0532869a95dd084`; Authenticode verified Open Information Security Foundation Inc. `Setup-SuricataBaseline.ps1` reproduces the pinned E: extraction. Initial sandbox download failed DNS; approved download succeeded. Sandbox MSI extraction returned 1601; approved extraction succeeded. No remaining user installation action is needed.
- Prepared eight policy rules covering approved source 127.0.0.2, configured unit 1, FC06/FC16 writable registers 0/1, run 0..1, speed 0..100, plus four observation-only signatures. Rules use Suricata's documented one-based addresses: wire 0 -> rule 1, wire 1 -> rule 2. Separate four-transaction calibration empirically verified the exact policy SIDs and the permitted speed-100 boundary before final execution.
- Froze rules, YAML, policy, mapping, expected outcomes and all capture hashes before detector execution under `docs/evidence/suricata-baseline/`. A configuration-only preflight found C: package-default classification paths; explicit E: classification/reference overrides were frozen before any PCAP run. The original preflight freeze is retained. No policy rule, mapping, label, or YAML was changed after final results.
- Ran both detectors on exactly the same saved captures: legacy 180 packets/14 observations, sequential persistent 25/3, pipelined persistent 15/3, synthetic edge cases 35/6. Calibration is separate and excluded from final metrics.
- Final coverage: **expected 26; custom reconstructed 26, missed 0, duplicate observation IDs 0, unassessed 3; Suricata request-bearing observations 25, missed 1 (incomplete tail), common-scope missed 0, unmatched request transactions 0, duplicate SID records 0**. Four observations are unsupported binary policy comparisons: read, unconfigured unit, unsupported FC22, incomplete ADU.
- Common scope: **22/22 writes scored by both; each detector TP 9, TN 13, FP 0, FN 0; incorrect reason sets 0; binary disagreements 0; reason disagreements 0**. Both preserve repeated identical writes as distinct observations and flag the prohibited speed-101 request without a reply. Both persistent modes flag only 101 in 50 -> 101 -> 60.
- Alert counts are separate: custom 9 flagged transactions/findings; Suricata 9 flagged transactions, **10 policy alert records**, and **26 observation-only records**. The combined source/value violation accounts for the extra policy record. One observation-only record belongs to the wrong-ID **response-only** native transaction; it is not mapped to a request. Suricata observer request coverage is therefore 25, not 26.
- Explained all differences in `docs/SURICATA-BASELINE.md`: terminal partial message is retained only by custom coverage; FC22 is unassessed by custom while Suricata exposes it with DATA_LENGTH; wrong-ID orphan creates a separate observer; combined violation produces two rule hits. Response correlation/physical actuation are unsupported comparisons, not silently treated as equal.
- Existing 27 tests preserved, plus four comparison-adapter regressions; **31 tests passed**. Tests cover repeated wire IDs with distinct native IDs, absent observations not counted as clean, raw alert records versus unique flagged transactions, and response-only alerts never assigned to requests.
- Commands: `& 'E:\Ot IoT Security Project\.venv\Scripts\python.exe' suricata_baseline.py run`; `... -m unittest discover -s tests -v`. Native flags: `-T` validation; `-c` frozen YAML, `-S` only frozen rules, `-r` unchanged PCAP, `-l` E: output, `--runmode single -k none`, explicit E: classification/reference paths. All 12 signatures loaded, zero failed/skipped. Package-default missing threshold.config warning is retained; no threshold suppression was loaded.
- Verified run: `runtime/suricata-comparison-f02368641d/`. Review copies include exact native commands, return codes, stdout/stderr, EVE, build info, input/output hashes, transaction rows, and all explanations. `suricata_baseline.py summarize --run-folder runtime/suricata-comparison-f02368641d` reprocesses saved native evidence without executing/tuning Suricata. All files and project artifacts remain on E:.
- Limits: previously used authored lab captures, not an unseen holdout or public-dataset evaluation. Request-bearing observer output measures this configuration's observable coverage. No latency/resource/load benchmark. Equivalence excludes other functions/units, malformed messages, physical effects, and wire address 65535 (one-based 65536 exceeds the keyword's u16 rule-address range). Native anomaly records were empty; parser metadata error flags remain explicit. See the baseline document for sources and exact reproduction/setup commands.

## 2026-11-05 — Frozen edge-case capture-processing evaluation

- Froze `docs/evidence/coverage-expected.json` before executing the cases. SHA-256: `dd3f9201f38a58cf4f1aadcb6a8130d2b941163fe34dd630f42ec28e83e2d6b6`. The runner refuses changed expected bytes. Expected verdicts, response states, and message kinds are authored separately from detector output.
- Added `evaluate_capture_coverage.py`, which generates a deterministic 35-packet raw IPv4 PCAP with four TCP streams, real sequence numbers/checksums, and request segmentation. Real tshark 4.6.8 performs TCP reconstruction; the same `reconstruct_capture` and `observe_stream` functions are used by `verify_capture.py` and this evaluation. This is a synthetic capture-processing experiment, not a newly captured live traffic run.
- Measured coverage: **expected 6; reconstructed 6; missed 0; duplicate observations 0; unexpected 0; unassessed 2; incorrectly classified 0; complete-outcome mismatches 0**. Four decoded write observations were assessed; two unsupported/incomplete observations remain explicitly unassessed, not counted as benign successes. One wrong-ID reply is reported separately as an orphan.
- Repeated identical writes: two byte-identical ADUs, including reused transaction ID, remain two observations on the same stream with indices 0 and 1. They are not deduplicated. Both are allowed writes; response association is conservatively ambiguous and response outcome unknown.
- Prohibited speed 101 without reply: policy_violation / out_of_range, missing_response, response_outcome unknown, no matched response bytes. A missing acknowledgement does not erase the attempted violation.
- Wrong transaction ID: request remains missing_response with unknown outcome and no candidates; the wrong-ID response is an orphan, never assigned to that request.
- Unsupported function and incomplete ADU: explicit error text, message kinds, unassessed findings, and coverage entries. Unsupported decode no longer aborts the report; a terminal partial request is preserved as an observation.
- Added separate coverage counters to the existing verifier and occurrence-based matching of repeated expected bytes. Added two regression tests, including a real-PCAP/tshark evaluation. All existing tests preserved: **27 tests passed**, no skips on this machine.
- Reverified saved captures after the refactor: sequential 3/3, pipelined 3/3, legacy 14/14 reconstructed; all reports pass. The legacy unconfigured-unit observation remains unassessed as intended.
- Reproduce: `& 'E:\Ot IoT Security Project\.venv\Scripts\python.exe' evaluate_capture_coverage.py`. Measured results: `docs/evidence/coverage-results.json`; raw generated PCAP/results: `runtime/coverage-evaluation/`. All work and artifacts stay on E:.
- Limits: six authored observations, not independent dataset ground truth or a benchmark. Reused keys remain ambiguous without chronological correlation. One terminal partial message counts as one observation; malformed framing stops that direction and no downstream resynchronization is claimed. Synthetic TCP traffic does not measure live loss, retransmission behavior, or physical execution. Duplicate counter measures repeated observation identities, not repeated legitimate write bytes.

## 2026-11-05 — Persistent-connection packet capture for professor review

- Extended `otlab.persistent_demo` with bounded dumpcap capture for sequential and pipelined modes. All project files, PCAPNGs, logs, and test artifacts remain on E:. Capture succeeded in approved execution; no user-run elevation step was needed.
- Sequential capture: 25 packets received, zero dropped; pipelined capture: 15 packets received, zero dropped. Each contains one TCP connection carrying three FC06 writes, transaction IDs 1, 2, 3.
- Extended `verify_capture.py` beyond one transaction per connection. Tshark 4.6.8 reconstructs ordered directional TCP bytes; complete ADUs are correlated by transaction ID and unit within each stream. Every captured request is evaluated separately.
- Verified both captures: speeds **50 -> 101 -> 60**, verdicts **allowed_write -> policy_violation -> allowed_write**. Only 101 raised `out_of_range`; all six responses were matching acknowledgements. All captured request/response bytes match application evidence. No missing, ambiguous, invalid, or orphan responses, missing expected requests, or stream framing errors occurred.
- Expected scenario labels are authored in separate `expected-labels.json` files, never copied from detector findings. Packet-derived findings, label comparison, and application consistency checks are distinct report fields. This is independent byte reconstruction, not an independent implementation of the detector or public-dataset ground truth.
- Missing and ambiguous responses retain attempted-write findings and explicit response statuses/candidate bytes. Orphan responses, invalid responses, malformed/truncated tails, and missing expected requests are reported. Repeated transaction/unit keys are conservatively ambiguous; no timing-based disambiguation is claimed. CLI verification writes reports and exits nonzero on failed checks.
- Preserved all existing tests and added six capture tests covering multiple frames, out-of-order replies, missing replies without pairing shift, duplicate/reused keys, exceptions, invalid/orphan replies, truncated/malformed tails, and a full report with deliberately incorrect independent labels. **25 tests passed** using the E: virtual environment.
- Re-ran the earlier saved 180-packet capture: all 14 connections/transactions still pass byte, response, policy, and scored-label checks; legacy null-label cases remain excluded.
- Raw evidence: `runtime/persistent-capture/{sequential,pipelined}/`. Review reports and separate labels: `docs/evidence/persistent-capture/`. Exact reproduction commands are in `docs/RUN-LOCALLY.md`.
- Capture SHA-256: sequential `d0ffecc1d206f14ec394dd0ccfad9c9e5336bae79551ca8195b67b18baaa3564`; pipelined `53697205633d6f5379e1374230cfccd8d60c1deb273b7de6439d803ed6e27a2e`.
- Limits: bounded IPv4 loopback capture verifier, not general passive PCAP ingestion, production performance measurement, or evidence of physical actuation.

## 2026-11-05 — Multiple Modbus transactions on one TCP connection

- Verified E: repository write access by creating, reading, and removing a probe file. Read this log and docs/PROJECT-PLAN.md before implementation. All new project files and run evidence remain on E:.
- Added `otlab/persistent_demo.py`: one socket/connect carries FC06 speed writes 50 -> 101 -> 60 with transaction IDs 1, 2, 3. Existing simulator/framer already support persistent connections; no server or policy change was needed.
- Verified two real loopback TCP modes: sequential request/response with split application sends, and all three requests pipelined in one send. Each mode uses one connection with unchanged source/destination endpoints.
- Both modes produced allowed_write -> policy_violation -> allowed_write. Only speed 101 raised `out_of_range` against the configured 0..100 bounds. All responses were correlated acknowledgements; final simulator speed was 60.
- Added a live regression test covering both modes, endpoint continuity, transaction IDs, exact response bytes, per-event reasons, and final state. Full suite: **19 tests passed**, using `E:\Ot IoT Security Project\.venv\Scripts\python.exe -m unittest discover -s tests -v`.
- Reproduce evidence with that Python executable and `-m otlab.persistent_demo`. Raw output: `runtime/persistent-demo/verification.json`; tracked copy: `docs/evidence/persistent-connection.json`.
- Initial sandboxed loopback attempt failed with WinError 10013; approved execution outside the sandbox passed. No dependency installation was required.
- Limitation: application-instrumented loopback evidence, not independent packet-capture verification or physical actuation. General passive PCAP ingestion remains pending.

## 2026-11-03 — Kafka connected to detection, persistence, and API

- Downloaded Apache Kafka 4.1.2 locally and verified its SHA-512. Installed kafka-python 3.0.12 in the existing virtual environment. No Docker/WSL installation or system Java changes.
- Ran a real loopback-only KRaft broker using installed Java 26.0.1. Broker binary/data stay in ignored runtime/.
- Added acknowledged evidence producer, bounded detector worker, result topic, rejection topic, and explicit post-processing offset commits.
- Connected actual live demo evidence and tshark-reconstructed captured evidence to Kafka, SQLite, and API retrieval.
- Verified worker interruption after SQLite save and before Kafka acknowledgement; replay did not duplicate the database row.
- Verified duplicate evidence handling and rejected malformed JSON/conflicting evidence routing.
- Added repeatable setup, verification, manual run commands, and two streaming validation tests (18 total passing at initial integration).
- Refer to docs/KAFKA.md for commands, exact delivery semantics, limitations, and reproducibility.
- Final end-to-end verification: 14 new live events plus 14 saved-capture transactions produced 28 unique findings visible through the API. Including duplicate/conflict/malformed test inputs, all 31 input offsets were processed; result topic held 29 records (one intentional duplicate), and rejection topic held two records.
- Final run evidence: runtime/kafka-check-9bf75a4e7752/verification.json; publishable copy in docs/evidence/kafka/verification.json. All 18 code tests passed.
- Still pending: general PCAP ingestion/live capture streaming, LLM explanations, dashboard, public datasets, and research benchmarks.

## 2026-11-03 — User-run live capture independently checked

- User successfully ran the elevated dumpcap demo. The previous Npcap privilege blocker is resolved for elevated user-run capture.
- Inspected the actual PCAPNG: 180 packets; dumpcap reports 180 received and zero dropped.
- Added verify_capture.py using tshark TCP stream reconstruction, including requests split over TCP segments.
- Verified all 14 captured connections: source addresses, complete request bytes, and complete response bytes match the application evidence exactly. Recomputed policy classifications also match.
- Capture SHA-256: aa6bde815a201422bf3284124644871d54d0e07ad430e265b6a3cccef567d592.
- All 16 existing tests pass after this addition.
- Local raw evidence: runtime/capture-validation/. Publishable verification report: docs/evidence/capture-validation.json.
- Limitation: this validates a bounded one-transaction-per-connection demo; a general PCAP ingestion worker, Kafka, and AI explanations remain pending.

## 2026-11-03 — E: integration and persistent analysis API

Completed and verified directly in E:\Ot IoT Security Project\repository:
- Folder write access granted for this session; transferred staged milestone and preserved previous documents under ignored runtime/ backup.
- Re-ran live Modbus demo from E:, with six true-positive violations and six true-negative permitted writes; read/unconfigured-unit cases are explicit exclusions.
- Added SQLite findings, strict evidence ingestion, policy-version hashing, retry deduplication, and conflicting-ID rejection.
- Added local FastAPI endpoints /health, /events, /findings and a simple PowerShell launcher.
- All 16 tests passed. Fixed a Windows sandbox temp-path issue by keeping test temporary databases inside project runtime/ and closing database handles explicitly.
- Real HTTP verification analyzed 14 events; duplicate retry created no new record; conflict returned 409; malformed evidence returned 422; all 14 findings survived API restart.
- Runtime evidence: runtime/api-check-ae8e4dd0def5/verification.json and demo/events.jsonl.

Capture blocker:
- dumpcap enumerated the loopback adapter but rejected capture: Npcap administrator-only mode requires elevated access.
- Saved failure log: runtime/capture-validation/capture.log. Capture option is implemented, but successful packet capture and independent PCAP validation remain unverified.
- No Docker, WSL, Npcap, or model installation performed.

Next: independent capture validation, Kafka deployment, and connecting persisted evidence to downstream analysis. Historical staged-work entries below describe earlier state, not the current folder location.

## 2026-11-03 — First live Modbus milestone (staged)

Completed:
- Re-ran the HTTP baseline integration successfully with generated capture fixtures.
- Built strict Modbus TCP stream framing, FC03/FC06/FC16 request decoding, and response correlation.
- Built loopback-only Python conveyor simulator, JSON policy, and separate source/value detector.
- Ran 14 actual TCP transactions: 6 prohibited writes detected, 6 valid writes allowed, 2 explicitly excluded read/unconfigured-unit cases.
- All 11 unit tests passed, including fragmentation, malformed traffic, and exception handling.
- Saved event evidence, summary, run instructions, and explicit evaluation limitations.

Environment limitation:
- E: folder write access was not granted by the permission tool in this turn. Work is staged in this chat workspace, not installed into E:.
- E: files and GitHub have not been changed. No software or services were installed.

Next: integrate staged work once folder access is granted, add independent packet-capture validation, then Kafka and persistent findings.

## 2026-11-02 — Scope and workspace preparation

Completed:
- Confirmed one-month independent study, IEEE-format report, and approximately 5–10 student hours per week.
- Selected a factory conveyor simulation using Python and actual Modbus TCP traffic.
- Selected policy detection of unapproved-source writes and out-of-range values, with LLM evidence explanations.
- Selected evaluation of detection accuracy, false positives, latency, resource use, and explanation quality.
- Reviewed local scripts and preserved them in ../legacy-local/.
- Cloned the existing GitHub repository into this active workspace.

Verified:
- Existing local receiver uses a constant clean verdict, not actual detection.
- Existing sender has an incomplete URL and deletes acknowledged captures.
- Python and VS Code are available; WSL reports not installed; Docker was not found on PATH.

Not completed:
- No simulator, Kafka deployment, policy detector, or LLM evaluation has been implemented in this milestone.
- No new experiments or performance results have been produced.
- No changes from this milestone have been pushed to GitHub.

Next:
1. Verify the GitHub baseline locally and review its implementation.
2. Implement and test a Modbus parser and policy rules with independent labeled scenarios.
3. Add the conveyor simulator, isolated traffic generation, and capture.
4. Add Kafka, persisted results, and API/dashboard.
5. Validate a public dataset subset and add evidence-grounded LLM explanations.
6. Run reproducible experiments and write the report from measured results.

Progress is updated when work occurs; there is no background schedule.

## November 17, 2026 — GitHub synchronization

Prepared ten substantive commits across six work areas: persistent capture coverage, Suricata baseline, transport benchmark/recovery, benchmark review, CIC assessment preparation, and explanation pilot/current project documentation. Re-ran all 44 unit/integration tests successfully on E:. Historical experiment results are preserved; no performance experiment was rerun for publication. CIC inputs remain unavailable, so dataset comparison remains pending. Model binaries, executable runtimes, private databases and bulk datasets are excluded.

Public-release boundary: detailed event telemetry, raw benchmark archive, database snapshots and full local inventories remain on E:. Public reports provide summarized evidence; the complete local artifact bundle is unavailable from GitHub.

## November 23, 2026 — Local findings dashboard

Added deterministic display explanations without changing policy verdicts; SQLite summary counts over all saved rows; additive summary/display API routes; and a read-only dashboard with manual refresh, latest-100 filtering, raw evidence details and explicit interpretation limits. The original /findings response remains unchanged. Empty and populated states, filter operation and page layout were checked in a browser using an isolated local database with two authored examples. These preview examples are not packet captures or a detector-accuracy evaluation.

Validation: all 50 tests passed, including real loopback HTTP checks for empty data, saved violations, missing replies, idempotent retries, API limits, asset delivery and content-security headers. Display code uses text nodes rather than HTML insertion. No extra Python or JavaScript dependencies were installed. Browser check confirmed violation filtering. Complete client-error and responsive-layout automation remain future work; summary and page are separate snapshots. Summary currently scans saved JSON rows and is intended for this small local lab. CIC evaluation remains pending, and no historical benchmark results were changed. Prepared six thematic commits for publication through GitHub.

## November 23, 2026 — CIC archive received and bounded candidate extracted

Located the user-downloaded 3,832,377,554-byte archive in Downloads. Its inventory contains 207 files totaling 15,761,969,012 uncompressed bytes. Extracted one external-attacker-vantage PCAP, three external-attacker CSV logs, and the bundled README under runtime/cic-modbus-assessment/inputs on E:, preserving names. The selected files total 54237811 bytes; selected-file SHA-256 and provenance are recorded in runtime/cic-modbus-assessment/archive-selection.json. The original archive remains in Downloads; no additional project files were created on C:.

Actual external-attacker CSVs have Timestamp and Attack columns only, lacking target IP and transaction ID expected from publication-level documentation. They cannot presently support the frozen unique transaction matching protocol. These are candidate inputs, not a completed evaluation subset freeze. No detectors ran, no timestamp alignment has been established, and no CIC policy accuracy is claimed. Source authorization and register bounds remain unknown.

## November 24, 2026 — CIC external candidate inspected

Inspected the existing candidate without replaying traffic or invoking either detector. Found 538,875 packets; neutral framing produced 65,632 complete request envelopes and one incomplete. FC05 dominates (65,556), outside current register-write detector support. February 1 log dates overlap, but external log schema lacks target/transaction identity and window overlap cannot establish alignment. Alternative compromised-SCADA/IED log headers in the ZIP contain those fields; completion IDs and matching semantics require further assessment. Saved compact counts and limitations in docs/evidence/cic-modbus-assessment/external-candidate-review.json and updated the assessment document. No new labels, policy metrics or actual subset freeze were produced. The first ad hoc summary attempt was interrupted for inefficient window counting; the completed summary reused the saved neutral inspection and precomputed bounds.

## November 24, 2026 — Compromised-SCADA candidate review

Selected first IED1A capture chunk and refined CSV selection using numeric capture epochs, without detector execution. Neutral inspection found 1,087,381 packets, 102,153 complete and 72 incomplete envelopes, including 136 FC06 and no FC16. Capture spans March 15–16 UTC. Initial 20-row calibration has zero unique matches for all three frozen offsets, so alignment remains unresolved; these are not detector misses. CSV duplicate fields/completion semantics and missing client SYN flags require further independent review. Added review_cic_scada_candidate.py for repeatable summary and compact candidate review evidence. No packet replay, policy labeling, engine comparison or final subset freeze occurred.

Remaining major deliverables: (1) defensible public-data assessment and, if supported, common-cohort engine comparison; (2) consolidated evaluation/limitations; (3) IEEE-format final report and verified references; (4) final demonstration and clean reproduction package. Existing lab pipeline and local dashboard are implemented; last full suite was 50 passing tests on November 23. No new test pass is claimed for this inspection-only work.

## November 24, 2026 — Publication research and first paper draft

Prepared targeted related-work review of seven research papers/records plus technical documentation, with explicit access depth and novelty limits. Used connected search and primary sources; Scite was discovered/suggested but is not connected. Proposed one main research question and contribution in docs/paper/RESEARCH-DECISION.md; supervisor agreement is pending, no email was sent. Created methods/results draft with controlled comparisons, transport/recovery evidence and a bounded CIC feasibility section. CIC attack accuracy and engine comparison remain unmeasured. Literature includes a prior pure-Python Modbus cyber range, so simulator portability is not claimed as novelty.

Fixed tshark SYN format parsing (True versus 1), added regression coverage, and re-inspected the SCADA capture without detectors. Missing-SYN count corrected from 102,225 to zero; all other observation fields unchanged. Alignment remains unresolved. All 51 tests passed in 4.498 seconds. Original protocol and inspections retained. Saved corrected compact evidence, explicit claim boundary and hash-linked claim ledger. Review DOCX files generated on E:; standard renderer lacks LibreOffice, so native Word/Poppler used for visual verification. Drafts are not submitted or represented as final IEEE-template-compliant manuscripts.

## November 24, 2026 — Research references added to review documents

Expanded the professor decision brief with seven supporting research citations, original links, relevance and access limitations. Strengthened the paper related-work discussion to distinguish the proposed contribution from detection modeling, evaluation reviews and existing Python testbeds. The draft retains ten total references: seven research papers and three technical sources. These additions do not establish novelty or imply all full texts were reviewed.

## November 26, 2026 — GitHub publication refresh

Prepared publication of the existing CIC candidate review, tshark SYN format correction and regression test, compact original/corrected evidence, and research method/results draft with seven related research works. Updated the current CIC status while preserving its earlier preparation snapshot. Both CIC detectors remain unrun; alignment is unresolved and authorization/register limits are unknown. Novelty and supervisor agreement remain pending. Re-ran all 51 tests successfully in 6.969 seconds. Historical capture/transport experiments were not rerun. Raw PCAPs/CSV logs, private databases, detailed telemetry, personal chat records and the comprehensive personal project record remain local on E:.
