# Direct HTTP versus Kafka: replay benchmark

This experiment compares two deployed ingestion paths using the same `Store.ingest`, Modbus decoder, policy evaluator, policy bytes, SQLite schema/settings, ordered normalized evidence, event IDs, offered load, and sender concurrency. Input is **replayed evidence**, not newly generated Modbus traffic, newly captured packets, independent attack scenarios, or an unseen dataset.

## Frozen plan and workload

[The plan](evidence/transport-benchmark/plan.json) was written and hashed before benchmark execution. Its SHA-256 is `65731cc3448597832d5ca27d01c9c7d57446f899aab5c49635930034e2aee109`. [The freeze](evidence/transport-benchmark/freeze.json) hashes the plan, replay templates, policy, detector, storage, API, worker, broker wrapper, and measurement code. The runner rejects changed inputs. [The replay input](evidence/transport-benchmark/replay-input.json) contains 21 templates: 14 legacy captured transactions, three sequential persistent-connection transactions, and four decoded synthetic edge observations. Unsupported/incomplete messages are excluded from this valid-ingestion workload, with their coverage handled by the earlier evaluation.

There are 100 measured submissions per run, three offered rates (10, 50, 200 events/second), and five repetitions per transport at each rate: **30 runs, 3,000 measured submissions**, plus one excluded warm-up per run. Each of 15 pairs uses exactly the same ordered evidence and event IDs for both transports, with fresh isolated databases. The templates are cycled; these are not 3,000 independently observed network transactions. HTTP goes first for even global pair indices and Kafka first for odd indices, so order also alternates across load-level boundaries.

Submissions follow an open-loop schedule at `i/rate` seconds. Both transports use the same 32-thread sender pool. The scheduler records target and actual submission times and submits work without waiting for the prior acknowledgement. Client queueing therefore remains visible. Achieved submission rate and scheduler lag are reported rather than assuming the target was met.

## Timing definition

The primary latency is:

```text
first successful Store.ingest return after SQLite COMMIT
    minus
scheduler timestamp immediately before enqueueing that evidence submission
```

Both endpoints use the same benchmark-only `MeasuredStore` wrapper. `perf_counter_ns` is a common monotonic clock across processes on this Windows host. The timestamp is sampled immediately after the shared store returns, before telemetry file writing. This is a software-visible successful commit boundary plus minimal wrapper-return overhead, not a direct hardware fsync timestamp or power-loss test. The database is reopened and its rows counted/compared afterward.

Included: client work-queue delay, JSON serialization, HTTP connection/request handling or Kafka producer/consumer transport and polling, queue backlog, validation, the detector, SQLite lock acquisition, inserts, journal writes and commit. Existing FastAPI synchronous handlers may run concurrently; the existing Kafka worker processes one input at a time and acknowledges result publication/commits the input offset before processing its next input. This is a comparison of these complete implementations, not an isolated measurement of Kafka network overhead.

Excluded from primary latency: live Modbus traffic generation; packet capture and capture-window delay; tshark and TCP/Modbus reconstruction; loading templates and constructing event objects; broker/topic/producer/consumer/API startup; schema initialization; the warm-up record; shutdown and final analysis; post-save telemetry writing; Kafka result publication and input-offset commit **after this finding's save**; downstream consumption, dashboard/LLM work, physical actuation, power-loss durability. Previous Kafka records' result/offset operations can delay later records and are included in their queueing time. HTTP and Kafka acknowledgement timestamps are retained separately and never substituted for save timestamps.

Per-run and pooled event latency median/p95 use the **nearest-rank** definition (sorted value at `ceil(p*n)`, one-based). The summary separately reports the median of run medians, median of run p95s, and p95 of run medians. A pooled p95 is computed from raw event latencies, not by averaging per-run p95s. Five run-level repetitions give only a coarse p95 of run statistics.

Durable throughput is committed measured IDs divided by first-submission-to-last-save elapsed time, including drain. The offered-window statistic uses first-to-last submission duration and is labeled separately; it is not a maximum sustainable-throughput estimate. Backlog is submitted measured IDs minus IDs with a first durable save. It includes the client queue and downstream queues, is reconstructed exactly from timestamps for maximum backlog, and is also sampled alongside resources every 50 ms. It is **not** Kafka's input-offset lag: offset commit happens later than the durable-save boundary.

## Storage, transport, startup, and resources

Each backend verifies its actual SQLite connection settings: DELETE journal, FULL synchronous (`2`), busy timeout 10,000 ms, connection per ingestion, unchanged store/schema, and local E: disk. The independent observer connection uses a 5,000 ms timeout; this does not change the ingestion connection's timeout. Every run starts with a fresh database and a single excluded warm-up. Paired final database JSON is compared exactly by event ID and includes findings, response status, and policy hash.

The HTTP path is the existing FastAPI `POST /events` behind a single loopback uvicorn process, using urllib requests with connection establishment inside timing. Kafka uses the existing producer (`acks=all`, retries 5, max in-flight 1), a persistent producer, one partition/replica, a fresh group and isolated topics for each run, and the existing store -> acknowledged result publication -> synchronous input offset commit worker. A fresh single-node Kafka 4.1.2 KRaft broker is shared across trials and remains idle during HTTP runs. Kafka `acks=all` on one replica is not a broker fsync or multi-node durability guarantee.

Cold startup is reported separately: initial broker formatting/start/topic readiness once; each API process to health readiness; each worker process to partition assignment; producer to metadata readiness; first warm-up submission to durable save; and all pre-workload setup. These are **cold process** measurements. OS caches were not flushed, and the broker had only one full cold-start observation.

Windows native process APIs sample cumulative CPU, working set and private bytes every 50 ms. CPU percent is one-core equivalent: 100% means one busy logical core; it is not divided by all host cores. The full-stack roles are harness + actual HTTP service + launcher, or harness + actual Kafka worker + launcher + Java broker. Backend CPU/memory and broker CPU are also retained separately. Shared working-set pages may be counted more than once in summed RSS. Harness resource use includes the load generator, telemetry observer and sampler. The measurement wrappers import shared application libraries, so these are instrumented-process memory footprints, not minimal binary footprints.

Resource windows bracket first submission through last save with adjacent resource samples; raw rows and before/after padding are recorded, usually up to approximately one sampling interval. A retained Windows handle permits final CPU readings after worker exit. Startup, warm-up and later result inspection are outside the resource window. Unrelated processes and kernel-wide I/O work are not isolated. Measurements are not taken on a dedicated quiet machine.

## Failure accounting and recovery window

Delivery failures are IDs without a durable database finding by the 60-second post-submission drain deadline. Client send exceptions are counted separately because an acknowledgement failure can occur after a successful save. Repeated save attempts, unique rows, duplicate database IDs, Kafka result records, unique result identities and repeated result records are separate metrics. Errors/timeouts are retained rather than silently omitted.

The fault test is separate from timed load trials. A one-event input is processed until the result producer's send future acknowledges. The worker records the acknowledged result topic/partition/offset, then raises `INJECTED_FAILURE_AFTER_RESULT_ACK` before `consumer.commit`. Cleanup closes the consumer with auto-commit disabled. The test checks the input offset is still uncommitted and a finding/result already exist. Restarting with the same group/database must replay the input, avoid a second database row, publish a second result record, and advance the input offset once. This is a controlled worker exception, not broker failure, forced process termination, machine restart, or power-loss testing.

Downstream consumers should use a persistent unique key **`(event_id, policy_sha256)`** for result identity and check immutable result content. Atomically insert that identity with the intended local state change before acknowledging their own input; repeated identical results become no-ops, while conflicting content must be rejected/investigated. For external side effects, use an outbox/idempotency key supported by the receiver. In-memory deduplication is insufficient across consumer restarts. Retain the same event ID for transport retries, use a new event ID for a distinct observation or a policy reanalysis that the current SQLite conflict rules require, and never deduplicate only by Modbus transaction ID, source IP, or rule signature. No atomic transaction spans SQLite and Kafka here, and no end-to-end exactly-once claim is made.

## Preserved implementation preflight

The original plan and workload remain unchanged. An excluded first attempt, `runtime/transport-benchmark-cc4af99188`, completed one HTTP summary before the Kafka result-reader failed. It exposed two measurement/compatibility problems: Windows's venv Python launcher PID was sampled instead of the actual service PID, and `api_version_auto_timeout_ms` was not a supported consumer option in installed kafka-python 3.0.12. The attempt ended on that reader error; no final result from it is pooled.

The original freeze is retained as `freeze-attempt1.json`. Before restarting the complete 30-run plan, an implementation-only amendment made each service identify its own PID, sampled the launcher separately, removed the unsupported result-reader option, and saved primary raw measurements before optional result inspection. Policy, detector, API/worker behavior, storage settings, input, plan, loads, repetitions and timing definitions did not change. The excluded attempt and its error/telemetry/database artifacts remain on E:.

## Verified results

The completed run is `runtime/transport-benchmark-d128f26323`. All **30 trials** completed, all **3,000 measured submissions** were saved, and all **15 HTTP/Kafka database pairs matched exactly**. Both transports had **zero failed deliveries, send exceptions, repeated save attempts, and duplicate database findings** in the measured trials. Kafka had 1,500 measured result records with 1,500 unique result identities and zero repeated results in these fault-free trials. Backlog drained to zero in every run.

Each table cell below represents five runs and 500 replayed submissions. Latency columns are pooled event quantiles; throughput is the median per-run durable throughput including drain. Backlog is the largest exact outstanding-save count across the five runs. CPU and memory are medians of per-run full-stack measurements, not machine-wide utilization.

| Offered events/s | Transport | Median latency ms | p95 latency ms | Durable findings/s | Max backlog | CPU seconds/run | CPU, one-core % | Peak summed working set MiB |
|---:|---|---:|---:|---:|---:|---:|---:|---:|
| 10 | HTTP | 59.20 | 98.11 | 10.07 | 2 | 1.58 | 15.83 | 132.23 |
| 10 | Kafka | 62.36 | 122.05 | 10.04 | 6 | 5.09 | 50.70 | 527.24 |
| 50 | HTTP | 15.92 | 109.84 | 49.54 | 8 | 1.02 | 49.25 | 133.41 |
| 50 | Kafka | 897.84 | 2,292.02 | 27.81 | 65 | 2.83 | 61.55 | 533.88 |
| 200 | HTTP | 295.94 | 2,091.12 | 38.83 | 75 | 1.22 | 44.84 | 142.34 |
| 200 | Kafka | 2,769.57 | 5,070.01 | 17.96 | 94 | 2.77 | 53.22 | 544.10 |

Median achieved scheduler submission rates were HTTP/Kafka: 9.9994/9.9996, 49.9879/49.9928, and 199.8578/199.9488 events/s. At high offered load both implementations accumulate backlog; this single-message Kafka worker's acknowledged result publication and synchronous input commit serialize further processing. The data do not isolate the cost of the broker from those application choices. A 100-event burst followed by drain is not a sustained-capacity measurement. HTTP's lower median at 50/s than at 10/s is retained as measured; ascending load order, OS caching, filesystem effects and background activity were not isolated, so no monotonic-latency claim or causal explanation is asserted.

Raw data retain backend-only, broker-only, harness and launcher CPU, individual working sets/private bytes, exact resource-window padding, per-run quantiles and all raw event timings. Maximum observed after-save resource-window padding was 35.06 ms for HTTP and 61.35 ms for Kafka. Telemetry logging and polling can influence I/O and later requests; observer overhead is included rather than subtracted. The harness and broker persist across trials, while each backend/database is fresh. Alternating transport order reduces one ordering bias but does not remove cache drift or increasing harness/broker memory state.

### Cold startup, excluded from workload latency

Broker storage formatting + JVM/broker start + topic readiness took **4,189.21 ms**, one observation. Across 15 fresh backend processes per transport:

| Separate startup measure | HTTP median / p95 ms | Kafka median / p95 ms |
|---|---:|---:|
| Backend to health / group-assignment readiness | 2,029.72 / 2,486.44 | 2,328.40 / 3,579.50 |
| Warm-up submission to durable save | 70.16 / 110.95 | 60.94 / 84.63 |
| Entire pre-workload setup, excluding shared broker start | 2,070.37 / 2,588.56 | 2,786.03 / 4,087.72 |

Topic creation and producer metadata timings remain separate in each Kafka run's raw cold-start record. These cold-process numbers do not claim cold disk/OS caches.

### Result-acknowledgement fault and recovery

The worker acknowledged result topic partition 0, offset 0 and exited with the injected code 86 **before input commit**. At that point, the input committed offset was absent (`null`), the result topic held one record, and SQLite held one finding. Restarting the same group/database consumed the uncommitted input again:

| Recovery measure | Verified value |
|---|---:|
| Input message offset | 0 |
| Committed input offset before / after recovery | absent / 1 |
| Result records before / after recovery | 1 / 2 |
| Unique `(event_id, policy_sha256)` result identities | 1 |
| Repeated Kafka result records | 1 |
| Unique database findings | 1 |
| Duplicate ingestion attempts during recovery | 1 |

Both result payloads were identical; recovery exited successfully. This demonstrates the requested at-least-once publication window: SQLite idempotence does not prevent a repeated Kafka result. Consumers need the persistent deduplication described above before side effects.

### Verification, versions and evidence

All **35 existing/new tests passed**, preserving the earlier 31 tests. Four new tests check commit-based latency/backlog arithmetic, usable native CPU/memory counters, fault injection after acknowledged result publication without input commit, and normal commit ordering. A separate raw-data audit rechecked all 3,000 timing rows, 30 SQLite integrity checks (101 rows each including warm-up), service PIDs/settings, quantiles, backlog, 15 paired databases, alternating order, and fault counts. This is an internal consistency audit, not external validation.

Versions: Python 3.13.14; SQLite 3.50.4; Kafka 4.1.2; kafka-python 3.0.12; FastAPI 0.142.2; uvicorn 0.54.0; Java 26.0.1; Windows 11 build 26200; 20 reported logical CPUs. The native Windows/Java environment is a tested local lab setup, not a production deployment recommendation.

Review evidence: [plan](evidence/transport-benchmark/plan.json), [freeze](evidence/transport-benchmark/freeze.json), [results and per-run summaries](evidence/transport-benchmark/results.json), [audit](evidence/transport-benchmark/independent-audit.json), [fault report](evidence/transport-benchmark/fault-report.json), [test output](evidence/transport-benchmark/tests.txt), and raw measurements archive (retained locally on E:; excluded from this public repository). The archive includes the valid run, excluded preflight attempt, cold-start/ack/event/resource/backlog rows, databases, process commands/logs, Kafka result records, and final frozen source snapshots; bulky broker segment data are retained only in the E: runtime folders. The local inventory records file hashes and the archive hash.

The main limits are a short authored replay, five repetitions per cell, fixed ascending load order, no dedicated quiet host, instrumentation overhead, single-replica broker, SQLite serialization, HTTP connection setup versus a persistent Kafka producer, different transport-level validation/concurrency, shared process/cache history, and no broker crash/power-loss test. No public-dataset detection accuracy, live packet-to-alert latency, maximum sustainable capacity, or exactly-once delivery is claimed.

## Reproduce

From the E: checkout with the existing Kafka runtime and Python environment:

```powershell
Set-Location 'E:\Ot IoT Security Project\repository'
& 'E:\Ot IoT Security Project\.venv\Scripts\python.exe' benchmark_transports.py run
& 'E:\Ot IoT Security Project\.venv\Scripts\python.exe' verify_benchmark_measurements.py runtime/transport-benchmark-d128f26323
& 'E:\Ot IoT Security Project\.venv\Scripts\python.exe' -m unittest discover -s tests -v
```

The one-time `prepare` step already froze the replay input and implementation and refuses to overwrite the freeze. `run` checks every hash and creates a new isolated E: runtime directory. Loopback execution may require approval outside the Codex sandbox. No new dependency installation is needed. The measured run keeps exact subprocess arguments, environment versions, broker configuration/log, cold-start timings, per-event submission/save/ack timings, sampler rows, sampled backlog, SQLite findings, Kafka result offsets/content, fault evidence, and summaries. Raw performance records do not contain personal network traffic.
