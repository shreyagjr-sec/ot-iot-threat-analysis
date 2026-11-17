# Post-hoc review of the frozen transport benchmark — 2026-11-07

**HTTP's lower median at 50/s is a repeatable distribution shift in this saved experiment, but the raw measurements do not establish its physical cause.** The median falls from 59.20 to 15.92 ms because the fraction of fast completions is much larger at 50/s. Scheduler lateness, different replay content, a mandatory Kafka polling interval, deliberate HTTP/SQLite batching, and timestamp rounding do not explain the observed difference. Concurrent request handling plus runtime/filesystem/power-state effects are possible explanations; they were not isolated or timed by stage.

This is a **read-only reanalysis** of `runtime/transport-benchmark-d128f26323`, not a rerun, tuning exercise, replacement result, or new load experiment. The original [report](TRANSPORT-BENCHMARK.md), frozen plan/source/input, original result JSON, raw samples/databases and raw archive remain unchanged. The analysis checks 370 original-file hashes before and after reading. New derived files are under `docs/evidence/transport-benchmark-review-20261107/`.

## What the measurements establish

- All five HTTP 10/s run medians are **54.45–60.96 ms**. All five HTTP 50/s medians are **9.54–31.09 ms**. The ranges do not overlap. This is not a pooled-percentile or weighting artifact.
- At 10/s, **95/500 (19.0%)** requests finish below 20 ms and **281/500 (56.2%)** exceed 50 ms. At 50/s, **283/500 (56.6%)** finish below 20 ms and **88/500 (17.6%)** exceed 50 ms. The 50th-ranked percentile therefore falls in different parts of the distributions.
- The improvement is not uniform: pooled HTTP p95 is **98.11 ms at 10/s versus 109.84 ms at 50/s**. The maximum is 178.45 versus 645.48 ms. A lower median is not evidence that every request, or the tail, improves.
- At submission, a prior submitted finding was still unsaved for **25/500 (5.0%)** HTTP observations at 10/s, versus **289/500 (57.8%)** at 50/s. The 50/s observations include **76 adjacent submission-order reversals** in save order across 495 adjacent pairs, versus zero at 10/s. These show overlap/reordering somewhere in the HTTP pipeline; they do not directly measure a database lock wait.
- As a post-hoc sensitivity check only, recomputing each run's median after omitting its first ten measured requests still yields **54.45–60.51 ms at 10/s versus 9.64–30.32 ms at 50/s**. The original scores continue to include all 100 requests. Thus the inversion is not merely one slow initial request or startup accidentally included in the measured interval.
- The exact same ordered replay-template cycle was used at both rates. IDs differ between pairs, as designed, but the normalized request/source/response mix does not. All requests were saved; there is no omission of failures or unsaved tail requests that could lower the median.

This explains **why the statistic changes**. It does not identify which subsystem caused more requests to enter the fast-completion part of the distribution.

## Scheduling and timing boundary

HTTP achieved rates were **9.99928–9.99988/s** at nominal 10/s, and **49.94490–49.99789/s** at nominal 50/s. Pooled scheduler-lag p95 was **1.4800 / 1.1419 ms**, respectively; maximum lag was **6.5651 / 2.5053 ms**. Neither group had a submission interval below half its nominal interval, the stated diagnostic for catch-up bursts. The scheduler did not turn the 10/s workload into a substantially different or burstier offered load.

Primary latency starts at **actual enqueue submission**, after the scheduler's sleep, not at the target deadline. Scheduler lateness is therefore not directly added to the published latency. If latency is instead calculated from the target deadline as a diagnostic, HTTP pooled medians are **59.62 / 16.54 ms**, still a **43.07 ms** gap. Including measured scheduler lateness does not remove the inversion.

The primary start is before `ThreadPoolExecutor.submit`, so unmeasured sender-thread queue/wake-up delay remains inside latency. There is no sender-function-entry or HTTP-handler-entry timestamp to separate that from service processing. Near-correct offered rates rule out gross scheduler failure; they do not rule out scheduling delays after enqueue.

The end is the backend's embedded `saved_ns`, sampled immediately after the shared store returns from a successful SQLite commit. It is **not** when the harness next reads the telemetry file, and it is **not** a resource-sampler timestamp. The harness's 10 ms readiness/drain polling cannot directly round the saved timestamp to its polling period. Telemetry I/O or observer CPU can still perturb later work.

HTTP response acknowledgements arrived a pooled median **3.30 ms after the save timestamp at 10/s**, versus **2.63 ms at 50/s**. That response leg is excluded from the primary metric and does not account for the roughly 43 ms primary median difference. Delays on the request side before save remain unseparated.

## Mechanism checks: findings versus hypotheses

| Candidate mechanism | Evidence from frozen code/raw samples | Assessment |
|---|---|---|
| Offered-load scheduling failure | Achieved rates and scheduler-lag values above; no catch-up intervals at HTTP 10/s or 50/s | Not supported as the main explanation; enqueue-to-execution delay is unmeasured |
| Deliberate HTTP/SQLite batching | Each HTTP POST calls `Store.ingest`; each distinct ID takes its own `BEGIN IMMEDIATE`/INSERT/commit; no batch route or shared multi-event transaction | Ruled out as an implementation feature; OS/storage coalescing or warm-state benefits remain possible |
| Faster service under overlapping HTTP work | More prior-unsaved overlap, save-order reversals and fast completions at 50/s | Measured association with concurrency, not a causal demonstration that overlap makes each write cheaper |
| Database lock contention | One writable SQLite database, DELETE/FULL, concurrent HTTP handlers, reordered saves and longer 50/s tail | Compatible with contention/unfair acquisition, but lock-entry/acquisition/commit durations were not recorded. Locking cannot be assigned a number of milliseconds or claimed as the cause of the lower median |
| Kafka worker polling | HTTP does not run a Kafka worker; Kafka code calls `poll(timeout_ms=500, max_records=1)` and synchronously publishes a result/commits the input before its next record | Cannot directly explain an HTTP-only inversion; does help interpret the separate Kafka serial service/queue pattern |
| Kafka batching | Factory uses defaults: installed kafka-python 3.0.12 has `linger_ms=0`, `batch_size=16384`; input records can be grouped by the client under concurrency, but worker delivery remains one message at a time | No deliberate linger wait; network batching is not measured, and has no direct mechanism in the HTTP path |
| Windows timer/wake-up behavior | High-resolution primary timestamps; small actual scheduler lag; resource-sampler median spacing near 62 ms despite a 50 ms requested wait | Scheduling/wake-up effects are plausible; a fixed coarse primary timestamp quantum or an automatic 15.625/50/500 ms per-request delay is not established |
| Cache, storage, power or background-work state | All 10/s trials precede all 50/s trials; only transport order alternates; OS caches are not flushed; harness and broker persist | Important confound. Load and chronology are not independently controlled, so these remain competing explanations |

### What “batching” does and does not mean here

Every finding has a separate successful SQLite transaction; concurrent requests are not evidence of group commit. At HTTP 10/s there are **zero of 495 adjacent save gaps below 5 ms**; at 50/s there are **4 of 495**. Neither has any adjacent save gaps below 1 ms. These spacing checks do not establish hardware flush behavior, but do not show a large burst of simultaneous batch completions either. Faster average processing or keeping a system active must not be relabeled “batching” without evidence.

The 50/s mixture could be consistent with a server/filesystem staying active between requests, while some earlier requests wait and newer ones proceed. It could also reflect time-dependent host activity rather than the rate itself. No storage flush duration, SQLite busy-handler trace, thread schedule, CPU frequency, power-state or packet trace was collected. These possibilities cannot be ranked reliably from aggregate commit times alone.

### Polling is a bound, not an obligatory delay

The installed consumer returns buffered records without waiting out an entire timeout; the broker fetch minimum is one byte. The documented timeout describes how long an empty-buffer poll may wait, rather than a fixed pause after each record ([consumer API semantics](https://kafka-python.readthedocs.io/en/3.0.0/apidoc/KafkaConsumer.html)). The installed 3.0.12 implementation was inspected locally as the version-specific authority.

Kafka's observed per-run median save gaps are **31.57–35.90 ms at 50/s** and **36.61–53.95 ms at 200/s**, not 500 ms. At 10/s the run median latencies are only 36.12–68.34 ms. Thus “each record waits 500 ms for poll” contradicts the observations. The serial save -> acknowledged result -> offset commit loop can constrain subsequent progress, but no per-stage timings separate polling, SQLite, result publication and offset commit. Kafka's larger queue and drain at high rates are measured; attributing their exact shares to those stages would be speculation.

### Windows timers: precision is different from wake-up behavior

CPython 3.13.14 documents Windows monotonic/performance timing using QPC and a Windows waitable timer for `time.sleep`; newer Windows supports a high-resolution sleep timer. Sleep can still resume late because another task must schedule the thread ([version-pinned Python documentation](https://github.com/python/cpython/blob/v3.13.14/Doc/library/time.rst)). Microsoft's guidance distinguishes QPC interval measurement from other timing/scheduling mechanisms ([QPC guidance](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps)). A precise clock does not guarantee a prompt thread wake-up.

**A qualification to the original sampler description:** its loop requests `Event.wait(0.05)` and then samples; it does not guarantee a sample exactly every 50 ms. The saved per-run **median actual resource-sample spacings range from 61.95 to 62.92 ms**. The approximately 62.5 ms pattern is consistent with coarse wait/wake-up behavior plus sampling overhead, but no timer-resolution or kernel trace identifies its exact cause. This observation concerns the resource observer, not the generator's separate `time.sleep` implementation.

The primary latency remains based on event timestamps. A coarse observer wake-up can affect resource coverage/window padding or perturb the host, but it is not a 50/62.5 ms rounding operation on every finding. Descriptive submission-phase quartiles relative to bracketing resource samples give HTTP 50/s median latencies **15.69–16.25 ms** across all four quartiles; the 10/s medians vary **47.95–61.79 ms**. No single sampled phase isolates the inversion. This is a post-hoc descriptive check, not an intervention or proof of zero observer effect.

There is no historical timer-resolution, CPU power-plan, ETW/WPR or per-stage trace. Claiming “Windows's 15.625 ms timer caused the difference,” or “the 50 ms sampler caused the 59 ms median,” would go beyond these data. Thread wake-up, CPU idle transitions, disk/cache state and other activity remain plausible sources of real elapsed delay, including delay before Python records the post-commit observation.

## Definitions and preservation

**Achieved rate** = 99 / (last actual submission - first actual submission), for the 100-record run. **Median/p95** use the original nearest-rank convention over all 100 submission-to-save latencies. **Peak backlog** counts submitted records without their first saved finding. **End backlog** is that count immediately at the final actual submission. **Durable drain** = last first-save timestamp - final actual submission timestamp. An older request may be the final one saved; drain is not necessarily the last-submitted request's latency. This drain excludes later Kafka result/offset completion, consumer shutdown and report generation. All runs eventually reach zero durable backlog.

The tables below list **every original measured run**. Repeat numbering here is 1–5; original directory names use 0–4. The [CSV](evidence/transport-benchmark-review-20261107/per-run.csv) additionally provides scheduler lag, submission intervals, acknowledgement timing, save spacing, overlap and sensitivity diagnostics. [Machine-readable analysis](evidence/transport-benchmark-review-20261107/analysis.json), event diagnostics (retained locally on E:), and preserved original hashes (retained locally on E:) are separate from the original artifacts.

Recompute only these derived outputs with:

```powershell
Set-Location 'E:\Ot IoT Security Project\repository'
& 'E:\Ot IoT Security Project\.venv\Scripts\python.exe' review_transport_benchmark.py
```

The script starts no broker, API, worker, workload, or timer microbenchmark and asserts that the protected original bytes are unchanged. It also checks all 30 original median/p95/rate values and maximum-backlog counts against the raw rows. No original benchmark code, plan, result, report, raw archive, or test fixture is modified.

## Conclusion and limits of attribution

The supported conclusion is: **HTTP 50/s has a larger fast-completion fraction, more overlap/reordering and a slightly worse pooled tail than HTTP 10/s in this replay.** Gross submission scheduling, intentional batching and Kafka polling do not explain that inversion. Runtime wake-up/storage/cache state and concurrent-queue/locking interactions could explain it, but are not separated by the recorded boundaries or experimental order. It is not defensible to conclude that increasing load intrinsically lowers latency.

A future causal experiment would need its own frozen plan: counterbalance load-level order, timestamp sender execution/handler entry/lock acquisition/commit return, and record Windows thread/power/disk events with a stated observer-overhead control. None of that was executed or retroactively added to the original experiment.

## All per-run measurements

### HTTP

All latency/drain values are milliseconds; rates are submissions/second.

| Offered | Repeat | Achieved | Median | p95 | Peak backlog | End backlog | Durable drain |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 10 | 1 | 9.9993 | 54.45 | 84.33 | 2 | 1 | 32.30 |
| 10 | 2 | 9.9999 | 60.96 | 91.83 | 2 | 1 | 16.24 |
| 10 | 3 | 9.9997 | 59.60 | 86.45 | 1 | 1 | 36.08 |
| 10 | 4 | 9.9994 | 59.33 | 115.95 | 2 | 1 | 94.20 |
| 10 | 5 | 9.9994 | 58.01 | 103.97 | 2 | 1 | 15.18 |
| 50 | 1 | 49.9449 | 24.15 | 173.51 | 8 | 2 | 36.55 |
| 50 | 2 | 49.9805 | 9.54 | 23.62 | 2 | 2 | 76.03 |
| 50 | 3 | 49.9979 | 31.09 | 135.19 | 5 | 2 | 55.79 |
| 50 | 4 | 49.9903 | 17.57 | 90.66 | 5 | 2 | 34.24 |
| 50 | 5 | 49.9879 | 15.86 | 74.68 | 5 | 1 | 13.08 |
| 200 | 1 | 199.0943 | 355.01 | 1808.66 | 71 | 71 | 2078.14 |
| 200 | 2 | 199.8081 | 533.19 | 2823.89 | 75 | 75 | 2861.43 |
| 200 | 3 | 199.9590 | 402.18 | 2242.91 | 71 | 71 | 2506.16 |
| 200 | 4 | 199.8896 | 68.84 | 1098.61 | 42 | 42 | 1054.42 |
| 200 | 5 | 199.8578 | 81.26 | 1584.19 | 44 | 44 | 1734.96 |

### KAFKA

All latency/drain values are milliseconds; rates are submissions/second.

| Offered | Repeat | Achieved | Median | p95 | Peak backlog | End backlog | Durable drain |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 10 | 1 | 9.9996 | 36.12 | 81.64 | 2 | 1 | 101.33 |
| 10 | 2 | 9.9993 | 42.58 | 78.55 | 2 | 1 | 27.58 |
| 10 | 3 | 9.9998 | 68.34 | 163.45 | 3 | 1 | 42.97 |
| 10 | 4 | 9.9996 | 67.16 | 343.03 | 6 | 1 | 54.95 |
| 10 | 5 | 9.9991 | 63.20 | 107.68 | 2 | 1 | 83.54 |
| 50 | 1 | 49.9928 | 1932.19 | 2587.19 | 65 | 65 | 2657.98 |
| 50 | 2 | 49.9868 | 665.68 | 1253.44 | 40 | 40 | 1313.32 |
| 50 | 3 | 49.9963 | 811.53 | 1922.65 | 45 | 45 | 2080.82 |
| 50 | 4 | 49.9944 | 925.96 | 1553.07 | 49 | 49 | 1615.66 |
| 50 | 5 | 49.9910 | 900.36 | 1456.04 | 48 | 48 | 1517.03 |
| 200 | 1 | 199.9527 | 2866.94 | 5236.53 | 92 | 92 | 5549.45 |
| 200 | 2 | 199.9618 | 2431.43 | 4347.25 | 92 | 92 | 4523.97 |
| 200 | 3 | 199.9488 | 3188.80 | 5839.16 | 92 | 92 | 6134.08 |
| 200 | 4 | 199.8098 | 2386.07 | 4020.54 | 94 | 94 | 4151.66 |
| 200 | 5 | 199.8093 | 3001.63 | 4909.16 | 93 | 93 | 5071.11 |
