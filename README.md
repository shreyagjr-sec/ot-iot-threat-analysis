# OT/IoT Security Pipeline — Conveyor Research Prototype

This independent study uses implementation and controlled experiments to strengthen practical cybersecurity and research skills. It investigates how to detect unauthorized Modbus writes and setpoint manipulation in a simulated conveyor-control setting.

## Current status

Two Python programs act as an operator client and a controller. Their real loopback Modbus TCP traffic can be captured with dumpcap and reconstructed using tshark. Supported transaction evidence reaches a policy detector through Kafka or HTTP, is saved in SQLite, and can be retrieved through FastAPI. The policy checks source addresses, supported registers, and requested values. An acknowledgement proves protocol acceptance, not physical motor movement.

```mermaid
flowchart LR
    A[Simulated client and controller] --> B[dumpcap capture]
    B --> C[tshark reconstruction]
    C --> D[Kafka worker]
    D --> E[Policy detector]
    E --> F[SQLite]
    F --> G[FastAPI retrieval]
    A --> H[Application-recorded evidence]
    H --> D
```

This diagram combines verified component paths; capture evaluation currently uses bounded saved captures, rather than a general continuous passive-ingestion service. A local read-only dashboard is available at `/dashboard`; automatic defensive actions remain future work.

## Completed evaluation

- **Persistent TCP and capture coverage:** sequential and pipelined exchanges preserve distinct transactions. Controlled edge cases report missing replies, orphan responses, unsupported messages, and incomplete messages separately. See [capture expectations](docs/evidence/coverage-expected.json) and [results](docs/evidence/coverage-results.json).
- **Suricata comparison:** on 22 comparable authored writes, both detectors flagged nine transactions with zero observed false positives or false negatives. This small controlled evaluation does not demonstrate better detection than Suricata. See [baseline methodology and exclusions](docs/SURICATA-BASELINE.md).
- **Transport benchmark:** Across 30 runs, with five repeats for each combination of transport and offered load, the benchmark saved all 3,000 submissions. Kafka was slower than HTTP at the higher offered loads in this implementation. The measurement ends at SQLite commit and excludes capture, reconstruction, and startup. See [results](docs/TRANSPORT-BENCHMARK.md).
- **Benchmark review:** the lower HTTP median at 50/s than 10/s appeared in every repeat; the recorded data cannot establish its physical cause. See [review](docs/TRANSPORT-BENCHMARK-REVIEW.md).
- **CIC Modbus 2023 feasibility audit:** two bounded candidates were inspected without running either detector. External logs lack transaction identity; the SCADA candidate failed the predeclared 20-anchor alignment gate. Source authorization and register limits remain unknown, so CIC attack accuracy is unmeasured. See [assessment](docs/CIC-MODBUS-ASSESSMENT.md).
- **Explanation pilot:** a small local Qwen model reversed the main policy conclusion in three of six authored alerts. Templates preserved the supplied facts. The pilot remains separate from the analysis API. See [raw comparison](alert-explanation-pilot/comparison.json) and [review](alert-explanation-pilot/RESULTS.md).

## Local findings dashboard

The API now serves a read-only page at `http://127.0.0.1:8001/dashboard`. It displays saved findings, static-policy explanations, observed response outcomes, and database-wide counts. Refresh the page manually. Filters apply to the latest 100 displayed records. No LLM, capture or broker-health check runs in the page. See [dashboard instructions](docs/DASHBOARD.md).

## Running and interpreting the prototype

Use [local instructions](docs/RUN-LOCALLY.md) and [Kafka instructions](docs/KAFKA.md). On the configured E: environment, run:

```powershell
Set-Location 'E:\Ot IoT Security Project\repository'
& '..\.venv\Scripts\python.exe' -B -m unittest discover -s tests -v
```

**Verification on November 23, 2026: 50 tests passed.** Tool installations, model weights, captures and runtime databases are local dependencies, excluded from Git. Existing evidence records refer to their original experiment environments and dates; publishing them does not represent a new benchmark run.

## Scope and research claim

The contribution so far is a reproducible engineering evaluation of policy checking, transaction reconstruction, delivery/recovery and explanation reliability. Research novelty remains provisional. Source-IP allowlisting does not authenticate a sender; safe-looking commands sent at a dangerous moment require process-state rules. A policy violation alone does not establish malicious intent. The simulator represents stored controller settings, without a physical conveyor or validated process dynamics.

See [progress and experiment history](PROGRESS.md). The original HTTP upload prototype is retained below as historical context.

## Original HTTP capture baseline

A Python prototype for time-windowed PCAPNG capture, buffered HTTP forwarding, and local file reception. This is the first stage of an OT/IoT security-monitoring architecture.

**Implemented:** dumpcap capture launcher, rotating capture files, polling sender, FastAPI upload receiver, and reproducible local integration checks.

**Planned:** Kafka transport, flow aggregation, protocol analysis, AI classification, and a policy feedback loop. The receiver returns `NOT_ANALYZED`; it does not classify threats.

## Current architecture

```text
authorized interface -> dumpcap -> rotating PCAPNG files
                                  -> polling HTTP sender
                                  -> FastAPI /analyze
                                  -> received file + JSON acknowledgement
```

The architecture reference supplied during development describes a future target. It is not included as implementation evidence.

## Verified HTTP capture baseline execution

On October 20, 2026, the receiver and sender were run on Windows with Python 3.13 using generated Ethernet/IPv4/UDP PCAPNG fixtures. No personal network traffic is included in this repository.

- Four input files; three forwarded and one retained by the newest-file heuristic.
- SHA-256 matched for every forwarded file.
- Acknowledged source files were removed.
- Duplicate filenames returned HTTP 409; unsupported extensions returned HTTP 400.
- A valid upload returned HTTP 200 with `NOT_ANALYZED`.
- Wireshark capinfos recognized the generated fixture as Ethernet PCAPNG containing one packet.
- Live loopback capture was attempted but blocked by Npcap administrator permissions. The test therefore did not verify live capture or file rotation.

These are headless-browser screenshots of a report generated from the actual test output, **not a product dashboard or AI results**. Machine-readable evidence is in [docs/verification.json](docs/verification.json).

![Local pipeline verification](docs/verification.png)

![Actual receiver response](docs/receiver-response.png)

## HTTP capture baseline files

| File | Purpose |
|---|---|
| `capture_agent.py` | Launch dumpcap with configurable interface, rotation, filter and optional bounded duration |
| `pipeline_sender.py` | Forward older PCAPNG chunks and remove acknowledged sources |
| `main.py` | Receive uploads; reject filename conflicts and unsupported extensions |
| `verify_local.py` | Exercise receiver/sender using generated fixtures, or bounded loopback capture with `--live` |
| `requirements-lock.txt` | Exact dependency versions used for this verification |

## HTTP capture baseline setup

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
```

To install dependencies without exact version pins, use `requirements.txt` instead.

### Reproduce the verified test

```powershell
.\.venv\Scripts\python.exe verify_local.py
```

The verification script runs the receiver at `127.0.0.1:18765`, generates local fixtures, starts the sender, checks outcomes, writes `docs/verification.json`, and stops its child processes. Raw files and logs remain in an ignored `runtime/` directory. The default test does not require Wireshark or administrator access.

### Run with live capture

Install Wireshark and Npcap first. Capture only traffic you are authorized to observe. In each terminal, set the same `WATCH_DIR` if overriding it.

Terminal 1 — receiver:
```powershell
$env:RECEIVED_DIR = 'runtime/received'
.\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000
```

Terminal 2 — capture:
```powershell
$env:DUMPCAP_PATH = 'C:\Program Files\Wireshark\dumpcap.exe'
& $env:DUMPCAP_PATH -D
$env:CAPTURE_INTERFACE = '1' # Replace with the intended interface from the list
$env:WATCH_DIR = 'runtime/buffer'
$env:CAPTURE_WINDOW_SECONDS = '10'
.\.venv\Scripts\python.exe capture_agent.py
```

Terminal 3 — sender:
```powershell
$env:WATCH_DIR = 'runtime/buffer'
$env:AI_API_URL = 'http://127.0.0.1:8000/analyze'
.\.venv\Scripts\python.exe pipeline_sender.py
```

Receiver readiness: `http://127.0.0.1:8000/`. API documentation: `http://127.0.0.1:8000/docs`.

Optional capture environment variables: `CAPTURE_FILTER` (dumpcap BPF expression) and `CAPTURE_DURATION_SECONDS` (stop after a bounded interval). The bounded `verify_local.py --live` check uses interface 1 and local TCP port 18765; verify interface 1 is loopback before running it. If Npcap is installed in administrator-only mode, live capture requires appropriate permissions.

## HTTP capture baseline limitations

- File-based micro-batching, not packet-by-packet broker streaming.
- No Kafka, flow reassembly, aggregation, threat detection, or AI verdicts.
- The newest-file heuristic does not prove a file is closed and leaves the final chunk unsent.
- No authentication, content validation beyond extension, upload limits, quotas, or production durability guarantees.
- Acknowledgements confirm reception only. The sender removes a source file only when the response reports success and names that file; ambiguous retries can still produce filename conflicts.
- Single synchronous sender; latency, throughput, scalability and packet loss are not benchmarked.
- Intended for local development; do not expose the receiver as a production service.

## HTTP capture baseline next steps

Introduce durable transport and idempotent delivery, replace the file-closure heuristic, implement flow-aware aggregation, and measure backlog, latency and resource use before adding analysis workers.

## Research review — November 26, 2026

The [working paper](docs/paper/PAPER-DRAFT.md) frames this as a bounded transaction-evidence reliability case study. The [targeted literature review](docs/paper/LITERATURE-REVIEW.md) covers seven research works and records access limitations; novelty and supervisor agreement remain pending. The [claim boundary](docs/paper/CIC-CLAIM-BOUNDARY.json) explicitly withholds CIC accuracy claims. These are review drafts, not an accepted or submitted paper.

Latest verification: **51 tests passed** on November 26, 2026. Historical capture and benchmark experiments were not rerun for this publication update. Raw captures, private databases, detailed telemetry, personal chat records and bulk datasets remain local.
