# Run the current research prototype

For the HTTP/Kafka replay load comparison, resource measurements, cold startup and result-publication fault recovery, see [transport benchmark](TRANSPORT-BENCHMARK.md). Run `& 'E:\Ot IoT Security Project\.venv\Scripts\python.exe' benchmark_transports.py run` to reproduce the frozen 30-run plan with existing dependencies; all output stays in a fresh E: runtime folder.

For the frozen transaction-level comparison with Suricata 8.0.8, including rules, verified address convention, exact runtime/setup commands, coverage differences, and measured results, see [Suricata baseline](SURICATA-BASELINE.md). The native offline runtime is already extracted on E:; run `& 'E:\Ot IoT Security Project\.venv\Scripts\python.exe' suricata_baseline.py run` to reproduce using the unchanged saved captures and frozen inputs.

Active folder: `E:\Ot IoT Security Project\repository`.

Kafka integration is available. For a complete broker-to-detector-to-database-to-API check, run:

```powershell
& '..\.venv\Scripts\python.exe' verify_kafka.py
```

See [Kafka instructions](KAFKA.md) for component-by-component commands and fresh installation. Streaming dependencies are installed on this laptop; new environments need requirements-streaming.txt.

Open PowerShell in this folder. The launcher prefers a repository-local virtual environment, then the pre-existing parent environment. Nothing installs automatically.

```powershell
.\Start-Lab.ps1 -Mode demo
.\Start-Lab.ps1 -Mode tests
.\Start-Lab.ps1 -Mode verify
```

- demo: 14 actual loopback Modbus TCP transactions; saves request/response evidence and policy results.
- tests: protocol, storage, and streaming message tests (50 tests as of November 23, 2026).
- verify: full demo followed by real HTTP ingestion, duplicate/conflict checks, and API restart/persistence verification. Uses an isolated runtime database.

If PowerShell blocks scripts, invoke Python directly instead of changing global execution policy:

```powershell
& '..\.venv\Scripts\python.exe' -m otlab.demo
& '..\.venv\Scripts\python.exe' verify_api.py
```

## Local API

```powershell
.\Start-Lab.ps1 -Mode api
```

Open `http://127.0.0.1:8001/docs`. Endpoints: GET /health, POST /events, GET /findings, GET /summary, GET /dashboard/findings. The read-only page is at `http://127.0.0.1:8001/dashboard`; see [dashboard setup](DASHBOARD.md). Ctrl+C stops the service. The standalone API starts with an empty database unless evidence has been ingested into it. The verification script uses a separate temporary-run database; its results do not automatically populate the standalone service.

Evidence ingestion recomputes decisions from request bytes and the configured policy. It does not accept caller-provided verdicts. Event IDs make retries idempotent; reusing an ID with changed evidence or changed policy returns 409. Missing response evidence is not treated as a successful write. Evidence provenance is supplied by the client, not independently certified by this local API.

SQLite findings are under runtime/findings.sqlite3 by default. Run folders, logs, captures, and databases remain local and ignored by Git. This API has no authentication; bind only to loopback. It accepts bounded single-transaction hex evidence, not PCAP files. The older main:app receiver is a separate baseline and still returns NOT_ANALYZED.

## Live packet capture (verified with elevated user run)

Npcap on this machine requires administrator privileges. An elevated user run succeeded and its capture was verified. No Npcap configuration was changed. From an elevated PowerShell, the loopback-only check is:

```powershell
& '..\.venv\Scripts\python.exe' -m otlab.demo --capture-tool 'E:\Wireshark\dumpcap.exe' --output runtime/capture-validation
```

This starts a six-second capture filtered to the demo's random loopback port. Captured packet timestamps span only the active traffic interval, which can be much shorter than six seconds. Then verify the saved capture (administrator access is not needed for this step):

```powershell
& '..\.venv\Scripts\python.exe' verify_capture.py
```

The verifier reconstructs directional TCP streams using tshark and compares source addresses and request/response bytes with the application evidence. It supports multiple transactions per connection, correlating by transaction ID and unit within each TCP stream. Repeated keys are conservatively reported as ambiguous. The earlier verified run contained 180 packets and all 14 expected transactions. This is a bounded capture verifier, not a general PCAP ingestion worker.

## Still to build

General PCAP ingestion/live capture streaming; public-dataset selection; AI explanations; dashboard; resource/load experiments; final IEEE report. Kafka transport and the bounded captured-demo adapter are implemented. Docker and WSL2 are not installed by these scripts.

## Persistent TCP connection check

From the E: repository, run:

```powershell
& 'E:\Ot IoT Security Project\.venv\Scripts\python.exe' -m otlab.persistent_demo
& 'E:\Ot IoT Security Project\.venv\Scripts\python.exe' -m unittest discover -s tests -v
```

Each demo mode sends speeds **50 -> 101 -> 60 on one TCP connection** from the permitted source. Only 101 should raise an `out_of_range` policy alert. Sequential mode waits for each response; pipelined mode sends all requests together. All three acknowledgements must match their transaction IDs and write values, and final speed must be 60.

Evidence is written to `runtime/persistent-demo/verification.json`; a verified snapshot is in [persistent-connection.json](evidence/persistent-connection.json). This is application evidence from real loopback TCP, without an independent packet capture. The simulator deliberately accepts 101 so the detector can observe the violation.

## Capture persistent connections for professor review

For the frozen edge-case evaluation, run `& 'E:\Ot IoT Security Project\.venv\Scripts\python.exe' evaluate_capture_coverage.py` from the repository. This generates a synthetic PCAP and processes it with real tshark using the same reconstruction and observation functions as the capture verifier. Frozen expectations are in `docs/evidence/coverage-expected.json`; measured output is in `runtime/coverage-evaluation/results.json` with a review snapshot in `docs/evidence/coverage-results.json`. The runner checks the expectation SHA-256 before execution. Coverage includes terminal partial and unsupported messages; repeated identical writes retain distinct stream/occurrence identities. Missing or ambiguous responses have outcome `unknown`, independently of the attempted-write policy verdict.

Run from the repository (use an Administrator PowerShell only if Npcap denies capture):

```powershell
Set-Location 'E:\Ot IoT Security Project\repository'
& 'E:\Ot IoT Security Project\.venv\Scripts\python.exe' -m otlab.persistent_demo --capture-tool 'E:\Wireshark\dumpcap.exe' --output 'E:\Ot IoT Security Project\repository\runtime\persistent-capture'
& 'E:\Ot IoT Security Project\.venv\Scripts\python.exe' verify_capture.py --folder runtime/persistent-capture/sequential
& 'E:\Ot IoT Security Project\.venv\Scripts\python.exe' verify_capture.py --folder runtime/persistent-capture/pipelined
```

The demo starts a bounded five-second capture for each mode on the loopback adapter, filtered to its server port. PCAPNGs, capture logs, application evidence, and independently authored `expected-labels.json` stay under the output folder. Tshark reconstructs both byte directions and the detector evaluates each captured request. Labels are compared only afterward; application findings are a separate consistency check.

The verifier writes `capture-verification.json` even when responses are missing or ambiguous, and exits nonzero on failed verification. It reports candidate responses, invalid replies, orphan replies, missing expected requests, and malformed/truncated stream tails. Missing responses do not erase attempted-write violations. Reused transaction/unit keys are ambiguous even if responses appear in order; timing-based key reuse is not supported. Labels with null expectations in the legacy demo are excluded from scoring. Raw capture remains ignored in `runtime/`; review snapshots are in [persistent-capture](evidence/persistent-capture/).
