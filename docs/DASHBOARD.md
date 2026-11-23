# Local saved-findings dashboard

The dashboard reads the same SQLite findings used by the analysis API. Both HTTP ingestion and the Kafka worker can populate that database. The page does not ingest PCAPs, run an LLM, check Kafka health, or send commands to the controller.

## Start it on this laptop

Open PowerShell in the E: repository:

```powershell
Set-Location 'E:\Ot IoT Security Project\repository'
& '..\.venv\Scripts\python.exe' -m uvicorn otlab.api:create_app --factory --host 127.0.0.1 --port 8001
```

Open `http://127.0.0.1:8001/dashboard`. Stop the server with Ctrl+C. Keep this unauthenticated research service bound to loopback.

An empty page means no records have been saved to the selected database. Starting the API does not generate traffic. `verify_api.py` and `verify_kafka.py` use isolated run databases, so their findings do not automatically appear in the default `runtime/findings.sqlite3` database.

To view an existing verification run, stop the API, select that run's actual database file, and restart it. For example, replace `YOUR-RUN` below with the real run folder:

```powershell
$env:OTLAB_DB = 'E:\Ot IoT Security Project\repository\runtime\YOUR-RUN\findings.sqlite3'
& '..\.venv\Scripts\python.exe' -m uvicorn otlab.api:create_app --factory --host 127.0.0.1 --port 8001
```

Confirm the database file exists before starting; an incorrect path can create an empty database. OTLAB_DB remains set in that PowerShell session. After stopping the server, `Remove-Item Env:OTLAB_DB` restores the default selection for the next start. Do not point this research app at an unrelated database.

## What the page means

- Summary cards count the entire selected database, including findings outside the displayed page.
- The page shows the latest 100 findings. The verdict filter applies only to those records.
- Refresh is manual. Summary and findings are separate reads, so concurrent ingestion can temporarily make their counts differ.
- Explanations are deterministic templates derived from persisted fields. They do not change policy decisions or infer attacker intent.
- `not_observed` means no reply evidence was supplied. `acknowledged` describes a protocol reply, not verified physical movement.
- Details expose the original bytes, evidence-kind label and policy hash for review. Evidence-kind labels are supplied by the ingestion client and are not independent provenance certification.

Source-IP checks do not authenticate senders. An allowed write meets configured static rules; it may still be dangerous in a particular process state.

## Added interfaces and verification

`GET /summary` returns total counts grouped by verdict, response outcome and evidence kind. `GET /dashboard/findings?limit=100` adds display explanations to returned rows. Limits are 1–1000. Existing `GET /findings` output is unchanged. The dashboard itself makes only read requests; existing POST ingestion remains available through the API.

On November 23, 2026 all 50 tests passed. New tests exercise real loopback HTTP, duplicate ingestion, missing-response preservation, request bounds, content-security headers and asset delivery. A browser check covered empty and populated states plus verdict filtering. Event data are inserted as text nodes; script execution from findings is not intended. These checks do not constitute a comprehensive web security audit.

Summary generation currently reads all saved JSON records. This is adequate for the bounded lab and has not been benchmarked at production scale. The dashboard adds no new dependencies. Detailed runtime databases and preview fixtures stay local on E:.
