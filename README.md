# Keeping Modbus/TCP Write Evidence Intact from Capture to Database

Graduate independent study project, Wright State University, 2026.

This project builds a small monitoring pipeline for Modbus/TCP, a protocol used to control industrial equipment. It records every write command from network capture to a database, checks each write against a simple policy, and tests where that record stops matching what the device actually did.

## Requirements

- Windows 10 or 11
- Python 3.13
- For the full experiments only: Wireshark (with Npcap), Java 17 or newer, and the ICS-Flow dataset

## Quick start

Run these in PowerShell.

1. Get the code and install the Python packages:

   ```powershell
   git clone https://github.com/shreyagjr-sec/Independent-study.git
   cd Independent-study
   py -3.13 -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```

2. Run the tests:

   ```powershell
   .\.venv\Scripts\python.exe -B -m unittest discover -s tests
   ```

   You should see `Ran 70 tests ... OK`. Without Wireshark, two tests are skipped.

3. Send test traffic through the pipeline:

   ```powershell
   .\.venv\Scripts\python.exe -B verify_api.py
   ```

   You will see something like: C:\Users\you\ot-iot-threat-analysis\runtime\api-check-64d6ab090109

4. Copy this command and replace `64d6ab090109` with the identifier after `api-check-` in the folder path printed in step 3:

   ```powershell
   $env:OTLAB_DB = (Resolve-Path 'runtime\api-check-64d6ab090109\findings.sqlite3').Path
   ```

5. Start the dashboard. Run it in the same PowerShell window as step 4, and leave the window open while you use the dashboard:

   ```powershell
   .\.venv\Scripts\python.exe -m uvicorn otlab.api:create_app --factory --host 127.0.0.1 --port 8001
   ```

6. Open http://127.0.0.1:8001/dashboard in your browser. When you are done, press Ctrl+C in the PowerShell window to stop the dashboard.

## Full experiments

Do these after the quick start. You do not need to repeat the quick start: the project folder and `.venv` you made there are used again.


### Part A: install the tools (once)

1. **Wireshark.** Download it from https://www.wireshark.org/download.html and run the installer. When it asks about Npcap, keep it ticked so it is installed too. To check, open a new PowerShell window and run:

   ```powershell
   & 'C:\Program Files\Wireshark\tshark.exe' --version
   ```

   You should see a line starting with `TShark (Wireshark)`. If you installed Wireshark somewhere else, see the note at the end of this section.

2. **Java** (only for the Kafka experiment). Install Java 17 or newer, for example from https://adoptium.net/. To check, open a new PowerShell window and run:

   ```powershell
   java -version
   ```

   It should show version 17 or higher.

3. **ICS-Flow dataset** (only for the ICS-Flow experiment). Sign in to Kaggle (free account) and download the dataset from https://www.kaggle.com/datasets/alirezadehlaghi/icssim (about 2 GB). In the project folder, make the folders `runtime\ics-flow\inputs` if they are not there yet:

   ```powershell
   New-Item -ItemType Directory -Force runtime\ics-flow\inputs
   ```

   Then unzip the download into `runtime\ics-flow\inputs`. The file that matters is `traffic.pcap` (about 1.9 GB); it must sit directly in that folder.

4. **Suricata.** In the project folder, run:

   ```powershell
   .\Setup-SuricataBaseline.ps1
   ```

   It downloads and unpacks Suricata for you. It ends with `Offline runtime ready`.

### Part B: run the experiments

Run them from the project folder, one at a time, in this order.

1. **Lab captures** (needs Wireshark):

   ```powershell
   .\.venv\Scripts\python.exe evaluate_capture_coverage.py
   ```

   It worked if the output shows `"passed": true`. Results: `runtime\coverage-evaluation\results.json`.

2. **Kafka delivery** (needs Java). First download Kafka:

   ```powershell
   .\.venv\Scripts\python.exe setup_kafka.py
   ```

   It ends with `Kafka 4.1.2 ready`. Then run the check:

   ```powershell
   .\.venv\Scripts\python.exe verify_kafka.py
   ```

   It worked if the last line starts with `Evidence folder:` (if something fails, it stops with an error instead). Results: the `runtime\kafka-check-...` folder named on that line.

3. **ICS-Flow dataset** (needs Wireshark, Suricata and the dataset):

   ```powershell
   .\.venv\Scripts\python.exe -B evaluate_icsflow.py all
   ```

   This takes a while because the file is large. It worked if it shows 734 writes and ends with `Full results:`. Results: the `runtime\ics-flow\run-...` folder named on that line.

4. **Device test** (needs Wireshark and Suricata, about 10 minutes):

   ```powershell
   .\.venv\Scripts\python.exe -B matrix_test.py run
   ```

   It worked if it ends by printing a summary table. Results: a new `runtime\matrix-...` folder.

The first small Suricata comparison from the report is not in this list, because it uses capture files that only exist on the original lab computer. Its results are saved in `docs/evidence/suricata-baseline` (see Saved results below). Suricata is still tested in steps 3 and 4.

Everything these steps create goes into the `runtime` folder, which is not uploaded to GitHub.

If Wireshark is not in `C:\Program Files\Wireshark`, tell the scripts where it is before running them, for example `$env:TSHARK = 'D:\Wireshark\tshark.exe'` and `$env:DUMPCAP = 'D:\Wireshark\dumpcap.exe'`.

## Saved results

The results from the report are saved in `docs/evidence`, so you can check them without installing Wireshark, Suricata or Kafka. Start with the first two.

| Folder or file | What it shows | Open first |
|---|---|---|
| `ics-flow` | The public ICS-Flow dataset: all 734 writes found, which ones the policy flagged, and the Suricata consistency check | `results.json` |
| `matrix` | The device test: 91 cases on 3 devices, and which policy-breaking writes changed the device with no alert | `matrix.csv` (opens in Excel) |
| `suricata-baseline` | The first, small comparison with Suricata on lab traffic | `results.json` |
| `kafka` | Kafka delivering findings into the database, including after a restart | `verification.json` |
| `persistent-api`, `persistent-capture` | Several writes on one connection are each kept as a separate record | `summary.json`, `sequential.json` |
| `coverage-expected.json`, `coverage-results.json` | The capture coverage test: expected outcomes written in advance, then the actual results | both files |

If you run the experiments on your own PC, your results are saved in the `runtime` folder of your copy: `runtime\coverage-evaluation` (lab captures), `runtime\kafka-check-...` (Kafka), `runtime\ics-flow\run-...` (ICS-Flow) and `runtime\matrix-...` (device test). Each command also prints the exact folder when it finishes.

## What is in each folder

- `otlab` – the pipeline: Modbus decoding, policy check, database, HTTP API, Kafka worker and dashboard
- `tests` – automated tests
- `config` – policy files and Suricata rules
- `docs/evidence` – saved results of the experiments
- Top-level `.py` files – the scripts used in the steps above

## Submission provenance and version

This coursework repository contains a selected submission snapshot of the project developed in [ot-iot-threat-analysis](https://github.com/shreyagjr-sec/ot-iot-threat-analysis), where the earlier development history remains available. Imported from the user-supplied ZIP on December 10, 2026.

The IEEE report should cite this repository and the full code commit SHA used for assessment. No report document was included in this archive. Upload validation checks Python syntax and file integrity; saved experiments and historical test results were not rerun for this upload.
