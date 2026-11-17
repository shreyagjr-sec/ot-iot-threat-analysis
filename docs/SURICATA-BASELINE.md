# Suricata baseline — professor review, 2026-11-05

Both detectors agreed on all **22 comparable write transactions** in the four saved final captures: **9 true positives, 13 true negatives, zero false positives, zero false negatives**, with matching violation reasons. The custom processor reconstructed 26 observations including an incomplete tail; Suricata exposed 25 request-bearing observations. The one coverage difference is reported, not converted to a benign verdict.

## Runtime and provenance

Suricata was absent from PATH and the checked installation directories. WSL reported not installed; Docker and Podman were unavailable. The suitable runtime is native Windows x64, offline PCAP mode: **Suricata 8.0.8 RELEASE**, extracted under `runtime/tools/suricata/image/PFiles/Suricata/`. No service, WSL distribution, container engine, or new capture driver was installed.

The [official download page](https://suricata.io/download/) supplied [Suricata-8.0.8-1-64bit.msi](https://www.openinfosecfoundation.org/download/windows/Suricata-8.0.8-1-64bit.msi). Its SHA-256 was `7c6b302e51a166c5b87b383ff2550406bc72faba9d690bd3a0532869a95dd084`; Authenticode verified the Open Information Security Foundation Inc. publisher, certificate thumbprint `1CC0A04E667EB4C1C23AABD304F1F7D54A017D38`. MSI `/a` created a file image on E:, rather than installing a service. The executable required the existing `C:\Windows\System32\Npcap` directory in its process-local PATH. The existing wpcap DLL reports 1.10.6. Tshark is **4.6.8**; Python is **3.13.14** from the E: virtual environment. Executable hash and native build information are preserved with the results.

The runtime paths and outputs are explicitly on E:. An initial configuration-only `-T` check failed because the package default classification file pointed to C:. Before any PCAP execution, explicit E: classification/reference paths were added to a hashed execution-options file. The earlier freeze is retained as `freeze-before-path-preflight.json`. The policy rules, YAML, mapping, and expected outcomes did not change. A missing package-default `threshold.config` produces a warning; this experiment loads no threshold suppression. Configuration validation loaded all **12 signatures**, with zero failures/skips. Default rules are excluded with `-S`.

## Frozen mapping and address verification

[Rules](../config/suricata-baseline.rules), [configuration](../config/suricata-baseline.yaml), [mapping](evidence/suricata-baseline/mapping.json), [expected observations](evidence/suricata-baseline/expected.json), and the policy are hashed in [freeze.json](evidence/suricata-baseline/freeze.json). Each PCAP hash is fixed in the expected manifest. The runner rejects changes. The initial freeze preceded calibration and final capture execution; no policy rules were tuned after seeing final results.

The [Suricata 8.0.8 Modbus documentation](https://docs.suricata.io/en/suricata-8.0.8/rules/modbus-keyword.html) specifies one-based rule addresses and recommends unlimited stream depth for persistent connections. This baseline uses unlimited reassembly and Modbus stream depth.

| Policy requirement | Equivalent Suricata condition in common scope |
|---|---|
| Approved source 127.0.0.2 | Source `!127.0.0.2` raises `unapproved_source` |
| Configured unit 1 | Every policy rule uses `unit 1`; other units remain unassessed by our policy |
| FC06/FC16 writes | Separate function constraints for each function |
| Writable zero-based registers 0 and 1 | One-based rule addresses 1 and 2; `address >2` flags forbidden registers |
| Register 0 values 0..1 | `address 1, value >1` |
| Register 1 values 0..100 | `address 2, value >100` |

Values are unsigned 16-bit protocol fields, so negative-value rules are unnecessary. Destination rules are restricted to the loopback PLC, matching the scope of these captures. FC16 checks each configured address's value and any access above the writable range. Source address is a policy signal, not authentication.

Separate calibration was frozen before execution and excluded from final metrics:

| Calibration wire request | Expected and measured policy SID |
|---|---|
| Register 0, value 2 | 9100003, run-value violation at rule address 1 |
| Register 1, value 101 | 9100004, speed violation at rule address 2 |
| Register 1, value 100 | No policy alert |
| Register 2, value 1 | 9100002, forbidden register |

All four calibrated transactions were reconstructed by both detectors and matched. EVE metadata retains **zero-based wire addresses**; that is distinct from the rule keyword's one-based convention. Calibration passed before final execution was allowed.

## Comparison method

Both detectors read each exact saved PCAP path; no traffic rewriting, filtering into detector-specific copies, or new final-case generation occurs. The custom path is the existing tshark TCP reconstruction plus `observe_stream` and the policy evaluator. Suricata reads the same PCAP with native Modbus parsing. Checksum validation is disabled for Suricata because these include Windows loopback/offload evidence; the custom directional-byte path also does not validate packet checksums. This does not compare checksum enforcement.

Policy SIDs 910xxxx are counted separately from observation-only SIDs 919xxxx. Observer rules expose complete parsed FC03/FC06/FC16 and FC22 transactions even when no policy rule fires. Lack of an observer is a coverage gap, not proof of a permitted write. Modbus EVE records with `request` metadata are grouped by native flow ID and internal `tx_id`. They are associated with frozen request observations by client endpoint, wire transaction ID, unit, function, and occurrence order. Reused wire IDs are never used as a deduplication key. This association is bounded to these captures without endpoint reuse inside a capture; it is not a general cross-sensor correlator.

The custom processor's one finding per write and Suricata's possibly several rule hits per transaction are compared at transaction level. Response-only EVE records remain separate and cannot be attached to a request. Missing-request coverage, unmatched records, duplicate SID records, unsupported policy comparisons, classification errors, binary disagreement, and reason disagreement are separate counters in [results.json](evidence/suricata-baseline/results.json).

## Measured final results

Calibration is excluded from this table. Counts include all expected request observations, with the incomplete tail explicitly included in the denominator.

| Saved capture | Expected | Comparable writes | Custom reconstructed | Suricata request observations | Flagged transactions, each detector | Suricata policy records |
|---|---:|---:|---:|---:|---:|---:|
| Legacy, 180 packets | 14 | 12 | 14 | 14 | 6 | 7 |
| Persistent sequential, 25 packets | 3 | 3 | 3 | 3 | 1 | 1 |
| Persistent pipelined, 15 packets | 3 | 3 | 3 | 3 | 1 | 1 |
| Synthetic edge cases, 35 packets | 6 | 4 | 6 | 5 | 1 | 1 |
| **Total** | **26** | **22** | **26** | **25** | **9** | **10** |

- Custom coverage: 26/26; missed 0; duplicate observation identities 0; unassessed 3 (unconfigured unit, unsupported function, incomplete ADU). The read is `not_a_write`, a separate exclusion.
- Suricata request-bearing coverage: 25/26; missed 1, outside common policy scope; comparable writes missed 0; unmatched request transactions 0; duplicate SID records 0.
- Both detectors: 22/22 common-scope writes assessed, TP 9 / TN 13 / FP 0 / FN 0; incorrect reason sets 0; binary disagreements 0; reason disagreements 0. These are small authored-lab results, not general accuracy estimates.
- Suricata emitted 10 policy alert records and 26 observer records, or 36 raw alerts. Of those observers, 25 carry requests and one carries only the orphan response. Counting 36 alerts as 36 attacks or 26 request transactions would be incorrect.
- Both persistent captures retain speed 50 -> 101 -> 60; only 101 is flagged. Both identical-write occurrences in the edge PCAP have distinct Suricata internal transaction IDs 0 and 1. Both detectors flag speed 101 with no reply; our response outcome remains unknown.

## Disagreements, exclusions, and explanation

1. **Incomplete tail: one coverage disagreement.** The custom path retains the 10 captured bytes of transaction 5 as an incomplete, unassessed observation. Suricata emits no request-bearing transaction/observer for that tail; the stream's native flow log reports only the preceding FC22 transaction. It is a coverage gap, not a false negative for a known policy violation. The native parser returns an incomplete-input state when more bytes are required ([8.0.8 parser source](https://github.com/OISF/suricata/blob/suricata-8.0.8/rust/src/modbus/modbus.rs)); interpreting the missing observer as incomplete parsing is consistent with this source and the captured bytes, rather than a native benign verdict.
2. **Two rules for one prohibited transaction: one extra policy record.** The legacy `combined_violation` has an unapproved source and an excessive speed. Suricata emits SIDs 9100001 and 9100004, while our finding contains both reasons in one record. Both flag the same transaction. This explains 10 policy records versus 9 flagged transactions.
3. **Wrong-ID reply: one extra observer record.** The request has wire transaction ID 3; the reply has ID 99. Suricata creates a separate response-only internal transaction and emits SID 9190006 for it during to-server inspection. The EVE `modbus` object contains only `response`, regardless of the top-level direction/payload. The adapter does not trust that direction field as request identity. It leaves this record unmapped to any request. The custom processor also leaves the request without a matched reply. Suricata's keyword inspection can use a response when no request is present ([8.0.8 detection source](https://github.com/OISF/suricata/blob/suricata-8.0.8/rust/src/modbus/detect.rs)), which explains the extra observer without inventing another request or attack.
4. **FC22: different parsing support, unsupported policy comparison.** Our decoder reports unsupported/unassessed. Suricata recognizes Mask Write Register, emits a coverage observer, and records `error_flags: DATA_LENGTH` for the short message. The frozen baseline deliberately has no FC22 policy rules; no policy alert does not mean it is safe. The request metadata is preserved in the report.
5. **Read and unconfigured unit: two more unsupported binary comparisons.** The read is not a write. Unit 2 is outside the configured policy; it is not labeled a permitted or prohibited write. Suricata observes both but its unit-1 policy rules do not fire. These two, FC22, and the incomplete tail account for all four excluded observations.

There are no unexplained binary or reason disagreements in common scope. Acknowledgement correlation and physical actuation are not equivalent outputs of these request-only rules, so they are not scored. In particular, our conservative ambiguous-response state for reused IDs is not compared to Suricata's chronological response matching.

## Reproduce on this E: checkout

The runtime is already prepared; no user installation step remains. If rebuilding the extracted image, run:

```powershell
Set-Location 'E:\Ot IoT Security Project\repository'
.\Setup-SuricataBaseline.ps1
```

That script pins the package version/hash and verifies the publisher, extracts only under E:, and checks `-V`. Windows Installer extraction required approved execution outside the sandbox in this session; its sandbox-only attempt returned 1601. Existing Npcap libraries are reused.

Run the frozen comparison (several native startups can take roughly 40 seconds each on this machine):

```powershell
& 'E:\Ot IoT Security Project\.venv\Scripts\python.exe' suricata_baseline.py run
& 'E:\Ot IoT Security Project\.venv\Scripts\python.exe' -m unittest discover -s tests -v
```

The runner records exact argument arrays, return codes, stdout/stderr, native EVE, build info, and reports under a new `runtime/suricata-comparison-*` directory. Its native invocation is:

```text
suricata.exe -c <E: config YAML> -S <E: rules> -r <unchanged saved capture> -l <E: output> --runmode single -k none --set classification-file=<E: extracted file> --set reference-config-file=<E: extracted file>
```

The verified run is `runtime/suricata-comparison-f02368641d`. Recompute the report from its saved native evidence, without rerunning or changing Suricata rules:

```powershell
& 'E:\Ot IoT Security Project\.venv\Scripts\python.exe' suricata_baseline.py summarize --run-folder runtime/suricata-comparison-f02368641d
```

`prepare` is a one-time freeze step and refuses to overwrite the existing freeze. The recorded final rules remain unchanged; the post-run summary only adds explicit explanations and distinguishes the response-only observer. Native EVE, commands, hashes, validation output, and build information are also copied to [review evidence](evidence/suricata-baseline/). Raw PCAPs and the executable package remain ignored under E: runtime.

## Limits

These saved cases have been used in earlier lab work; this is a fixed-policy baseline, not an unseen holdout. The mapping was authored from the existing policy and documented keyword semantics rather than tuned to final output. There are only 22 scored writes and four excluded observations, with local captures and synthetic edge evidence rather than a licensed public dataset. Calibration uses separate synthetic input and is not counted as final evaluation.

Equivalence is limited to valid complete FC06/FC16 requests for unit 1 at the loopback PLC and representable rule addresses. Wire register 65535 would require one-based 65536, beyond the keyword's u16 range; that address is explicitly not claimed equivalent or tested here. Other functions, malformed requests, retransmission stress, large-scale endpoint reuse, resource/latency/throughput measurements, real PLC effects, and production false-positive rates remain untested. Native anomaly output was empty in this configuration; parser error flags in EVE request metadata are distinct from anomaly event records.
