# Six-alert pilot, November 4, 2026

Qwen2.5 0.5B Instruct (Q4_K_M) ran on CPU through llama.cpp b8177. The experiment used the six live simulator violations saved by Kafka verification run 92e2a4edf618. Both methods used the same saved evidence. Generation used temperature zero and a 160-token limit.

The template preserved the supplied facts in all six cases. The model reversed the main policy conclusion in three cases. It treated one unapproved source as approved and described two out-of-range requests as within range. This is enough to keep the template as the display candidate for this prototype.

| Case | Model review |
|---|---|
| Unapproved source | Claimed the source was approved and inferred approval from acknowledgement. |
| Register 1 at 101 | Claimed the request was within the 0–100 range and omitted the requested value. |
| Register 0 at 2 | Correctly described the violation but omitted the source and exact bounds. |
| Unapproved source and register 1 at 200 | Preserved both reasons but attributed the acknowledgement to the source. |
| Function 16, register 1 at 200 | Claimed the request was within range and omitted the register and value. |
| Prohibited register 2 | Preserved the prohibited register and server exception, but asserted a causal link beyond the recorded evidence. |

Local model requests took 338–718 ms each, including HTTP overhead. The template took less than 1 ms per alert. Model startup is excluded. Review was manual and the six authored cases do not estimate general performance. Raw outputs and timings are in comparison.json.

The initial experiment ran from the Codex workspace against the E: database in read-only mode. The scripts and saved comparison are now retained in this E: repository. The pilot remains separate from the analysis API; model weights and executable runtime files are excluded from Git.
