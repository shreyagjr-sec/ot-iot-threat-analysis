# Modbus alert explanation experiment

This experiment reads the SQLite findings from a Kafka verification run in read-only mode. It selects the six live simulator violations and builds a factual template from each saved finding. The optional local model receives those facts and writes a short explanation. The detector's verdict remains the input to both approaches.

The model runs through llama.cpp on the laptop CPU. The runner starts a temporary loopback server, records the model text and elapsed time for each case, and shuts down the server. The comparison saves raw model text for review before any dashboard integration.

For a template-only run:

```powershell
python explain_alerts.py 'E:\Ot IoT Security Project\repository\runtime\kafka-check-92e2a4edf618\findings.sqlite3' --output template.json
```

For the model comparison, put the Windows x64 CPU build of llama.cpp b8177 (including its DLLs) and `qwen2.5-0.5b-instruct-q4_k_m.gguf` under a `runtime` folder next to the scripts:

```powershell
python run_comparison.py 'E:\Ot IoT Security Project\repository\runtime\kafka-check-92e2a4edf618\findings.sqlite3'
```

Review each generated explanation against its saved evidence. Check whether it preserves the source and all applicable policy reasons, reproduces register numbers and values accurately, and avoids unsupported claims about physical effects or intent. Report factual errors separately from missing facts. These six authored cases support a pilot comparison.

- [llama.cpp release b8177](https://github.com/ggml-org/llama.cpp/releases/tag/b8177)
- [Qwen GGUF model](https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF)
