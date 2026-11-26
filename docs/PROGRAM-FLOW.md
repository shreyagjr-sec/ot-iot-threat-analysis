# How the programs work together

Start with two roles, both implemented in Python on the laptop.

- **Operator client:** code in [demo.py](../otlab/demo.py) or [persistent_demo.py](../otlab/persistent_demo.py) sends a request.
- **Controller server:** [simulator.py](../otlab/simulator.py) receives it, stores supported settings and returns a protocol reply.

The demo orchestrates these roles. There is no physical conveyor attached.

## One example before security analysis

The client requests “write 50 to register 1.” Register 1 is the lab's illustrated speed setting. The server stores the value and returns a Modbus reply. That proves a software exchange, not physical belt movement. The persistent demo sends 50, 101 and 60 on one TCP connection, either sequentially or pipelined.

## Recording and checking the exchange

When capture is enabled, the demo launches installed `dumpcap.exe`, a Wireshark capture tool. It records a copy of the packets into PCAPNG. Traffic is not forwarded through the Wireshark graphical application.

[verify_capture.py](../verify_capture.py) invokes tshark, another Wireshark tool, to obtain directional TCP stream bytes. Python reconstructs bounded transactions, correlates responses conservatively, and checks expected observations. Missing replies and reused identifiers are not guessed into successful responses.

```mermaid
flowchart TD
    A[Python operator client] -->|Modbus request over loopback TCP| B[Python controller server]
    B -->|Modbus reply| A
    A -. packet copy .-> C[dumpcap recording]
    B -. packet copy .-> C
    C --> D[Saved PCAPNG]
    D --> E[tshark and verify_capture.py]
    E --> F[Reconstructed transaction evidence]
```

The captured path is a bounded saved-capture verifier, not a general continuous factory-monitoring service.

## Ingestion, decisions and display

```mermaid
flowchart TD
    A[Application-recorded demo evidence] --> K[Kafka evidence topic]
    B[Capture-reconstructed evidence] -->|Adapter in integration verification| K
    K --> W[streaming.py worker]
    H[HTTP POST events] --> S[Shared ingestion and Store]
    W --> S
    S --> P[protocol.py decoder and policy.py evaluator]
    P --> DB[SQLite findings]
    DB --> API[api.py retrieval]
    API --> UI[Read-only dashboard]
    W --> R[Kafka result topic]
```

These are verified component/integration paths, not a claim that one permanent service currently streams every newly captured packet into the dashboard.

- [protocol.py](../otlab/protocol.py) interprets supported request bytes.
- [policy.py](../otlab/policy.py) checks source, writable register and value.
- [storage.py](../otlab/storage.py) persists findings and handles repeated/conflicting identities.
- [streaming.py](../otlab/streaming.py) consumes evidence, saves findings, publishes results and commits input offsets.
- [api.py](../otlab/api.py) offers ingestion/retrieval and serves the dashboard.
- [presentation.py](../otlab/presentation.py) creates deterministic explanations for display.

Kafka queues evidence and enables measured replay/recovery behavior. HTTP is the simpler alternative used in the paired benchmark. Kafka is not required to make the policy decision, and the measured configuration did not improve latency.

The dashboard reads a selected SQLite database. Starting the API does not create demo traffic or automatically import every prior run's database. See [dashboard instructions](DASHBOARD.md) and [local run guide](RUN-LOCALLY.md).

The separate [small-model explanation pilot](../alert-explanation-pilot/RESULTS.md) is not part of the verdict path. The active dashboard uses templates.
