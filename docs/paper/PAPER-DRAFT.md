# Evaluating Transaction Evidence Reliability in a Modbus Security Monitoring Pipeline

Shrey — author list and affiliation to be confirmed with the supervisor

Working review draft • November 24, 2026 • Not submitted • Novelty and final scope require supervisor review

## Abstract

Security alerts depend on more than a detector's classification rule: capture reconstruction and downstream delivery determine which observations are available and whether results repeat. We evaluate a laptop-hosted Modbus/TCP monitoring prototype that preserves request identity, policy reasons and response uncertainty through captured-traffic reconstruction and HTTP or Kafka ingestion. In a controlled comparison, a custom policy path and Suricata 8.0.8 agree on all 22 comparable authored writes, including nine prohibited transactions. Across 26 reference observations, the custom accounting retains an incomplete tail for which Suricata emits no request-bearing observation; this difference is outside binary policy scoring. Thirty short replay trials save all 3,000 submissions. A controlled worker failure produces two identical Kafka result records but one unique SQLite finding. A separate CIC Modbus 2023 feasibility audit fails its predefined log-alignment gate, so public-data attack accuracy is withheld. These bounded results demonstrate an evaluation artifact that separates observation support, policy classification and processing multiplicity. They do not establish a new detector, production performance, physical process safety or superiority to Suricata.

Keywords: industrial control systems, Modbus TCP, evidence accounting, reproducibility, delivery recovery

## I Introduction

A passive industrial monitor receives an imperfect record of requests and replies. A missing response, truncated request or repeated transport record has a different interpretation from a permitted command. Counting emitted alerts without preserving these distinctions can also confuse multiple rule hits with multiple attacks. We study these issues in a bounded Modbus/TCP pipeline whose threat scope is unauthorized register writes and setpoint values that violate an explicit static policy.

Prior work establishes both Modbus-specific detection and concerns about industrial IDS evaluation [1–4]. We therefore make no claim that policy checking or evaluation rigor is new. The question addressed here is operational and narrower: how reliably does one reproducible pipeline preserve transaction identity, policy findings and response uncertainty through reconstruction and at-least-once processing?

The proposed contribution is a transaction-accounting contract instantiated in an executable prototype and assessed against an established parser/rule engine. The contract separates reference observations from comparable writes, response outcomes from policy verdicts, and database uniqueness from transport-result multiplicity. A public-data feasibility audit tests the boundary of supportable claims. Priority and sufficient novelty remain questions for supervisor review and additional related-work assessment.

## II Related Work

Goldenberg and Wool model Modbus communication using per-channel finite automata [1]. Lemay and Fernandez provide labeled Modbus captures generated in a SCADA sandbox [2]. Lamberts et al. examine industrial IDS evaluation practice and comparability [3], while Wolsing et al. investigate training and configuration challenges affecting deployment [4]. These studies establish that protocol modeling, labeled data and careful evaluation are existing research areas.

Rangelov and Miltchev provide a reproducible pure-Python substation cyber range [5]. Consequently, our use of Python and laptop execution is an implementation choice rather than a standalone novelty claim. Kafka's log-processing architecture is established [6], and Suricata already supports Modbus constraints on functions, units and data access [7]. Our candidate distinction is an auditable case study connecting transaction accounting with processing recovery. Relative to the detection model in [1], we examine the evidence and delivery path around a static policy. Relative to the evaluation study in [3], we instantiate the accounting rules in a bounded executable comparison. The Python cyber range in [5] rules out simulator portability as our sole contribution. These are proposed scope distinctions, not evidence that the cited systems lack equivalent capabilities. CIC documentation and its associated study provide the public-data context [8,9]; the present paper does not evaluate their defense algorithm.

## III Scope and Accounting Contract

The lab models an operator client and a controller storing conveyor settings. The adversary can issue supported Modbus writes from an unapproved source address or request disallowed register values. The policy permits source 127.0.0.2, unit 1, register 0 values 0–1 and register 1 values 0–100; other write registers are prohibited. These are authored laboratory constraints, not manufacturer engineering specifications. The model excludes compromised-process logic, authenticated identity, timing-dependent process hazards and physical actuation.

An observation occurrence is distinct from its Modbus transaction ID. For capture analysis, reference identities retain capture, TCP stream, direction and byte position where available. Repeated identical writes remain distinct occurrences. Requests and replies are correlated conservatively; reused keys can produce ambiguity rather than a forced assignment. A prohibited request remains a policy violation even when its reply is missing or is a server exception. An acknowledgement does not establish that equipment moved.

Four outcomes must remain separate: a complete request within policy scope; a visible request outside supported scope; incomplete or malformed evidence; and an ambiguous association. Absence of an engine observation is a coverage issue and becomes a policy false negative only when an independently labeled, eligible prohibited request is actually missed. Unsupported observations do not become true negatives.

## IV Implementation and Method

Python programs generate actual loopback Modbus/TCP exchanges. Dumpcap records bounded captures, and tshark reconstructs directional bytes for analysis. Supported request evidence reaches a shared decoder, policy evaluator and SQLite store through either FastAPI ingestion or a Kafka worker. Stored records include original request/response bytes, response classification, policy reasons, event identity and policy hash. A local read-only dashboard displays saved decisions using deterministic templates; it neither blocks requests nor verifies broker health.

The capture path remains a bounded saved-capture verifier, not an arbitrary continuous PCAP ingestion service. The simulator stores settings without validated mechanical dynamics. Application-instrumented events and independently captured evidence are identified separately. Caller-supplied provenance labels are not cryptographic evidence certification.

The baseline uses Suricata 8.0.8 against the same saved captures with equivalent source, unit, register and value rules. Separate address calibration is excluded from final metrics. Wire register addresses 0 and 1 map to Suricata rule addresses 1 and 2. Request-bearing observations, observer-only records and policy-rule alerts are counted separately. The comparison disables checksum enforcement for the loopback/offload setting and therefore does not evaluate checksum validation. Configurations, expected outcomes and capture hashes were frozen before final engine execution; documented path preflight corrections are retained.

The reference suite contains a legacy 14-transaction capture, sequential and pipelined three-write captures, and six synthetic edge observations. Expected outcomes are authored independently of detector output, although the scenario design remains small and researcher-controlled. The edge suite includes identical writes, unsupported/incomplete evidence and a mismatched reply. Coverage totals include the incomplete observation, while binary classification excludes unsupported cases.

For delivery measurements, both paths use the same policy, decoder, storage behavior and ordered replay templates. Each of three offered loads, 10, 50 and 200 events/s, has five paired repetitions per transport. Each trial submits 100 measured events plus an excluded warm-up. Transport order alternates across pairs; load levels increase in a fixed order. The 21 replay templates generate 3,000 submissions, not 3,000 independent attack scenarios.

Primary latency runs from same-host scheduler submission to successful SQLite commit. It includes queueing, serialization, validation and storage, but excludes live traffic generation, capture, reconstruction, startup and later result publication. The HTTP path permits overlapping service work, while the Kafka worker processes one message and waits for result acknowledgement and input commit. This compares deployed implementations rather than isolating broker overhead. CPU and memory sampling is instrumented and host-specific; detailed resource results remain secondary artifacts.

A separate fault test injects a worker exception after Kafka acknowledges result publication and before the input offset commits. Restarting with the same group and database tests replay behavior. It is not a power-loss, host-reboot or broker-failure test. Persistent deduplication of result identity is required before downstream side effects; a single local database transaction does not atomically cover Kafka and SQLite [10].

## V Controlled Results

Table I separates observation accounting from common-scope classification. The incomplete tail explains the single difference in request-bearing coverage. Four observations are excluded from binary comparison: a read, an unconfigured unit, an unsupported function and the incomplete request.

Table I Controlled capture comparison

| Measure | Custom path | Suricata |
|---|---:|---:|
| Reference observations accounted for | 26 | 25 request-bearing |
| Comparable writes assessed | 22 | 22 |
| Prohibited transactions flagged | 9 | 9 |
| False positives in comparable writes | 0 | 0 |
| False negatives in comparable writes | 0 | 0 |

Both engines agree on common-scope decisions and reason sets. Suricata emits ten policy-rule records for nine prohibited transactions because one transaction violates two rules. Its response-only orphan observation is not another request. These differences demonstrate why raw alert counts are not an attack denominator. The results do not show superior detection by the custom path. Retaining an incomplete observation is an accounting behavior, not successful attack classification.

Table II reports pooled event latency across the five repetitions in each cell. All 3,000 measured submissions were saved, all 15 paired databases matched, and no duplicate database findings or failed deliveries occurred in the fault-free trials. The reported success concerns software-visible commits and subsequent database inspection, not power-loss durability.

Table II Submission to SQLite commit latency in milliseconds

| Offered load per second | HTTP median / p95 | Kafka median / p95 |
|---|---:|---:|
| 10 | 59.20 / 98.11 | 62.36 / 122.05 |
| 50 | 15.92 / 109.84 | 897.84 / 2292.02 |
| 200 | 295.94 / 2091.12 | 2769.57 / 5070.01 |

Higher-load Kafka trials accumulate substantial backlog in this implementation. The result does not establish that Kafka is intrinsically slower than HTTP under equivalent tuning. The lower HTTP median at 50/s than at 10/s appears in all five repetitions, but the raw measurements do not establish its physical cause. The load order, host scheduling and uncontrolled machine state limit causal interpretation. Short bursts followed by drain do not measure sustained system capacity.

In the controlled recovery test, replay preserves one unique database finding while emitting two identical Kafka result records. Thus database deduplication and downstream result deduplication are distinct requirements. This observation supports the need to state the exact commit boundary and result identity when reporting reliable delivery; it does not establish end-to-end exactly-once processing.

## VI Bounded Public Data Assessment

CIC Modbus 2023 captures a simulated electrical substation, a different process domain from the authored conveyor [8,9]. We inspected two bounded candidates without running either detector. The external candidate contains 538,875 packets and 65,632 complete neutral request envelopes, dominated by 65,556 FC05 coil writes outside our current register-write scope. Its inspected logs have only Timestamp and Attack fields, preventing the planned target/transaction-based association.

The alternative SCADA candidate contains 1,087,381 packets and 102,153 complete envelopes, including 136 FC06 and no FC16 envelopes. Its logs contain target and transaction fields, but include repeated matching fields and completion records that are not all valid on-wire identifiers. The first 20 overlap-selected calibration records produce zero unique matches at offsets 0, +10,800 and −10,800 seconds under the unchanged 500 ms tolerance. These are unresolved calibration records, not detector misses.

Inspection also exposed a tshark field-format error: boolean SYN flags were printed as True, while the inspection code expected 1. After correction, the SCADA missing-SYN count changes from 102,225 to zero; all other observation fields remain unchanged. The original inspection is retained, the correction has a regression test, and corrected inspection is identified by hash. This fixes connection-context accounting but does not resolve log alignment.

The available evidence does not establish source authorization or engineering-safe register limits for CIC. We therefore withhold CIC attack precision/recall and policy accuracy, and do not transfer conveyor constraints to substation traffic. Counts above are bounded neutral framing observations, not semantically validated eligible engine transactions. No CIC common-cohort comparison has been completed. This finding applies to our selected files and protocol, not the usability of the entire dataset.

## VII Limitations and Reproducibility

The controlled policy comparison has only nine prohibited writes and 13 permitted writes, with hand-authored expectations. Repeated replay submissions do not enlarge that independent scenario set. The prototype is a single Windows host using loopback traffic, a single-node Kafka broker and SQLite. Controller acknowledgement, source-IP membership and static range checks establish neither authenticated identity nor physical safety. No live production network or hardware PLC was evaluated.

The paper does not resolve which packet-reconstruction behavior is universally preferable; it requires explicit support and exclusion accounting. Dataset-label uncertainty remains a limitation rather than a new detector result. The latency benchmark has transport-specific processing choices, nonrandomized load order and only five repetitions per cell. Pooled event quantiles are descriptive, not confidence intervals over independent industrial deployments. The SYN correction is disclosed separately from frozen earlier experiments.

Source, configurations, expected outcomes and summarized experiment evidence are in the project repository. Captures, detailed telemetry and runtime databases remain local; this restricts independent reproduction from the public checkout alone. Before submission, a safe regenerable fixture package and reproduction instructions must be verified. The latest software test count is maintained separately in the validation record; passing software tests does not establish research novelty or general detection accuracy.

## VIII Conclusion

The prototype illustrates a practical distinction between preserving an observation, classifying an eligible write and delivering a unique downstream result. Equivalent controlled rules agree on all comparable writes, while incomplete evidence and recovery replay expose accounting differences hidden by aggregate alert counts. Public-data claims remain bounded by unresolved labels and policy provenance. The work currently supports a reproducible engineering case study; broader effectiveness, priority of the contribution and conference suitability require further review.

## References

[1] N. Goldenberg and A. Wool, Accurate modeling of Modbus/TCP for intrusion detection in SCADA systems, International Journal of Critical Infrastructure Protection, vol. 6, no. 2, pp. 63–75, 2013, doi: 10.1016/j.ijcip.2013.05.001.

[2] A. Lemay and J. M. Fernandez, Providing SCADA Network Data Sets for Intrusion Detection Research, in CSET, 2016. https://www.usenix.org/conference/cset16/workshop-program/presentation/lemay

[3] O. Lamberts et al., SoK Evaluations in Industrial Intrusion Detection Research, Journal of Systems Research, 2023, doi: 10.5070/SR33162445.

[4] K. Wolsing et al., Deployment Challenges of Industrial Intrusion Detection Systems, CyberICPS, 2024. Preprint: https://arxiv.org/abs/2403.01809

[5] D. Rangelov and R. Miltchev, A Reproducible Pure-Python Cyber Range for Generating Labelled Modbus/TCP Datasets and Benchmarking Machine-Learning Intrusion Detection in Electrical Substations, Journal of Cybersecurity and Privacy, vol. 6, no. 6, art. 185, 2026, doi: 10.3390/jcp6060185.

[6] J. Kreps, N. Narkhede, and J. Rao, Kafka a Distributed Messaging System for Log Processing, NetDB, 2011. https://cwiki.apache.org/confluence/spaces/KAFKA/pages/27822226/Kafka%2Bpapers%2Band%2Bpresentations

[7] Open Information Security Foundation, Suricata 8.0.8 Modbus Keyword documentation, accessed Nov. 24, 2026. https://docs.suricata.io/en/suricata-8.0.8/rules/modbus-keyword.html

[8] Canadian Institute for Cybersecurity, CIC Modbus Dataset 2023, accessed Nov. 24, 2026. https://www.unb.ca/cic/datasets/modbus-2023.html

[9] K. Boakye-Boateng, A. A. Ghorbani, and A. H. Lashkari, Securing Substations with Trust, Risk Posture and Multi-Agent Systems A Comprehensive Approach, in PST, 2023. https://www.computer.org/csdl/proceedings-article/pst/2023/10320154/1Sjek6SezlK

[10] Apache Software Foundation, Apache Kafka 4.1 Design, accessed Nov. 24, 2026. https://kafka.apache.org/41/design/design/
