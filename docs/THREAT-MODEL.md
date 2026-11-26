# Threat model: unauthorized Modbus writes and setpoint manipulation

This laboratory studies **unauthorized Modbus register writes and setpoint manipulation**. It passively flags violations of an authored policy. It does not block commands or establish whether a physical process was damaged.

## System and attacker

Two Python roles run on one laptop: an operator client sends requests and a controller simulator stores settings. The conveyor is an illustration, not a real motor or validated factory process. Actual communication uses loopback Modbus TCP.

The attacker can issue supported write requests from an unapproved source address, or request prohibited values/registers from an approved address. The experiment does not demonstrate compromising a real operator workstation, stealing identity, or intercepting an industrial network.

The policy in [conveyor-policy.json](../config/conveyor-policy.json) permits source `127.0.0.2`, unit 1, register 0 values 0–1 and register 1 values 0–100. Register 0 illustrates a run setting; register 1 illustrates speed. These numbers are laboratory choices, not manufacturer safety specifications.

## Decisions and exclusions

| Observation | Current interpretation |
| --- | --- |
| Supported write from an unapproved source | Source-policy violation |
| Supported write outside a configured value range | Setpoint/value-policy violation |
| Supported write to a register absent from the writable map | Register-policy violation |
| Write within the configured static policy | Allowed by these rules; physical safety is not established |
| Read supported by the decoder | Not a write; excluded from write-policy accuracy |
| Unit outside the configured unit | Unassessed |
| Unsupported or incomplete message | Explicit coverage outcome; not silently a benign transaction |
| Missing or unmatched reply | Response uncertainty remains separate from attempted-write classification |

The normal write-policy path handles FC06 and FC16 register writes. FC05 coil writes are outside that path. Decoder/framing support and policy scope are separate questions.

## Trust boundaries

1. A source IP is evidence of an observed address, not authenticated identity. An attacker using an allowed address can evade a source-only restriction.
2. A controller acknowledgement is a protocol response, not proof of motor movement, source authorization or physical safety.
3. Ingestion clients supply evidence bytes and provenance labels. The API is not an independent provenance-certification service.
4. Kafka retries may repeat output records. Database uniqueness does not automatically protect downstream side effects.
5. Dashboard explanations describe stored decisions; they do not change them or control equipment.

This work does not establish DDoS, man-in-the-middle, generalized replay or process-state attack detection. It also does not cover compromised controller logic, authenticated industrial protocols or production deployment.

## Evidence and public data

See the [controlled Suricata comparison](SURICATA-BASELINE.md) for the small authored evaluation. Equivalent rules agreed on 22 comparable writes; this does not establish superiority.

CIC Modbus 2023 uses a different process domain. Its attack labels cannot supply missing source authorization or engineering limits. Our conveyor policy is not CIC ground truth. The [CIC assessment](CIC-MODBUS-ASSESSMENT.md) documents the unresolved alignment and label limitations.
