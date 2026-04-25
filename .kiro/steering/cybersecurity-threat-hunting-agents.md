# Cybersecurity Threat Hunting Agents — Project Steering

## Project Overview

This project is an autonomous Security Operations Center (SOC) platform built with specialized AI agents. The system continuously monitors logs and network traffic, detects threats using behavioral and signature-based analysis, and executes automated response actions — all without requiring constant human intervention.

## Architecture & Agent Roles

The system is composed of the following agents and components:

- **Threat_Hunter** — Orchestrating agent. Coordinates all sub-agents, manages the threat hunting lifecycle, exposes the management API, and owns audit logging.
- **Log_Ingestion_Agent** — Continuously collects and normalizes logs from syslog, Windows Event Log, cloud audit logs, and application logs into a common schema.
- **Network_Monitor_Agent** — Captures and analyzes NetFlow/IPFIX data and packet metadata. Detects anomalies, port scans, and IOC matches in real time.
- **Threat_Detection_Engine** — Applies Sigma/YARA-L detection rules, maintains per-entity behavioral baselines, correlates alerts into incidents, and assigns CVSS-based severity.
- **Response_Agent** — Executes playbook-driven response actions (IP blocking, host isolation), records all actions to an immutable audit log, and supports human-approval mode.

## Key Domain Concepts

- **Alert** — A structured record produced when a potential threat is identified. Always includes: timestamp, affected entity, matched rule/anomaly, severity (Critical/High/Medium/Low), evidence, and playbook reference.
- **Incident** — A confirmed or high-confidence threat event. Lifecycle: `Open → Investigating → Contained → Closed`. Requires closure reason and analyst ID to close.
- **IOC** — Indicator of Compromise (IP, hash, domain). Sourced from STIX/TAXII feeds, deduplicated, and expired by TTL.
- **Playbook** — Ordered set of response actions triggered by a specific threat type. Can require human approval before execution.
- **Baseline** — Statistical model of normal behavior per host/user/network segment. Used for anomaly detection.
- **Quarantine_Zone** — Isolated network segment for compromised hosts to prevent lateral movement.

## Coding & Implementation Standards

### General
- All agents must be independently deployable and communicate via well-defined interfaces (message queues or async events).
- Every agent must emit heartbeat signals every 15 seconds. The Threat_Hunter monitors these and auto-restarts failed agents.
- All inter-agent communication must be idempotent where possible to handle retries safely.

### Timing SLAs (must be enforced in implementation)
| Operation | SLA |
|---|---|
| New log source activation | ≤ 60s |
| Log ingestion lag (normal ops) | ≤ 30s |
| Network flow classification | ≤ 5s per flow |
| Sensor failure detection | ≤ 30s after last heartbeat |
| IOC availability after ingestion | ≤ 60s |
| Detection rule propagation | ≤ 30s after rule commit |
| Playbook execution (Critical/High) | ≤ 60s after incident creation |
| IP block push to firewall | ≤ 30s |
| Host isolation | ≤ 60s |

### Alert & Incident Rules
- Alerts must always carry severity: `Critical | High | Medium | Low`
- Multiple low-severity alerts from the same source entity within a 10-minute window must be correlated into a single higher-severity incident
- Incidents unassigned for >30 minutes must be auto-escalated
- All alert/incident records must be retained for ≥ 365 days

### Response Agent
- Playbook actions must retry up to 3 times with exponential backoff on failure
- After 3 failed retries, escalate to a human analyst — never silently drop
- When human-approval mode is enabled, pause and send approval request before executing any response action
- Every executed action must be written to the immutable audit log

### Audit Log
- Append-only, tamper-evident using a cryptographic hash chain (each entry links to the previous)
- Every entry must include: entry ID, UTC timestamp, actor (agent or analyst ID), action type, target entity, outcome
- Retain for ≥ 365 days; support JSON and CSV export
- Emit a storage-capacity alert at 90% capacity and pause non-critical logging

### Threat Intelligence
- Poll STIX/TAXII feeds on a configurable interval (minimum every 15 minutes)
- Deduplicate IOCs by type + value before storing
- Respect IOC TTL — remove expired IOCs from the active set immediately
- On feed unavailability, retain the last successfully fetched IOC set and emit an alert

### Error Handling
- Unparseable log messages → dead-letter queue + parsing-failure metric (never dropped silently)
- Malformed detection engine events → discard + increment malformed-event counter + continue
- Failed network sensors → emit sensor-failure alert within 30s
- Sub-agent crash → auto-restart; after 3 failed restarts → critical system alert + on-call notification

## Testing Guidance

- Write property-based tests for all timing SLAs (ingestion lag, flow classification, playbook execution)
- Test alert correlation logic: verify N low-severity alerts within 10 min → 1 higher-severity incident
- Test IOC deduplication: inserting duplicate IOCs must not produce duplicate alerts
- Test audit log hash chain integrity: any tampered entry must be detectable
- Test retry/backoff behavior for Response_Agent playbook failures
- Test agent restart behavior: simulate heartbeat failure and verify auto-restart within 45s

## Spec Reference

#[[file:.kiro/specs/cybersecurity-threat-hunting-agents/requirements.md]]
