# Design Document: Cybersecurity Threat Hunting Agents

## Overview

The Cybersecurity Threat Hunting Agents system is an autonomous SOC platform composed of five specialized agents that work together to continuously ingest security telemetry, detect threats, and execute automated responses. The design prioritizes low-latency event processing, fault isolation between agents, tamper-evident audit trails, and deterministic SLA enforcement.

The system is built around an event-driven, message-queue architecture. Each agent is independently deployable and communicates exclusively through well-defined async message channels. The `Threat_Hunter` acts as the orchestrator — it does not process raw events itself but coordinates agent lifecycle, manages the IOC store, owns the audit log, and exposes the management API.

### Design Goals

- **MTTD ≤ 30s** for log-based threats; **≤ 5s** for network flow threats
- **MTTR ≤ 60s** for Critical/High incidents (automated playbook execution)
- **Zero silent failures** — every error path emits a metric or alert
- **Tamper-evident audit trail** for all agent decisions and response actions
- **Independent fault domains** — one agent failure must not cascade to others

---

## Architecture

The system follows an event-driven pipeline architecture with a central message broker. Each agent subscribes to and publishes on named topics/queues. The `Threat_Hunter` is the only agent with direct write access to the audit log and the IOC store.

```mermaid
graph TD
    subgraph Ingestion
        LIA[Log_Ingestion_Agent]
        NMA[Network_Monitor_Agent]
    end

    subgraph Detection
        TDE[Threat_Detection_Engine]
    end

    subgraph Response
        RA[Response_Agent]
    end

    subgraph Orchestration
        TH[Threat_Hunter]
        IOC_STORE[(IOC Store)]
        AUDIT_LOG[(Audit Log)]
        INCIDENT_DB[(Incident / Alert DB)]
    end

    subgraph External
        SYSLOG[Syslog / WEL / Cloud Logs]
        NET_TAP[Network Taps / NetFlow]
        TAXII[STIX/TAXII Feeds]
        FIREWALL[Firewall / NAC]
        ANALYST[Analyst API / UI]
    end

    SYSLOG --> LIA
    NET_TAP --> NMA
    TAXII --> TH

    LIA -->|normalized.logs| MQ[(Message Broker)]
    NMA -->|network.flows| MQ
    TH -->|ioc.updates| MQ

    MQ -->|normalized.logs| TDE
    MQ -->|network.flows| TDE
    MQ -->|ioc.updates| TDE

    TDE -->|alerts| MQ
    MQ -->|alerts| TH
    MQ -->|alerts| RA

    RA -->|response.actions| FIREWALL
    RA -->|action.outcomes| MQ
    MQ -->|action.outcomes| TH

    TH --> AUDIT_LOG
    TH --> INCIDENT_DB
    TH --> IOC_STORE
    TH <--> ANALYST

    LIA -->|heartbeat| TH
    NMA -->|heartbeat| TH
    TDE -->|heartbeat| TH
    RA -->|heartbeat| TH
```

### Message Topics

| Topic | Producer | Consumer(s) | Description |
|---|---|---|---|
| `normalized.logs` | Log_Ingestion_Agent | Threat_Detection_Engine | Normalized log events |
| `network.flows` | Network_Monitor_Agent | Threat_Detection_Engine | Classified network flows |
| `ioc.updates` | Threat_Hunter | Threat_Detection_Engine, Network_Monitor_Agent | IOC add/remove events |
| `alerts` | Threat_Detection_Engine, Network_Monitor_Agent | Threat_Hunter, Response_Agent | Alert records |
| `incidents` | Threat_Hunter | Response_Agent | Incident creation/update events |
| `action.outcomes` | Response_Agent | Threat_Hunter | Playbook action results |
| `heartbeats` | All agents | Threat_Hunter | 15s liveness signals |
| `dead.letter` | Log_Ingestion_Agent | Monitoring / Storage | Unparseable raw logs |

### Deployment Model

Each agent runs as an independent process (container). They share no in-process state. The message broker (e.g., Apache Kafka or RabbitMQ) is the only shared infrastructure component besides the databases owned by `Threat_Hunter`. Agents are horizontally scalable except `Threat_Hunter`, which runs as a single leader with a hot standby.

---

## Components and Interfaces

### Threat_Hunter (Orchestrator)

Responsibilities: IOC feed polling, IOC store management, alert/incident lifecycle, audit log writes, agent health monitoring, management API.

```
Interface: ManagementAPI
  GET  /api/v1/alerts?severity=&from=&to=&entity=&status=
  GET  /api/v1/incidents?severity=&from=&to=&entity=&status=
  GET  /api/v1/incidents/{id}
  POST /api/v1/incidents/{id}/transition  { status, analyst_id, reason? }
  GET  /api/v1/health
  GET  /api/v1/audit?from=&to=&format=json|csv

Interface: IOCStore
  upsert(ioc: IOC) → void          # deduplicates by type+value
  remove(ioc_id: string) → void
  list(filters) → IOC[]
  expire_ttl() → void              # called on schedule

Interface: AuditLog
  append(entry: AuditEntry) → void  # computes and stores hash chain link
  verify_chain(from, to) → bool
  export(from, to, format) → bytes
```

### Log_Ingestion_Agent

Responsibilities: poll/receive logs from configured sources, normalize to common schema, publish to `normalized.logs`, route failures to `dead.letter`.

```
Interface: SourceConfig
  add_source(config: LogSourceConfig) → void   # activates within 60s
  remove_source(source_id: string) → void
  list_sources() → LogSourceConfig[]

Interface: NormalizationPipeline
  normalize(raw: RawLog) → NormalizedLog | ParseError
```

### Network_Monitor_Agent

Responsibilities: receive NetFlow/IPFIX from sensors, classify flows, detect port scans and volume anomalies, correlate against IOC feed, publish alerts and flows.

```
Interface: FlowClassifier
  classify(flow: NetworkFlow) → ClassifiedFlow   # must complete within 5s

Interface: AnomalyDetector
  check_volume(host: string, flow: NetworkFlow) → Alert | null
  check_port_scan(src_ip: string, window: FlowWindow) → Alert | null
  check_ioc_match(flow: NetworkFlow, iocs: IOC[]) → Alert | null
```

### Threat_Detection_Engine

Responsibilities: evaluate normalized logs and flows against Sigma/YARA-L rules, maintain per-entity baselines, correlate low-severity alerts into incidents, assign CVSS severity.

```
Interface: RuleEngine
  load_rule(rule: DetectionRule) → void    # propagates within 30s
  evaluate(event: NormalizedEvent) → Alert[]

Interface: BaselineManager
  update(entity: string, event: NormalizedEvent) → void
  check_deviation(entity: string, event: NormalizedEvent) → DeviationResult

Interface: AlertCorrelator
  ingest(alert: Alert) → Incident | null   # correlates within 10-min window
```

### Response_Agent

Responsibilities: receive incidents, look up and execute playbooks, push firewall rules, isolate hosts, record outcomes, support human-approval mode.

```
Interface: PlaybookExecutor
  execute(incident: Incident, playbook: Playbook) → ExecutionResult
  # retries up to 3x with exponential backoff on failure

Interface: FirewallAdapter
  block_ip(ip: string, enforcement_points: string[]) → ActionResult  # ≤30s
  unblock_ip(ip: string, enforcement_points: string[]) → ActionResult

Interface: IsolationAdapter
  isolate_host(host_id: string) → ActionResult   # ≤60s
  restore_host(host_id: string) → ActionResult

Interface: ApprovalGateway
  request_approval(incident: Incident, action: PlaybookAction) → ApprovalToken
  poll_approval(token: ApprovalToken) → ApprovalStatus
```

---

## Data Models

### NormalizedLog

```typescript
interface NormalizedLog {
  log_id: string;           // UUID
  source_id: string;        // configured source identifier
  source_type: "syslog" | "windows_event" | "cloud_audit" | "application";
  timestamp: string;        // ISO 8601 UTC
  host: string;
  user?: string;
  event_type: string;       // normalized event category
  raw_message: string;
  fields: Record<string, unknown>;  // source-specific parsed fields
  ingested_at: string;      // ISO 8601 UTC — used to measure ingestion lag
}
```

### NetworkFlow

```typescript
interface NetworkFlow {
  flow_id: string;
  sensor_id: string;
  protocol: "TCP" | "UDP" | "ICMP" | string;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  bytes: number;
  packets: number;
  start_time: string;       // ISO 8601 UTC
  end_time: string;         // ISO 8601 UTC
  classified_at?: string;   // set by Network_Monitor_Agent after classification
}
```

### Alert

```typescript
interface Alert {
  alert_id: string;         // UUID
  timestamp: string;        // ISO 8601 UTC
  source_agent: string;     // agent that generated the alert
  affected_entity: string;  // host, IP, user, etc.
  rule_id?: string;         // matched Sigma/YARA-L rule ID, if applicable
  anomaly_description?: string;
  severity: "Critical" | "High" | "Medium" | "Low";
  evidence: Evidence[];
  playbook_ref?: string;    // reference to recommended playbook
  status: "Open" | "Correlated" | "Closed";
}

interface Evidence {
  type: "log" | "flow" | "ioc_match" | "baseline_deviation";
  ref_id: string;           // ID of the source log/flow/IOC
  description: string;
}
```

### Incident

```typescript
interface Incident {
  incident_id: string;      // UUID
  created_at: string;       // ISO 8601 UTC
  updated_at: string;
  status: "Open" | "Investigating" | "Contained" | "Closed";
  severity: "Critical" | "High" | "Medium" | "Low";
  source_alerts: string[];  // alert_ids that contributed
  affected_entity: string;
  assigned_analyst?: string;
  playbook_ref: string;
  actions_taken: ActionRecord[];
  closure_reason?: string;  // required when status = Closed
  closed_by?: string;       // analyst_id, required when status = Closed
}
```

### IOC

```typescript
interface IOC {
  ioc_id: string;           // UUID
  type: "ip" | "domain" | "hash" | "url";
  value: string;
  source_feed: string;
  ingested_at: string;      // ISO 8601 UTC
  expires_at?: string;      // ISO 8601 UTC — null means no expiry
  confidence: number;       // 0–100
  tags: string[];
}
```

### AuditEntry

```typescript
interface AuditEntry {
  entry_id: string;         // UUID, monotonically ordered
  sequence: number;         // monotonically increasing integer
  timestamp: string;        // ISO 8601 UTC
  actor: string;            // agent ID or analyst ID
  action_type: string;      // e.g., "ALERT_CREATED", "INCIDENT_TRANSITIONED", "IP_BLOCKED"
  target_entity: string;
  outcome: "SUCCESS" | "FAILURE" | "PENDING";
  details: Record<string, unknown>;
  prev_hash: string;        // SHA-256 of previous entry's canonical JSON
  entry_hash: string;       // SHA-256 of this entry's canonical JSON (excluding entry_hash field)
}
```

### DetectionRule

```typescript
interface DetectionRule {
  rule_id: string;
  format: "sigma" | "yara-l";
  name: string;
  description: string;
  severity: "Critical" | "High" | "Medium" | "Low";
  cvss_score: number;
  playbook_ref: string;
  rule_body: string;        // raw Sigma YAML or YARA-L text
  version: number;
  updated_at: string;       // ISO 8601 UTC
}
```

### Heartbeat

```typescript
interface Heartbeat {
  agent_id: string;
  agent_type: "Log_Ingestion_Agent" | "Network_Monitor_Agent" | "Threat_Detection_Engine" | "Response_Agent";
  timestamp: string;        // ISO 8601 UTC
  status: "healthy" | "degraded";
  metrics: Record<string, number>;  // e.g., events_processed, queue_depth
}
```

---

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system — essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*


### Property 1: Log source activation SLA

*For any* valid log source configuration added to the Log_Ingestion_Agent, the first normalized log event from that source must be available within 60 seconds of the `add_source()` call.

**Validates: Requirements 1.2**

---

### Property 2: Log normalization completeness

*For any* raw log message from any configured source type (syslog, Windows Event Log, cloud audit, application), the normalization pipeline must produce a valid `NormalizedLog` with all required fields (`log_id`, `source_id`, `source_type`, `timestamp`, `host`, `event_type`, `raw_message`, `ingested_at`) populated and non-null.

**Validates: Requirements 1.3**

---

### Property 3: Source failure isolation

*For any* set of N ≥ 2 configured log sources, when exactly one source becomes unavailable, the remaining N-1 sources must continue producing normalized log events without interruption, and exactly one source-unavailability alert must be emitted for the failed source.

**Validates: Requirements 1.4**

---

### Property 4: Log ingestion lag SLA

*For any* valid log event under normal operating conditions, the difference between the log's generation timestamp and its `ingested_at` timestamp must be ≤ 30 seconds.

**Validates: Requirements 1.5**

---

### Property 5: Unparseable log dead-lettering

*For any* log message that fails normalization, the raw message must appear in the dead-letter queue and the `parsing_failure` counter must increment by exactly 1. No unparseable log may be silently dropped.

**Validates: Requirements 1.6**

---

### Property 6: Volume anomaly alert generation

*For any* host with an established baseline and any observed traffic volume exceeding 300% of that baseline, an anomaly alert must be generated. The alert severity must be monotonically non-decreasing as the deviation magnitude increases.

**Validates: Requirements 2.2**

---

### Property 7: Port scan detection threshold

*For any* source IP, when the number of distinct destination ports contacted within any 60-second sliding window exceeds 15, exactly one port-scan alert must be generated. For any source IP contacting ≤ 15 distinct ports in any 60-second window, no port-scan alert must be generated.

**Validates: Requirements 2.3**

---

### Property 8: Network flow classification SLA

*For any* valid network flow, the time between the flow's `end_time` and its `classified_at` timestamp must be ≤ 5 seconds.

**Validates: Requirements 2.4**

---

### Property 9: Sensor failure detection SLA

*For any* network sensor that stops sending heartbeats, a sensor-failure alert must be emitted within 30 seconds of the last received heartbeat from that sensor.

**Validates: Requirements 2.5**

---

### Property 10: IOC match alert generation

*For any* network flow containing a source or destination IP, domain, or hash that matches an active IOC in the current feed, exactly one alert must be generated for that match. For flows with no IOC match, no IOC-match alert must be generated.

**Validates: Requirements 2.6**

---

### Property 11: Detection rule evaluation coverage

*For any* normalized event and any set of loaded detection rules, every rule in the set must be evaluated against the event. No rule may be silently skipped.

**Validates: Requirements 3.1**

---

### Property 12: Baseline deviation alert generation

*For any* entity with an established baseline and any observed behavior that deviates beyond the configured threshold, an anomaly alert must be generated. For observations within the threshold, no anomaly alert must be generated.

**Validates: Requirements 3.2**

---

### Property 13: Alert correlation into incidents

*For any* sequence of N ≥ 2 low-severity alerts sharing the same source entity where all alerts fall within a 10-minute window, the correlator must produce exactly one higher-severity incident (not N separate incidents). The resulting incident's severity must be higher than the individual alert severities.

**Validates: Requirements 3.3**

---

### Property 14: Alert severity validity and CVSS alignment

*For any* alert produced by the Threat_Detection_Engine, the severity field must be one of `{Critical, High, Medium, Low}` and must match the severity band derived from the triggering rule's CVSS score.

**Validates: Requirements 3.4**

---

### Property 15: Detection rule propagation SLA

*For any* detection rule that is added or updated, all new events arriving after the rule commit must be evaluated against the updated rule within 30 seconds of the commit timestamp.

**Validates: Requirements 3.5**

---

### Property 16: Alert structural completeness

*For any* alert produced by the Threat_Detection_Engine, all required fields must be present and non-null: `alert_id`, `timestamp`, `affected_entity`, at least one of `rule_id` or `anomaly_description`, `severity`, at least one `evidence` entry, and `playbook_ref`.

**Validates: Requirements 3.6**

---

### Property 17: Malformed event resilience

*For any* sequence of events containing malformed or unparseable entries interleaved with valid events, the `malformed_event_counter` must increment by exactly 1 for each malformed event, and all subsequent valid events must still be processed and produce correct alert outputs.

**Validates: Requirements 3.7**

---

### Property 18: Playbook execution SLA for Critical/High incidents

*For any* incident with severity `Critical` or `High`, the time between the incident's `created_at` timestamp and the start of playbook execution must be ≤ 60 seconds.

**Validates: Requirements 4.1**

---

### Property 19: IP block push SLA

*For any* playbook action specifying an IP block, the deny rule must be pushed to all configured firewall and network enforcement points within 30 seconds of action initiation.

**Validates: Requirements 4.2**

---

### Property 20: Host isolation SLA

*For any* playbook action specifying host isolation, the host must be moved to the Quarantine_Zone and all active sessions terminated within 60 seconds of action initiation.

**Validates: Requirements 4.3**

---

### Property 21: Audit log completeness and structural integrity

*For any* auditable event (alert creation, incident state transition, playbook action execution, agent decision), an audit log entry must exist with all required fields present and non-null: `entry_id`, `timestamp` (UTC), `actor`, `action_type`, `target_entity`, `outcome`. No auditable event may be silently omitted from the log.

**Validates: Requirements 4.4, 8.1, 8.3**

---

### Property 22: Playbook retry and escalation behavior

*For any* playbook action that fails on every attempt, exactly 3 retry attempts must occur with exponential backoff delays between them, followed by exactly one analyst escalation notification. No failing action may be silently dropped after retries are exhausted.

**Validates: Requirements 4.5**

---

### Property 23: Human-approval gate enforcement

*For any* playbook with human-approval mode enabled, no response action may be executed before an approval token is received from the configured analyst channel. The execution must remain paused indefinitely until approval or explicit rejection is received.

**Validates: Requirements 4.6**

---

### Property 24: Incident record updated after action completion

*For any* completed response action, the associated incident's `actions_taken` list must contain an entry for that action with its outcome, and the incident's containment status must reflect the current state.

**Validates: Requirements 4.7**

---

### Property 25: IOC polling interval enforcement

*For any* configured STIX/TAXII feed, the polling interval must be ≤ 15 minutes. Any attempt to configure an interval exceeding 15 minutes must be rejected or automatically clamped to 15 minutes.

**Validates: Requirements 5.1**

---

### Property 26: IOC propagation SLA

*For any* newly ingested IOC, the time between its `ingested_at` timestamp and its availability in the Threat_Detection_Engine's active IOC set must be ≤ 60 seconds.

**Validates: Requirements 5.2**

---

### Property 27: IOC deduplication

*For any* set of IOCs containing entries with duplicate `(type, value)` pairs, after ingestion the IOC store must contain exactly one entry per unique `(type, value)` pair. Inserting a duplicate must not create a second entry or generate redundant alerts.

**Validates: Requirements 5.3**

---

### Property 28: IOC TTL expiry

*For any* IOC with an `expires_at` timestamp in the past, it must not appear in the active IOC set, and no alert must be generated for a network flow or log event that matches only that expired IOC.

**Validates: Requirements 5.4**

---

### Property 29: Feed unavailability resilience

*For any* STIX/TAXII feed that becomes unreachable, the active IOC set must remain identical to the last successfully fetched set (no IOCs removed, no new IOCs added), and exactly one feed-unavailability alert must be emitted.

**Validates: Requirements 5.5**

---

### Property 30: Alert/Incident query filter correctness

*For any* combination of query filter parameters (severity, time range, affected entity, status), the management API must return exactly the set of records satisfying all specified filters — no records that fail any filter criterion, and no records that satisfy all criteria omitted.

**Validates: Requirements 6.1**

---

### Property 31: Incident creation invariants

*For any* set of incidents created by the system, all `incident_id` values must be globally unique, and every newly created incident must have an initial status of `"Open"`.

**Validates: Requirements 6.2**

---

### Property 32: Incident state machine validity

*For any* incident, only the valid transitions (`Open → Investigating`, `Investigating → Contained`, `Contained → Closed`) must succeed. Any attempt to perform an invalid transition (e.g., `Open → Closed`, `Contained → Open`) must be rejected and the incident status must remain unchanged.

**Validates: Requirements 6.3**

---

### Property 33: Incident closure validation

*For any* incident close request that is missing either `closure_reason` or `analyst_id`, the request must be rejected and the incident status must remain unchanged.

**Validates: Requirements 6.4**

---

### Property 34: Unassigned incident escalation

*For any* incident in `"Open"` status with no assigned analyst, an escalation notification must be sent to the configured escalation channel within 30 minutes of the incident's `created_at` timestamp.

**Validates: Requirements 6.6**

---

### Property 35: Heartbeat monitoring frequency

*For any* registered sub-agent, the Threat_Hunter must evaluate that agent's heartbeat status at intervals of ≤ 15 seconds. No agent's heartbeat must go unevaluated for more than 15 seconds.

**Validates: Requirements 7.1**

---

### Property 36: Agent restart SLA

*For any* sub-agent that stops emitting heartbeats, a restart attempt must be initiated within 45 seconds of the last received heartbeat from that agent.

**Validates: Requirements 7.2**

---

### Property 37: Agent failure escalation after exhausted restarts

*For any* sub-agent that fails 3 consecutive restart attempts, exactly one critical system alert must be emitted and exactly one on-call engineer notification must be triggered. No further silent retry attempts may occur.

**Validates: Requirements 7.3**

---

### Property 38: Health dashboard completeness

*For any* system state, the `/api/v1/health` response must include `status`, `last_heartbeat`, and `active_alerts` for every registered sub-agent. No registered agent may be absent from the response.

**Validates: Requirements 7.4**

---

### Property 39: Agent fault isolation

*For any* sub-agent failure, all remaining healthy agents must continue producing their expected outputs (normalized logs, classified flows, alerts, playbook actions) without interruption or degradation.

**Validates: Requirements 7.5**

---

### Property 40: Audit log hash chain integrity

*For any* sequence of audit log entries, `verify_chain()` must return `true`. For any sequence where any single entry's content is modified (including any field), `verify_chain()` must return `false`, detecting the tamper at or before the modified entry.

**Validates: Requirements 8.2**

---

## Error Handling

### Log Ingestion Errors

| Error | Handling |
|---|---|
| Log source unreachable | Emit `source-unavailability` alert; continue ingesting from other sources; retry connection with exponential backoff |
| Log parse/normalization failure | Route raw log to `dead.letter` queue; increment `parsing_failure` metric; do not forward to detection engine |
| Message broker unavailable | Buffer locally up to configured limit; emit broker-unavailability alert; retry with backoff |

### Network Monitoring Errors

| Error | Handling |
|---|---|
| Sensor stops reporting | Emit `sensor-failure` alert within 30s of last heartbeat |
| Flow classification timeout (>5s) | Emit `classification-timeout` metric; log flow ID; continue processing subsequent flows |
| IOC feed unavailable | Retain last known IOC set; emit `feed-unavailability` alert |

### Threat Detection Errors

| Error | Handling |
|---|---|
| Malformed/unparseable event | Discard event; increment `malformed_event_counter`; continue processing |
| Rule engine crash | Restart rule engine subprocess; emit `rule-engine-failure` alert; buffer incoming events |
| Baseline computation error | Log error with entity ID; skip anomaly check for that entity; emit `baseline-error` metric |

### Response Agent Errors

| Error | Handling |
|---|---|
| Playbook action failure | Retry up to 3 times with exponential backoff (1s, 2s, 4s base delays) |
| All retries exhausted | Escalate to human analyst via configured channel; record escalation in audit log |
| Firewall push timeout | Treat as failure; enter retry cycle; emit `firewall-push-timeout` metric |
| Host isolation failure | Treat as failure; enter retry cycle; emit `isolation-failure` metric |
| Approval request timeout | Remain paused; re-send approval request at configured interval; never auto-approve |

### Audit Log Errors

| Error | Handling |
|---|---|
| Storage at 90% capacity | Emit `storage-capacity` alert; pause non-critical log writes; continue writing critical entries (response actions, incident transitions) |
| Hash chain verification failure | Emit `audit-integrity-violation` critical alert; halt further writes; notify on-call |

### Agent Health Errors

| Error | Handling |
|---|---|
| Sub-agent heartbeat missed (>45s) | Initiate automatic restart |
| Sub-agent fails 3 restarts | Emit critical system alert; notify on-call engineer; mark agent as `failed` in health dashboard |
| Threat_Hunter itself fails | Hot standby takes over; alert on-call |

---

## Testing Strategy

### Approach

The system uses a dual testing approach: **property-based tests** for universal behavioral invariants and timing SLAs, and **unit/integration tests** for specific examples, error conditions, and infrastructure wiring.

### Property-Based Testing

**Library**: [Hypothesis](https://hypothesis.readthedocs.io/) (Python) or [fast-check](https://fast-check.io/) (TypeScript/JavaScript), depending on implementation language.

**Configuration**: Each property test must run a minimum of **100 iterations** with varied generated inputs.

**Tag format**: Each property test must include a comment:
```
# Feature: cybersecurity-threat-hunting-agents, Property {N}: {property_text}
```

All 40 correctness properties defined above must be implemented as property-based tests. Key areas:

- **Timing SLAs** (Properties 1, 4, 8, 9, 15, 18, 19, 20, 25, 26, 35, 36): Generate random events/configs and measure latency against SLA bounds. Use mocked clocks and async simulators to avoid real-time waits.
- **Structural completeness** (Properties 2, 16, 21, 38): Generate random triggering inputs and assert all required fields are present in outputs.
- **Deduplication and idempotence** (Properties 27, 31): Generate random datasets with duplicates and verify uniqueness invariants.
- **Hash chain integrity** (Property 40): Generate random entry sequences, verify chain validity, then mutate random entries and verify detection.
- **State machine validity** (Properties 32, 33): Generate random transition sequences and verify only valid paths succeed.
- **Fault isolation** (Properties 3, 39): Generate random multi-agent configurations, simulate failures, verify other agents continue.
- **Threshold detection** (Properties 6, 7, 12, 13): Generate inputs at, above, and below thresholds and verify correct alert/no-alert behavior.

### Unit and Integration Tests

- **Source configuration**: Verify each log source type (syslog, WEL, cloud, app) can be configured and produces events (smoke tests for 1.1, 2.1)
- **Retention policy**: Verify storage backend retention is configured to ≥ 365 days (smoke tests for 6.5, 8.4)
- **Audit log export**: Verify JSON and CSV export produce valid, parseable output with correct fields (example test for 8.4)
- **Storage capacity alert**: Simulate 90% capacity and verify alert emission and write pause (example test for 8.5)
- **Human-approval flow**: End-to-end test of approval request → analyst response → execution resume (example test for 4.6)
- **STIX/TAXII parsing**: Verify correct parsing of STIX 2.x bundle format with representative feed samples

### Performance and Load Testing

- Sustained log ingestion at 10,000 events/second — verify ≤30s lag SLA holds
- Sustained network flow processing at 100,000 flows/minute — verify ≤5s classification SLA holds
- Concurrent incident creation — verify unique ID generation under contention
- Audit log write throughput — verify hash chain computation does not become a bottleneck

### Security Testing

- Verify audit log hash chain detects single-bit mutations in any field of any entry
- Verify dead-letter queue does not expose raw log content to unauthorized consumers
- Verify Quarantine_Zone network isolation prevents lateral movement (integration test with network simulation)
