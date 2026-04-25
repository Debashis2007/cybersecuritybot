# Implementation Plan: Cybersecurity Threat Hunting Agents

## Overview

Implement the autonomous SOC platform in Python using an event-driven, message-queue architecture. The five agents (`Threat_Hunter`, `Log_Ingestion_Agent`, `Network_Monitor_Agent`, `Threat_Detection_Engine`, `Response_Agent`) are independently deployable processes communicating via a message broker (Kafka/RabbitMQ). Property-based tests use [Hypothesis](https://hypothesis.readthedocs.io/). Implementation language: **Python**.

---

## Tasks

- [x] 1. Set up project structure, shared data models, and message broker abstractions
  - Create the top-level package layout: `threat_hunter/`, `log_ingestion/`, `network_monitor/`, `threat_detection/`, `response_agent/`, `shared/`, `tests/`
  - Implement all 8 shared data model dataclasses/Pydantic models in `shared/models.py`: `NormalizedLog`, `NetworkFlow`, `Alert`, `Incident`, `IOC`, `AuditEntry`, `DetectionRule`, `Heartbeat`
  - Implement `shared/broker.py` — thin async publish/subscribe wrapper over the message broker client (topics: `normalized.logs`, `network.flows`, `ioc.updates`, `alerts`, `incidents`, `action.outcomes`, `heartbeats`, `dead.letter`)
  - Implement `shared/clock.py` — injectable clock abstraction (real UTC clock + mockable test clock) for SLA measurement
  - Set up `pyproject.toml` with dependencies: `pydantic`, `hypothesis`, `pytest`, `pytest-asyncio`, `aiokafka` (or `aio-pika`), `httpx`, `fastapi`, `uvicorn`
  - _Requirements: 1.1, 2.1, 3.1, 4.1, 5.1, 6.1, 7.1, 8.1_

- [x] 2. Implement Log_Ingestion_Agent
  - [x] 2.1 Implement source configuration registry (`log_ingestion/source_registry.py`)
    - `add_source(config: LogSourceConfig)` — registers source and starts polling coroutine within 60 s
    - `remove_source(source_id)` and `list_sources()`
    - _Requirements: 1.1, 1.2_

  - [ ]* 2.2 Write property test for log source activation SLA
    - **Property 1: Log source activation SLA**
    - Use mocked clock; generate random `LogSourceConfig` values; assert first normalized log arrives ≤ 60 s after `add_source()`
    - **Validates: Requirements 1.2**

  - [x] 2.3 Implement normalization pipeline (`log_ingestion/normalizer.py`)
    - `normalize(raw: RawLog) -> NormalizedLog | ParseError` for all four source types (syslog, Windows Event Log, cloud audit, application)
    - On `ParseError`: publish raw bytes to `dead.letter` topic and increment `parsing_failure` counter
    - _Requirements: 1.3, 1.6_

  - [ ]* 2.4 Write property test for log normalization completeness
    - **Property 2: Log normalization completeness**
    - Generate random raw log strings for each source type; assert all required fields are non-null in output
    - **Validates: Requirements 1.3**

  - [ ]* 2.5 Write property test for unparseable log dead-lettering
    - **Property 5: Unparseable log dead-lettering**
    - Generate random malformed log bytes; assert each appears in dead-letter queue and `parsing_failure` increments by exactly 1
    - **Validates: Requirements 1.6**

  - [x] 2.6 Implement ingestion loop with lag measurement (`log_ingestion/agent.py`)
    - Async polling loop per source; stamps `ingested_at` immediately on receipt; publishes `NormalizedLog` to `normalized.logs`
    - Emits `source-unavailability` alert and continues on source failure
    - _Requirements: 1.4, 1.5_

  - [ ]* 2.7 Write property test for log ingestion lag SLA
    - **Property 4: Log ingestion lag SLA**
    - Generate random log events with simulated timestamps; assert `ingested_at - timestamp ≤ 30 s`
    - **Validates: Requirements 1.5**

  - [ ]* 2.8 Write property test for source failure isolation
    - **Property 3: Source failure isolation**
    - Generate N ≥ 2 sources; simulate one failure; assert remaining N-1 continue producing events and exactly one unavailability alert is emitted
    - **Validates: Requirements 1.4**

  - [x] 2.9 Implement heartbeat emission for Log_Ingestion_Agent
    - Emit `Heartbeat` to `heartbeats` topic every 15 s with `events_processed` and `queue_depth` metrics
    - _Requirements: 7.1_

- [x] 3. Checkpoint — Ensure all Log_Ingestion_Agent tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [ ] 4. Implement Network_Monitor_Agent
  - [x] 4.1 Implement flow receiver and classifier (`network_monitor/classifier.py`)
    - `classify(flow: NetworkFlow) -> ClassifiedFlow` — must complete within 5 s; stamps `classified_at`
    - _Requirements: 2.1, 2.4_

  - [ ]* 4.2 Write property test for network flow classification SLA
    - **Property 8: Network flow classification SLA**
    - Generate random `NetworkFlow` objects; assert `classified_at - end_time ≤ 5 s` using mocked clock
    - **Validates: Requirements 2.4**

  - [x] 4.3 Implement volume anomaly detector (`network_monitor/anomaly_detector.py`)
    - `check_volume(host, flow)` — compare against stored baseline; generate alert when volume > 300% of baseline; severity proportional to deviation
    - _Requirements: 2.2_

  - [ ]* 4.4 Write property test for volume anomaly alert generation
    - **Property 6: Volume anomaly alert generation**
    - Generate random baselines and traffic volumes; assert alert generated iff volume > 300% baseline; assert severity is monotonically non-decreasing with deviation
    - **Validates: Requirements 2.2**

  - [x] 4.5 Implement port scan detector (`network_monitor/anomaly_detector.py`)
    - `check_port_scan(src_ip, window)` — sliding 60 s window; alert when distinct dst ports > 15
    - _Requirements: 2.3_

  - [ ]* 4.6 Write property test for port scan detection threshold
    - **Property 7: Port scan detection threshold**
    - Generate random flow sequences; assert exactly one alert when distinct ports > 15 in any 60 s window; assert no alert when ≤ 15
    - **Validates: Requirements 2.3**

  - [x] 4.7 Implement IOC correlation for network flows (`network_monitor/ioc_correlator.py`)
    - `check_ioc_match(flow, iocs)` — match src/dst IP, domain, hash against active IOC set; emit exactly one alert per match
    - _Requirements: 2.6_

  - [ ]* 4.8 Write property test for IOC match alert generation
    - **Property 10: IOC match alert generation**
    - Generate random flows and IOC sets; assert exactly one alert per matching flow; assert no alert for non-matching flows
    - **Validates: Requirements 2.6**

  - [x] 4.9 Implement sensor heartbeat monitor and failure detection (`network_monitor/sensor_monitor.py`)
    - Track last heartbeat per sensor; emit `sensor-failure` alert within 30 s of missed heartbeat
    - _Requirements: 2.5_

  - [ ]* 4.10 Write property test for sensor failure detection SLA
    - **Property 9: Sensor failure detection SLA**
    - Simulate sensor heartbeat stop; assert alert emitted within 30 s using mocked clock
    - **Validates: Requirements 2.5**

  - [x] 4.11 Implement Network_Monitor_Agent main loop and heartbeat emission (`network_monitor/agent.py`)
    - Subscribe to `ioc.updates`; publish `network.flows` and `alerts`; emit heartbeat every 15 s
    - _Requirements: 2.1, 7.1_

- [~] 5. Checkpoint — Ensure all Network_Monitor_Agent tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [~] 6. Implement Threat_Detection_Engine
  - [~] 6.1 Implement detection rule engine (`threat_detection/rule_engine.py`)
    - `load_rule(rule: DetectionRule)` — hot-loads rule; all events after commit evaluated within 30 s
    - `evaluate(event: NormalizedEvent) -> list[Alert]` — evaluates ALL loaded rules; no rule silently skipped
    - Parse Sigma YAML and YARA-L rule bodies
    - _Requirements: 3.1, 3.5_

  - [ ]* 6.2 Write property test for detection rule evaluation coverage
    - **Property 11: Detection rule evaluation coverage**
    - Generate random event + rule sets; assert every rule is evaluated against every event (no silent skips)
    - **Validates: Requirements 3.1**

  - [ ]* 6.3 Write property test for detection rule propagation SLA
    - **Property 15: Detection rule propagation SLA**
    - Add/update rule with mocked clock; generate events after commit; assert all evaluated against updated rule within 30 s
    - **Validates: Requirements 3.5**

  - [~] 6.4 Implement per-entity baseline manager (`threat_detection/baseline_manager.py`)
    - `update(entity, event)` — maintain rolling statistical baseline per entity
    - `check_deviation(entity, event) -> DeviationResult` — compare against configurable threshold; generate anomaly alert on deviation
    - _Requirements: 3.2_

  - [ ]* 6.5 Write property test for baseline deviation alert generation
    - **Property 12: Baseline deviation alert generation**
    - Generate random baselines and observations; assert alert generated iff deviation exceeds threshold; assert no alert within threshold
    - **Validates: Requirements 3.2**

  - [~] 6.6 Implement alert severity assignment with CVSS alignment (`threat_detection/severity.py`)
    - Map CVSS score ranges to `Critical | High | Medium | Low` bands
    - Validate every produced alert's severity matches its triggering rule's CVSS band
    - _Requirements: 3.4_

  - [ ]* 6.7 Write property test for alert severity validity and CVSS alignment
    - **Property 14: Alert severity validity and CVSS alignment**
    - Generate random CVSS scores and rules; assert alert severity is always in valid set and matches CVSS band
    - **Validates: Requirements 3.4**

  - [~] 6.8 Implement alert correlator (`threat_detection/correlator.py`)
    - `ingest(alert: Alert) -> Incident | None` — group low-severity alerts by source entity within 10-min window; produce exactly one higher-severity incident
    - _Requirements: 3.3_

  - [ ]* 6.9 Write property test for alert correlation into incidents
    - **Property 13: Alert correlation into incidents**
    - Generate sequences of N ≥ 2 low-severity alerts for same entity within 10 min; assert exactly one incident produced with higher severity
    - **Validates: Requirements 3.3**

  - [~] 6.10 Implement alert structural completeness validation (`threat_detection/alert_builder.py`)
    - Enforce all required fields on every produced `Alert`: `alert_id`, `timestamp`, `affected_entity`, at least one of `rule_id`/`anomaly_description`, `severity`, ≥1 `evidence` entry, `playbook_ref`
    - _Requirements: 3.6_

  - [ ]* 6.11 Write property test for alert structural completeness
    - **Property 16: Alert structural completeness**
    - Generate random triggering inputs; assert all required alert fields are present and non-null
    - **Validates: Requirements 3.6**

  - [~] 6.12 Implement malformed event handling in detection engine (`threat_detection/engine.py`)
    - On malformed/unparseable event: discard, increment `malformed_event_counter`, continue processing
    - _Requirements: 3.7_

  - [ ]* 6.13 Write property test for malformed event resilience
    - **Property 17: Malformed event resilience**
    - Interleave malformed and valid events; assert `malformed_event_counter` increments by 1 per malformed event; assert all valid events still produce correct outputs
    - **Validates: Requirements 3.7**

  - [~] 6.14 Implement Threat_Detection_Engine main loop and heartbeat emission (`threat_detection/agent.py`)
    - Subscribe to `normalized.logs`, `network.flows`, `ioc.updates`; publish `alerts`; emit heartbeat every 15 s
    - _Requirements: 3.1, 7.1_

- [~] 7. Checkpoint — Ensure all Threat_Detection_Engine tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [~] 8. Implement Response_Agent
  - [~] 8.1 Implement playbook executor with retry and backoff (`response_agent/playbook_executor.py`)
    - `execute(incident, playbook) -> ExecutionResult` — run playbook actions sequentially
    - On failure: retry up to 3 times with exponential backoff (1 s, 2 s, 4 s base delays)
    - After 3 exhausted retries: escalate to analyst via configured channel; record escalation in audit log
    - _Requirements: 4.1, 4.5_

  - [ ]* 8.2 Write property test for playbook execution SLA for Critical/High incidents
    - **Property 18: Playbook execution SLA for Critical/High incidents**
    - Generate random Critical/High incidents with mocked clock; assert playbook execution starts within 60 s of `created_at`
    - **Validates: Requirements 4.1**

  - [ ]* 8.3 Write property test for playbook retry and escalation behavior
    - **Property 22: Playbook retry and escalation behavior**
    - Simulate always-failing playbook actions; assert exactly 3 retry attempts with exponential backoff; assert exactly one escalation notification; assert no silent drop
    - **Validates: Requirements 4.5**

  - [~] 8.4 Implement firewall adapter (`response_agent/firewall_adapter.py`)
    - `block_ip(ip, enforcement_points) -> ActionResult` — push deny rule to all configured points within 30 s
    - `unblock_ip(ip, enforcement_points) -> ActionResult`
    - _Requirements: 4.2_

  - [ ]* 8.5 Write property test for IP block push SLA
    - **Property 19: IP block push SLA**
    - Generate random IP block actions with mocked clock; assert deny rule pushed to all enforcement points within 30 s
    - **Validates: Requirements 4.2**

  - [~] 8.6 Implement host isolation adapter (`response_agent/isolation_adapter.py`)
    - `isolate_host(host_id) -> ActionResult` — move to Quarantine_Zone and terminate active sessions within 60 s
    - `restore_host(host_id) -> ActionResult`
    - _Requirements: 4.3_

  - [ ]* 8.7 Write property test for host isolation SLA
    - **Property 20: Host isolation SLA**
    - Generate random host isolation actions with mocked clock; assert host moved to Quarantine_Zone within 60 s
    - **Validates: Requirements 4.3**

  - [~] 8.8 Implement human-approval gateway (`response_agent/approval_gateway.py`)
    - `request_approval(incident, action) -> ApprovalToken` — send approval request to analyst channel
    - `poll_approval(token) -> ApprovalStatus` — block execution until approval or explicit rejection; never auto-approve; re-send at configured interval on timeout
    - _Requirements: 4.6_

  - [ ]* 8.9 Write property test for human-approval gate enforcement
    - **Property 23: Human-approval gate enforcement**
    - Generate playbooks with approval mode enabled; assert no action executes before approval token received; assert execution remains paused indefinitely until approval/rejection
    - **Validates: Requirements 4.6**

  - [~] 8.10 Implement incident record update after action completion (`response_agent/incident_updater.py`)
    - After each completed action: append to `incident.actions_taken` with outcome; update containment status; publish updated incident
    - _Requirements: 4.7_

  - [ ]* 8.11 Write property test for incident record updated after action completion
    - **Property 24: Incident record updated after action completion**
    - Generate random completed actions; assert `actions_taken` contains entry with outcome; assert containment status reflects current state
    - **Validates: Requirements 4.7**

  - [~] 8.12 Implement Response_Agent main loop and heartbeat emission (`response_agent/agent.py`)
    - Subscribe to `alerts` and `incidents`; publish `action.outcomes`; emit heartbeat every 15 s
    - _Requirements: 4.1, 7.1_

- [~] 9. Checkpoint — Ensure all Response_Agent tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [~] 10. Implement Threat_Hunter — IOC store and threat intelligence integration
  - [~] 10.1 Implement IOC store (`threat_hunter/ioc_store.py`)
    - `upsert(ioc: IOC)` — deduplicate by `(type, value)`; no duplicate entries
    - `remove(ioc_id)`, `list(filters)`, `expire_ttl()` — remove IOCs past `expires_at`
    - _Requirements: 5.1, 5.3, 5.4_

  - [ ]* 10.2 Write property test for IOC deduplication
    - **Property 27: IOC deduplication**
    - Generate random IOC sets with duplicate `(type, value)` pairs; assert exactly one entry per unique pair after ingestion; assert no redundant alerts
    - **Validates: Requirements 5.3**

  - [ ]* 10.3 Write property test for IOC TTL expiry
    - **Property 28: IOC TTL expiry**
    - Generate IOCs with past `expires_at`; assert they do not appear in active set; assert no alert generated for flows matching only expired IOCs
    - **Validates: Requirements 5.4**

  - [~] 10.4 Implement STIX/TAXII feed poller (`threat_hunter/taxii_poller.py`)
    - Poll configured STIX/TAXII feeds at configurable interval (≤ 15 min); parse STIX 2.x bundles; upsert IOCs into store
    - On feed unavailability: retain last known IOC set; emit `feed-unavailability` alert
    - Reject or clamp polling intervals > 15 min
    - _Requirements: 5.1, 5.5_

  - [ ]* 10.5 Write property test for IOC polling interval enforcement
    - **Property 25: IOC polling interval enforcement**
    - Generate random polling interval configs including values > 15 min; assert intervals > 15 min are rejected or clamped
    - **Validates: Requirements 5.1**

  - [ ]* 10.6 Write property test for feed unavailability resilience
    - **Property 29: Feed unavailability resilience**
    - Simulate feed becoming unreachable; assert active IOC set unchanged from last successful fetch; assert exactly one feed-unavailability alert emitted
    - **Validates: Requirements 5.5**

  - [~] 10.7 Implement IOC propagation to detection engine (`threat_hunter/ioc_publisher.py`)
    - Publish `ioc.updates` events to message broker within 60 s of IOC ingestion
    - _Requirements: 5.2_

  - [ ]* 10.8 Write property test for IOC propagation SLA
    - **Property 26: IOC propagation SLA**
    - Generate random IOC ingestion events with mocked clock; assert IOC available in TDE's active set within 60 s of `ingested_at`
    - **Validates: Requirements 5.2**

- [~] 11. Implement Threat_Hunter — Audit log
  - [~] 11.1 Implement append-only audit log with hash chain (`threat_hunter/audit_log.py`)
    - `append(entry: AuditEntry)` — compute `prev_hash` (SHA-256 of previous entry's canonical JSON) and `entry_hash` (SHA-256 of this entry excluding `entry_hash` field); write atomically
    - `verify_chain(from, to) -> bool` — recompute and compare all hashes in range
    - `export(from, to, format) -> bytes` — JSON and CSV export
    - _Requirements: 8.1, 8.2, 8.3, 8.4_

  - [ ]* 11.2 Write property test for audit log hash chain integrity
    - **Property 40: Audit log hash chain integrity**
    - Generate random entry sequences; assert `verify_chain()` returns `True`; mutate random fields in random entries; assert `verify_chain()` returns `False` and detects tamper at or before modified entry
    - **Validates: Requirements 8.2**

  - [ ]* 11.3 Write property test for audit log completeness and structural integrity
    - **Property 21: Audit log completeness and structural integrity**
    - Generate random auditable events (alert creation, incident transition, playbook action, agent decision); assert every event has a corresponding audit entry with all required fields non-null
    - **Validates: Requirements 4.4, 8.1, 8.3**

  - [~] 11.4 Implement audit log storage capacity monitor (`threat_hunter/audit_log.py`)
    - Monitor storage utilization; at 90% capacity: emit `storage-capacity` alert; pause non-critical log writes; continue writing critical entries (response actions, incident transitions)
    - _Requirements: 8.5_

- [~] 12. Implement Threat_Hunter — Alert and Incident management
  - [~] 12.1 Implement incident lifecycle manager (`threat_hunter/incident_manager.py`)
    - Create incidents with unique UUID and initial status `"Open"`
    - State machine: `Open → Investigating → Contained → Closed`; reject invalid transitions
    - Require `closure_reason` and `analyst_id` for `Closed` transition
    - _Requirements: 6.2, 6.3, 6.4_

  - [ ]* 12.2 Write property test for incident creation invariants
    - **Property 31: Incident creation invariants**
    - Generate random incident creation requests; assert all `incident_id` values are globally unique; assert initial status is always `"Open"`
    - **Validates: Requirements 6.2**

  - [ ]* 12.3 Write property test for incident state machine validity
    - **Property 32: Incident state machine validity**
    - Generate random transition sequences including invalid ones; assert only valid transitions succeed; assert invalid transitions are rejected and status unchanged
    - **Validates: Requirements 6.3**

  - [ ]* 12.4 Write property test for incident closure validation
    - **Property 33: Incident closure validation**
    - Generate close requests missing `closure_reason` or `analyst_id`; assert all rejected; assert status unchanged
    - **Validates: Requirements 6.4**

  - [~] 12.5 Implement alert and incident query store (`threat_hunter/query_store.py`)
    - Persist alerts and incidents with ≥ 365-day retention
    - Query by severity, time range, affected entity, status — return exactly matching records
    - _Requirements: 6.1, 6.5_

  - [ ]* 12.6 Write property test for alert/incident query filter correctness
    - **Property 30: Alert/Incident query filter correctness**
    - Generate random alert/incident datasets and filter combinations; assert returned set exactly matches all filter criteria — no false positives, no false negatives
    - **Validates: Requirements 6.1**

  - [~] 12.7 Implement unassigned incident escalation (`threat_hunter/escalation.py`)
    - Background task: scan `"Open"` incidents with no assigned analyst; escalate to configured channel after 30 min
    - _Requirements: 6.6_

  - [ ]* 12.8 Write property test for unassigned incident escalation
    - **Property 34: Unassigned incident escalation**
    - Generate random open unassigned incidents with mocked clock; assert escalation notification sent within 30 min of `created_at`
    - **Validates: Requirements 6.6**

- [~] 13. Implement Threat_Hunter — Agent health monitoring and orchestration
  - [~] 13.1 Implement heartbeat monitor (`threat_hunter/health_monitor.py`)
    - Evaluate each sub-agent's heartbeat at ≤ 15 s intervals
    - Trigger restart when heartbeat missed for > 45 s
    - After 3 failed restarts: emit critical system alert; notify on-call; mark agent as `failed`
    - _Requirements: 7.1, 7.2, 7.3_

  - [ ]* 13.2 Write property test for heartbeat monitoring frequency
    - **Property 35: Heartbeat monitoring frequency**
    - Generate random agent registration sets with mocked clock; assert each agent's heartbeat evaluated at intervals ≤ 15 s; assert no agent goes unevaluated > 15 s
    - **Validates: Requirements 7.1**

  - [ ]* 13.3 Write property test for agent restart SLA
    - **Property 36: Agent restart SLA**
    - Simulate heartbeat stop for random agents with mocked clock; assert restart attempt initiated within 45 s of last heartbeat
    - **Validates: Requirements 7.2**

  - [ ]* 13.4 Write property test for agent failure escalation after exhausted restarts
    - **Property 37: Agent failure escalation after exhausted restarts**
    - Simulate 3 consecutive failed restarts for random agents; assert exactly one critical system alert emitted; assert exactly one on-call notification triggered; assert no further silent retries
    - **Validates: Requirements 7.3**

  - [ ]* 13.5 Write property test for agent fault isolation
    - **Property 39: Agent fault isolation**
    - Generate random multi-agent configurations; simulate failure of one agent; assert all remaining healthy agents continue producing expected outputs without interruption
    - **Validates: Requirements 7.5**

- [~] 14. Implement Threat_Hunter — Management REST API
  - [~] 14.1 Implement management API with FastAPI (`threat_hunter/api.py`)
    - `GET /api/v1/alerts` — query with filters: severity, from, to, entity, status
    - `GET /api/v1/incidents`, `GET /api/v1/incidents/{id}`
    - `POST /api/v1/incidents/{id}/transition` — enforce state machine; require analyst_id and closure_reason for Close
    - `GET /api/v1/audit` — export with from/to/format params (json|csv)
    - _Requirements: 6.1, 6.3, 6.4, 8.4_

  - [~] 14.2 Implement health dashboard endpoint (`threat_hunter/api.py`)
    - `GET /api/v1/health` — return `status`, `last_heartbeat`, `active_alerts` for every registered sub-agent; no agent absent from response
    - _Requirements: 7.4_

  - [ ]* 14.3 Write property test for health dashboard completeness
    - **Property 38: Health dashboard completeness**
    - Generate random registered agent sets; assert `/api/v1/health` response includes `status`, `last_heartbeat`, `active_alerts` for every registered agent; assert no agent absent
    - **Validates: Requirements 7.4**

- [~] 15. Implement Threat_Hunter — Main orchestrator loop and wiring
  - [~] 15.1 Implement Threat_Hunter main process (`threat_hunter/agent.py`)
    - Subscribe to `alerts`, `action.outcomes`, `heartbeats`; publish `ioc.updates`, `incidents`
    - Wire together: IOC store, audit log, incident manager, health monitor, escalation, API server
    - Start TAXII poller, heartbeat monitor, escalation scanner as background tasks
    - _Requirements: 5.1, 6.2, 7.1, 8.1_

  - [~] 15.2 Wire all agents into a runnable system with shared broker configuration
    - Create `docker-compose.yml` (or equivalent) with one container per agent plus message broker
    - Provide `config/` directory with sample source configs, playbook definitions, and TAXII feed configs
    - _Requirements: 1.1, 2.1, 3.1, 4.1, 5.1_

- [~] 16. Checkpoint — Ensure all Threat_Hunter tests pass and full system wires together
  - Ensure all tests pass, ask the user if questions arise.

- [~] 17. Integration tests and final validation
  - [ ]* 17.1 Write integration test for human-approval end-to-end flow
    - Simulate approval request → analyst response → execution resume
    - _Requirements: 4.6_

  - [ ]* 17.2 Write integration test for STIX/TAXII parsing
    - Verify correct parsing of STIX 2.x bundle format with representative feed samples
    - _Requirements: 5.1_

  - [ ]* 17.3 Write integration test for audit log JSON and CSV export
    - Verify both export formats produce valid, parseable output with correct fields
    - _Requirements: 8.4_

  - [ ]* 17.4 Write integration test for storage capacity alert and write pause
    - Simulate 90% capacity; verify alert emission and non-critical write pause
    - _Requirements: 8.5_

  - [ ]* 17.5 Write unit tests for each log source type smoke test
    - Verify syslog, Windows Event Log, cloud audit, and application log sources can be configured and produce events
    - _Requirements: 1.1, 2.1_

- [~] 18. Final checkpoint — Ensure all tests pass
  - Ensure all tests pass, ask the user if questions arise.

---

## Notes

- Tasks marked with `*` are optional and can be skipped for faster MVP
- Implementation language: **Python**; property-based tests use **Hypothesis** with minimum 100 iterations per property
- Each property test must include the comment: `# Feature: cybersecurity-threat-hunting-agents, Property {N}: {property_text}`
- All timing SLA tests must use the injectable `shared/clock.py` abstraction — never real-time waits
- Checkpoints ensure incremental validation before moving to the next agent
- The message broker abstraction in `shared/broker.py` allows swapping Kafka ↔ RabbitMQ without changing agent code
