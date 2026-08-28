# NetSentry v3.2: Code Analysis and Real-Time Upgrade Recommendations

**Repository reviewed:** `mrohailtariq-innovations/NETSENTRY-v3.2`  
**Branch:** `main`  
**Review focus:** Current architecture, real-time limitations, detection quality, and practical next-generation features.

## Executive assessment

NetSentry v3.2 is a useful prototype for a lightweight network-threat dashboard. Its current pipeline is straightforward: Scapy captures packets, a rule-based detector produces alert strings, a separate process runs the sniffer, the callback appends human-readable lines to a log file, and Streamlit periodically rereads that log to redraw the dashboard. The project already includes authentication, SQLite session records, PDF reporting, safe BPF construction, and optional AI enrichment.

The main limitation is that the application is **polling a text log rather than streaming structured security events**. The detector, dashboard, reporting layer, and AI layer therefore do not share a durable event model. This makes the product appear real-time, but it prevents reliable alert acknowledgement, historical trends, cross-session correlation, asynchronous AI triage, multi-user visibility, and safe response automation.

The highest-value upgrade is not adding more isolated detection rules. It is introducing a **structured event pipeline**: capture packets, normalize metadata, run deterministic detections, persist events, publish events to the UI, and optionally enqueue expensive enrichment. Once that foundation exists, most of the requested real-time features become incremental rather than architectural rewrites.

## What the current code does

| Area | Current implementation | Consequence |
|---|---|---|
| Packet capture | `backend/sniffer.py` calls Scapy `sniff(..., prn=packet_callback, store=False)` | Capture is continuous, but the callback is tightly coupled to printing and file logging. |
| Process model | `frontend/app.py` starts the sniffer in `multiprocessing.Process` | The dashboard and capture process do not have a shared event bus or in-memory state. |
| Detection | `detection/detector.py` checks suspicious destination ports, TCP unique-port scans, and ICMP packet rates | Coverage is narrow and some counters are not bounded by time. |
| Storage | `utils/logger.py` writes timestamped text lines; SQLite stores only coarse sniff-session metadata | Historical packet and alert analytics cannot be queried reliably. |
| Live dashboard | `frontend/app.py` rereads the current session log and refreshes approximately once per second | This is polling, not event streaming; log parsing is brittle and updates can lag or race with writes. |
| AI | `ai/ai_provider.py` analyzes one alert at a time through a synchronous HTTP request, with a keyword fallback | AI is manual/post-alert enrichment and can block the UI. |
| Reporting | Text and PDF reports are generated from completed/current-session summaries | Reports are batch-oriented rather than continuously updated. |
| Filtering | `utils/input_validator.py` permits a small whitelist of protocol filters and validates public IPv4 targets | Local/private network monitoring is deliberately restricted, reducing usefulness for LAN intrusion detection. |

## Important technical findings

### 1. The “real-time” path is file polling

The capture callback writes either an alert string or a packet summary to `data/logs/network_log.txt`. The dashboard later calls `get_session_packets()`, parses those strings with regular expressions, and displays only the latest rows. This creates several problems: concurrent file writes can be observed mid-line, structured fields are lost, old sessions cannot be queried efficiently, and any change in message wording can break the parser.

**Upgrade:** Define a versioned event schema and publish dictionaries or JSON objects instead of formatted strings. A minimal event should include `event_id`, `timestamp_utc`, `session_id`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`, `packet_length`, `tcp_flags`, `event_type`, `severity`, `rule_id`, and `raw_summary`. Keep human-readable rendering in the UI layer only.

### 2. Detection state is not actually time-bounded for TCP scans

`detection/detector.py` defines `SCAN_WINDOW_SEC = 10`, but `_port_tracker` is a `defaultdict(set)` that stores unique ports per source and does not store timestamps. A source can therefore accumulate ports across an arbitrarily long period and eventually trigger a scan alert even when the activity was not concentrated within ten seconds. The tracker is cleared only after the threshold is exceeded.

**Upgrade:** Store timestamped observations in a deque per source, remove entries older than the rolling window, and track both unique destination ports and packet rate. Apply the same bounded-window model to UDP scans and connection attempts.

### 3. The capture interface is detected but not explicitly passed to Scapy

`start_sniffing()` obtains the primary interface from `get_network_summary()` and logs it, but the `sniff()` call does not pass `iface=net['primary_iface']`. On hosts with multiple adapters, Scapy may capture on a different default interface than the one shown in the dashboard.

**Upgrade:** Add explicit interface selection to the capture configuration and pass it to Scapy. Expose all active interfaces in the UI, display interface status, and record the selected interface in the session table.

### 4. The target-IP restriction is a product limitation

The UI requires a validated public IP, while the README states that private, reserved, and local address ranges are blocked. That is safer for a public-IP scanning workflow, but it is poorly aligned with a defensive sensor intended to monitor a user’s own LAN, workstation, server, or private cloud subnet.

**Upgrade:** Replace the single public-IP field with an explicit capture scope: local interface, CIDR/subnet, host, or “all traffic on selected interface.” Validate CIDR ranges and require a clear authorization acknowledgement. This should be implemented as a deliberate scope-control feature rather than simply removing validation.

### 5. Alert output is a string, not a security object

The detector returns one alert string. If a packet matches more than one condition, later logic can overwrite an earlier alert. There is no stable rule identifier, confidence, severity, deduplication key, first-seen/last-seen time, or count of repeated occurrences.

**Upgrade:** Return a list of structured findings. Aggregate identical findings into incidents with `first_seen`, `last_seen`, `occurrence_count`, and `status` values such as `open`, `acknowledged`, `suppressed`, and `resolved`.

### 6. AI analysis is synchronous and disconnected from detection

The AI provider accepts a single alert string and performs a synchronous request. It does not receive surrounding packet context, prior related alerts, asset identity, or a time window. It also does not feed a risk score back into the dashboard or incident record.

**Upgrade:** Add a bounded background enrichment queue. The deterministic detector should remain the first-line decision-maker; AI should summarize correlated evidence, suggest investigation steps, and assign an explainable triage label. Persist the model name, prompt version, result, latency, and failure state. Never let an unavailable AI provider stop packet capture.

## Recommended real-time features

| Priority | Feature | User-visible behavior | Main implementation work |
|---|---|---|---|
| P0 | Structured live event stream | New packets, detections, and status changes appear without rereading a text file | Add event schema, multiprocessing queue, writer, and dashboard consumer. |
| P0 | Live alert center | Alerts are grouped, deduplicated, severity-ranked, acknowledged, muted, and resolved | Add `alerts`/`incidents` tables and lifecycle actions. |
| P0 | Rolling detection windows | Port scans, floods, brute-force attempts, and bursts are measured over explicit time windows | Replace unbounded sets/lists with timestamped deques and configurable rules. |
| P0 | Explicit interface and scope selection | Users select the interface and authorized host/subnet to monitor | Add interface dropdown, CIDR validation, and explicit Scapy `iface`. |
| P1 | Real-time metrics and charts | Packet rate, bytes/sec, protocol mix, top talkers, and alert rate update continuously | Maintain time buckets and render rolling charts from structured events. |
| P1 | Flow/session tracking | The dashboard shows conversations, connection attempts, duration, bytes, and TCP state | Add flow keys and timeout-based aggregation rather than storing every payload. |
| P1 | DNS and TLS visibility | Show queried domains, unusual DNS rates, failed lookups, SNI, and certificate metadata where available | Add protocol parsers with privacy-aware redaction and bounded retention. |
| P1 | Automated AI triage queue | New high-confidence incidents receive background summaries and investigation suggestions | Add worker thread/process, queue limits, retry/backoff, and persistent AI results. |
| P1 | Historical analytics | Users compare sessions, recurring source IPs, alert trends, and most-targeted services | Expand SQLite schema and add indexed query helpers. |
| P2 | Notifications and integrations | Critical incidents generate email, webhook, Slack/Teams, or SIEM events | Add an outbound notification worker, per-rule cooldowns, and delivery audit logs. |
| P2 | PCAP evidence capture | Analysts can download a bounded packet capture around an incident | Use a rotating PCAP writer with retention limits and explicit privacy warnings. |
| P2 | Response actions with approval | An analyst can request a block/quarantine action and confirm it before execution | Implement provider-specific adapters, RBAC, audit logging, dry-run mode, and fail-safe behavior. |
| P2 | REST/WebSocket API | External clients can retrieve sessions and subscribe to live events | Introduce a small FastAPI service; keep Streamlit as the operator UI. |

## Suggested target architecture

```text
Scapy capture
    |
    v
Packet normalizer -----> rotating PCAP writer (optional)
    |
    v
Rule engine + rolling state -----> structured Finding events
    |                                      |
    |                                      +--> SQLite event store
    |                                      +--> incident correlator/deduplicator
    |                                      +--> bounded AI enrichment queue
    |                                      +--> notification queue
    v
Multiprocessing event bus / Redis or NATS for multi-instance deployments
    |
    +--> Streamlit live dashboard
    +--> REST/WebSocket API
    +--> reports and exports
```

For a single-host deployment, begin with `multiprocessing.Queue` plus SQLite WAL mode. This avoids introducing operational infrastructure too early. If the product later supports multiple sensors or multiple dashboard instances, replace the local queue with Redis Streams, NATS, or another durable broker.

## Proposed SQLite schema evolution

The current database contains users, sessions, and coarse sniff-session records. Add the following tables or equivalent models:

| Table | Important fields | Purpose |
|---|---|---|
| `capture_sessions` | `id`, `user_id`, `interface`, `scope`, `filter`, `started_at`, `ended_at`, `status` | One authoritative record per capture run. |
| `network_events` | `id`, `session_id`, `ts`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`, `length`, `metadata_json` | Queryable normalized traffic metadata with retention controls. |
| `detections` | `id`, `event_id`, `rule_id`, `severity`, `confidence`, `evidence_json`, `created_at` | Individual rule findings. |
| `incidents` | `id`, `dedupe_key`, `first_seen`, `last_seen`, `count`, `severity`, `status`, `owner` | Analyst-facing grouped alerts. |
| `ai_enrichments` | `incident_id`, `provider`, `model`, `status`, `result_json`, `latency_ms`, `created_at` | Auditable asynchronous analysis results. |
| `notifications` | `incident_id`, `channel`, `status`, `attempts`, `last_error`, `sent_at` | Reliable outbound delivery and retry audit. |

Use UTC timestamps, indexes on `session_id`, `ts`, `src_ip`, `dst_ip`, `severity`, and `status`, and configurable retention. Do not store packet payloads by default; metadata-only retention is safer and lighter.

## Concrete implementation sequence

### Phase 1: Make the event path reliable

Create `models/events.py` with dataclasses or Pydantic models for `PacketEvent`, `DetectionEvent`, and `StatusEvent`. Modify the callback so it emits a structured event to a queue. A dedicated writer consumes the queue and writes JSONL or SQLite records. The callback should remain lightweight: parse metadata, run fast rules, enqueue, and return.

Replace the dashboard’s `get_session_packets()` polling of a free-form log with a consumer that reads new structured events. In Streamlit, use a bounded refresh mechanism such as a one-second fragment or a controlled rerun, but make the refresh layer consume events rather than reconstruct them from strings.

### Phase 2: Improve detection quality

Implement timestamped rolling windows for TCP and UDP scan detection, ICMP rate limiting, repeated failed connection attempts, SYN-heavy behavior, and fan-out/fan-in anomalies. Add rule IDs such as `PORT_SCAN_TCP`, `PORT_SCAN_UDP`, `ICMP_RATE_SPIKE`, and `SYN_BURST`. Return multiple findings per packet where appropriate, and add severity and confidence fields.

Add deduplication and cooldowns so the same source/rule pair becomes one incident with an occurrence count instead of flooding the screen with repeated alerts.

### Phase 3: Add real-time analyst workflow

Build an alert center with filters for severity, status, rule, source, destination, and time. Add acknowledgement, assignment, suppression, and resolution actions. Every state change should be written to an audit table with user, timestamp, and reason.

Add rolling charts for packet rate, alert rate, protocol distribution, top talkers, and incident severity. Keep chart data in time buckets rather than recalculating every packet from the full log.

### Phase 4: Add asynchronous enrichment and notifications

When a new incident reaches a configurable severity, place it on a bounded AI queue. The worker should analyze a compact evidence window containing correlated findings, flow summaries, and asset context. It should not receive unrestricted raw payloads by default. Add webhook/email notifications with per-incident cooldowns and delivery status.

### Phase 5: Add evidence and integrations

Add optional rotating PCAP capture, incident-centered evidence export, REST endpoints, and WebSocket subscriptions. For response automation, start with dry-run suggestions and analyst confirmation. Do not directly block IPs or change firewall rules without authentication, authorization, audit logging, rollback, and an explicit confirmation step.

## Example event model

```python
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

@dataclass(slots=True)
class DetectionEvent:
    event_id: str
    session_id: int
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    rule_id: str = ""
    severity: str = "info"          # info, low, medium, high, critical
    confidence: float = 0.0
    src_ip: str = ""
    dst_ip: str = ""
    protocol: str = ""
    src_port: int | None = None
    dst_port: int | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
```

A normalized event model allows the same detection to power the dashboard, database, reports, notifications, and AI triage. It also makes unit testing much easier than asserting against terminal-colored strings or log-line formatting.

## Highest-priority fixes before adding more features

| Issue | Why it matters | Recommended fix |
|---|---|---|
| Unbounded TCP port tracker | Produces false scan alerts over long periods and can grow indefinitely | Use timestamped deques with eviction. |
| Free-form text log as data store | Brittle parsing, weak historical queries, and race conditions | Persist structured JSON/SQLite events. |
| Interface not passed to Scapy | The displayed interface may not match the captured interface | Pass `iface` explicitly and record it. |
| Abrupt process termination | May lose queued events and prevents graceful shutdown | Add a stop event, queue drain, and capture timeout. |
| Single alert string | Cannot represent multiple findings or stable rule metadata | Return structured finding objects. |
| Synchronous AI request | Can delay UI interactions and is unavailable during provider failures | Use an asynchronous, bounded worker queue. |
| Public-only target validation | Prevents legitimate local/LAN monitoring | Support authorized CIDR/interface scopes. |
| Session-only reporting | No cross-session trends or recurring-actor analysis | Add indexed event and incident history. |

## Recommended v4.0 product direction

The strongest practical direction is a **single-host, real-time SOC dashboard** rather than a broad enterprise SIEM. NetSentry can become substantially more useful by delivering five capabilities well: reliable live event streaming, explainable rolling-window detections, grouped incidents with analyst state, historical trend analysis, and safe asynchronous enrichment.

A good first release target is a “v3.3 Real-Time Core” containing structured events, SQLite WAL persistence, explicit interface/scope selection, bounded detection windows, a live alert center, and graceful process shutdown. A second release can add flow tracking, DNS/TLS metadata, background AI triage, notifications, and PCAP evidence. REST/WebSocket support and response automation should follow only after the event and incident models are stable.

> **Bottom line:** Do not start by adding more UI cards or more AI prompts. First replace the text-log polling path with a structured event bus and incident store. That single architectural change unlocks nearly every meaningful real-time upgrade while improving correctness, testability, and future integration options.

## References

[1]: https://github.com/mrohailtariq-innovations/NETSENTRY-v3.2.git "NetSentry v3.2 GitHub repository"
