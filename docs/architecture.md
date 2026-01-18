# EDR System Architecture

## Executive Summary

The EDRSB (Endpoint Detection & Response Security Baseline) system is a production-grade EDR solution designed to provide enterprise-level threat detection, investigation, and response capabilities for Windows endpoints. The architecture follows a distributed agent-server model with real-time telemetry collection, behavioral detection, and automated response capabilities.

## High-Level Architecture

### System Components

```
┌─────────────────────────────────────────────────────────────────┐
│                     ENDPOINTS LAYER                              │
│  ┌────────────────────────────────────────────────────────────┐ │
│  │ Windows Endpoint (Agent)                                    │ │
│  │                                                             │ │
│  │  ┌──────────────┐  ┌──────────────┐  ┌─────────────────┐ │ │
│  │  │   Sysmon     │  │   OSQuery    │  │  Event Logs     │ │ │
│  │  │ Event Stream │  │  Scheduled   │  │  (Security,     │ │ │
│  │  │              │  │   Queries    │  │  System, App)   │ │ │
│  │  └──────┬───────┘  └──────┬───────┘  └────────┬────────┘ │ │
│  │         │                  │                    │          │ │
│  │         └──────────────────┴────────────────────┘          │ │
│  │                            │                                │ │
│  │  ┌──────────────────────────▼──────────────────────────┐  │ │
│  │  │         Telemetry Collector                         │  │ │
│  │  │  - Event normalization                              │  │ │
│  │  │  - Data enrichment                                  │  │ │
│  │  │  - Batching & buffering                             │  │ │
│  │  └──────────────────────┬──────────────────────────────┘  │ │
│  │                         │                                  │ │
│  │  ┌──────────────────────▼──────────────────────────────┐  │ │
│  │  │       Local Detection Engine                        │  │ │
│  │  │  - Real-time rule evaluation                        │  │ │
│  │  │  - Process tree tracking                            │  │ │
│  │  │  - Alert generation                                 │  │ │
│  │  └──────────────────────┬──────────────────────────────┘  │ │
│  │                         │                                  │ │
│  │  ┌──────────────────────▼──────────────────────────────┐  │ │
│  │  │         Response Module                             │  │ │
│  │  │  - Process termination                              │  │ │
│  │  │  - Network isolation                                │  │ │
│  │  │  - File quarantine                                  │  │ │
│  │  └──────────────────────┬──────────────────────────────┘  │ │
│  │                         │                                  │ │
│  │  ┌──────────────────────▼──────────────────────────────┐  │ │
│  │  │       Secure Transport (TLS)                        │  │ │
│  │  │  - mTLS authentication                              │  │ │
│  │  │  - Offline buffering                                │  │ │
│  │  │  - Retry logic                                      │  │ │
│  │  └──────────────────────────────────────────────────────┘  │ │
│  └─────────────────────────────────────────────────────────────┘ │
└───────────────────────────────┬─────────────────────────────────┘
                                │
                     TLS 1.3 / REST JSON
                                │
┌───────────────────────────────▼─────────────────────────────────┐
│                    BACKEND INFRASTRUCTURE                        │
│                                                                  │
│  ┌────────────────────────────────────────────────────────────┐ │
│  │  Collection Server (FastAPI)                               │ │
│  │  ├─ Event Ingestion API                                    │ │
│  │  ├─ Alert Management API                                   │ │
│  │  ├─ Response Orchestration API                             │ │
│  │  ├─ Agent Management API                                   │ │
│  │  └─ Authentication & Rate Limiting                         │ │
│  └────────────────────────────────────────────────────────────┘ │
│                                │                                 │
│  ┌────────────────────────────▼───────────────────────────────┐ │
│  │  Detection & Correlation Engine                            │ │
│  │  ├─ Event correlation across hosts                         │ │
│  │  ├─ Behavioral analytics                                   │ │
│  │  ├─ MITRE ATT&CK technique mapping                         │ │
│  │  ├─ Confidence scoring                                     │ │
│  │  ├─ False positive reduction                               │ │
│  │  └─ Threat intelligence enrichment                         │ │
│  └────────────────────────────────────────────────────────────┘ │
│                                │                                 │
│  ┌────────────────────────────▼───────────────────────────────┐ │
│  │  Data Storage (Elasticsearch)                              │ │
│  │  ├─ Events index (hot: 30d, warm: 60d, cold: 90d)         │ │
│  │  ├─ Alerts index (retention: 365d)                         │ │
│  │  ├─ Agents index                                           │ │
│  │  └─ Commands index                                         │ │
│  └────────────────────────────────────────────────────────────┘ │
│                                │                                 │
│  ┌────────────────────────────▼───────────────────────────────┐ │
│  │  Message Queue (Redis)                                     │ │
│  │  ├─ Offline event buffering                                │ │
│  │  ├─ Command queuing                                        │ │
│  │  ├─ Rate limiting state                                    │ │
│  │  └─ Caching layer                                          │ │
│  └────────────────────────────────────────────────────────────┘ │
└───────────────────────────────┬─────────────────────────────────┘
                                │
                     WebSocket / HTTPS
                                │
┌───────────────────────────────▼─────────────────────────────────┐
│                    SOC OPERATOR LAYER                            │
│                                                                  │
│  ┌────────────────────────────────────────────────────────────┐ │
│  │  Web Dashboard (React SPA)                                 │ │
│  │  ├─ Real-time Alert Console                                │ │
│  │  ├─ Host Timeline Viewer                                   │ │
│  │  ├─ Incident Investigation Workspace                       │ │
│  │  ├─ Response Action Panel                                  │ │
│  │  ├─ Detection Rule Tuning                                  │ │
│  │  └─ Metrics & Reporting                                    │ │
│  └────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────┘
```

## Component Details

### 1. Endpoint Agent

**Technology**: Python 3.10+  
**Deployment Model**: Windows Service  
**Resource Footprint**:
- CPU: <2% average, <5% peak
- Memory: ~100MB
- Network: ~5-10 KB/sec
- Disk: Minimal (buffered writes)

**Core Responsibilities**:
1. **Telemetry Collection**: Aggregate data from Sysmon, OSQuery, and Windows Event Logs
2. **Local Detection**: Real-time threat detection before data leaves endpoint
3. **Response Execution**: Execute containment actions (kill process, isolate network, etc.)
4. **Offline Resilience**: Buffer events when backend unavailable
5. **Self-Protection**: Tamper detection and resistance mechanisms

**Key Features**:
- Event normalization to structured JSON format
- Process tree tracking for lineage analysis
- Command-line parameter capture
- Hash calculation (MD5, SHA256, IMPHASH)
- Secure communication with backend (mutual TLS)

### 2. Telemetry Sources

#### Sysmon (Microsoft Sysinternals)
- **Event Types Monitored**:
  - Process creation (Event ID 1)
  - Network connections (Event ID 3)
  - Process termination (Event ID 5)
  - Image loaded (Event ID 7)
  - CreateRemoteThread (Event ID 8)
  - Process access (Event ID 10)
  - File creation (Event ID 11)
  - Registry events (Event IDs 12-14)
  - DNS queries (Event ID 22)
  - File deletion (Event ID 23)

- **Configuration Philosophy**: High signal, low noise
- **Performance Impact**: <1% CPU overhead

#### OSQuery
- **Query Packs**:
  - Running processes
  - Scheduled tasks
  - Startup items
  - Services
  - Registry persistence keys
  - Listening ports
  - User accounts
  - Installed software

- **Execution Model**: Scheduled queries every 5-60 minutes
- **Data Format**: JSON results

#### Windows Event Logs
- **Security Event IDs**:
  - 4688: Process creation
  - 4689: Process termination
  - 4624/4625: Logon success/failure
  - 4648: Explicit credential use
  - 4672: Special privileges assigned
  - 4720: User account created
  - 4732: User added to security-enabled local group

- **System Event IDs**:
  - 7045: Service installation
  - 7040: Service start type changed

### 3. Backend Infrastructure

#### Collection Server (FastAPI)
- **Endpoints**:
  - `/api/v1/events` - Event ingestion (bulk)
  - `/api/v1/alerts` - Alert management
  - `/api/v1/commands` - Response orchestration
  - `/api/v1/heartbeat` - Agent status
  - `/api/v1/health` - System health

- **Authentication**: Bearer token (API keys) + mutual TLS
- **Rate Limiting**: 1000 requests/minute per agent
- **Scalability**: Horizontal scaling via load balancer

#### Detection & Correlation Engine
- **Correlation Techniques**:
  1. **Temporal Correlation**: Events within time window
  2. **Spatial Correlation**: Events across multiple hosts
  3. **Behavioral Sequences**: Multi-step attack chains
  4. **Statistical Anomalies**: Deviation from baseline

- **Detection Confidence Scoring**:
  - **CRITICAL (90-100%)**: Known malware, high-fidelity IOCs
  - **HIGH (75-89%)**: Suspicious behavior chains
  - **MEDIUM (50-74%)**: Single indicators with context
  - **LOW (25-49%)**: Anomalies requiring investigation
  - **INFO (<25%)**: Telemetry enrichment

- **False Positive Reduction**:
  - 14-day behavioral baseline per host
  - Allow-list for approved processes/commands
  - Context-aware scoring (user, time, frequency)
  - Analyst feedback integration

#### Data Storage (Elasticsearch)
- **Index Strategy**:
  - **Hot tier** (0-30 days): NVMe SSD, 3 shards, 1 replica
  - **Warm tier** (30-60 days): SATA SSD, 2 shards, 1 replica
  - **Cold tier** (60-90 days): HDD, 1 shard, 0 replicas

- **Retention Policies**:
  - Events: 90 days
  - Alerts: 365 days
  - Agent metadata: Indefinite

- **Index Lifecycle Management**: Automated rollover and deletion

### 4. SOC Interface

**Dashboard Components**:

1. **Alert Console**
   - Real-time alert feed (WebSocket)
   - Severity filtering and sorting
   - Bulk disposition actions
   - Alert assignment and collaboration

2. **Investigation Workspace**
   - Host-centric timeline view
   - Process tree visualization
   - Network connection graph
   - MITRE ATT&CK technique overlay

3. **Response Panel**
   - One-click containment actions
   - Command history and status
   - Multi-host orchestration
   - Rollback capabilities

4. **Detection Tuning**
   - Rule enable/disable
   - Confidence threshold adjustment
   - Allow-list management
   - Custom rule creation

5. **Metrics & Reporting**
   - Alert volume trends
   - Mean-time-to-detect (MTTD)
   - Mean-time-to-respond (MTTR)
   - Top attack techniques
   - Coverage gaps (MITRE ATT&CK)

## Data Flow

### Event Ingestion Pipeline

```
Sysmon/OSQuery → Agent Collector → Normalization → Local Detection
                                                            ↓
                                                        Alert?
                                                        Yes │ No
                                                            ↓   ↓
Backend ← TLS ← Buffering ← Batching ← ─────────────────────┘   │
   ↓                                                              │
Elasticsearch                                                     │
   ↓                                                              │
Backend Detection Engine ← ──────────────────────────────────────┘
   ↓
Alert Index → SOC Dashboard
```

### Response Action Flow

```
SOC Analyst → Dashboard → Backend API → Command Queue
                                              ↓
                                      Agent Polls Commands
                                              ↓
                                      Execute Action
                                              ↓
                                      Return Result
                                              ↓
                                      Backend API ← Agent
                                              ↓
                                      Update Command Status
                                              ↓
                                      Dashboard (WebSocket)
```

## Security Architecture

### Agent Security

1. **Authentication**
   - Mutual TLS with certificate pinning
   - API key rotation every 90 days
   - Certificate revocation checking

2. **Tamper Resistance**
   - Protected Process Light (PPL) on Windows
   - Self-integrity monitoring (file hash validation)
   - Configuration encryption (AES-256-GCM)
   - Service ACL hardening

3. **Communication Security**
   - TLS 1.3 only
   - Perfect Forward Secrecy (PFS)
   - Certificate validation
   - Connection retry with exponential backoff

### Backend Security

1. **API Security**
   - Rate limiting (DDoS protection)
   - Input validation and sanitization
   - SQL injection prevention (parameterized queries)
   - CORS policy enforcement

2. **Data Protection**
   - Encryption at rest (Elasticsearch encrypted volumes)
   - Encryption in transit (TLS)
   - PII redaction (configurable patterns)
   - Sensitive data tokenization

3. **Access Control**
   - Role-based access control (RBAC)
   - Analyst activity auditing
   - Multi-factor authentication (MFA)
   - Least privilege principle

## Scalability & Performance

### Horizontal Scaling

**Agent Layer**:
- Linear scaling: Add more endpoints
- No inter-agent communication required

**Backend Layer**:
- API servers: Load balanced (N+1 redundancy)
- Elasticsearch: Shard distribution across nodes
- Redis: Master-replica with sentinel

### Performance Targets

| Metric | Target | Notes |
|--------|--------|-------|
| Event Ingestion | 100K+ events/sec | Batch processing |
| Detection Latency | <500ms average | Real-time analysis |
| Query Response | <2s for 30-day | Elasticsearch optimization |
| Agent CPU | <2% average | Efficient collection |
| Agent Memory | ~100MB | Bounded buffers |
| MTTD | <5 minutes | Alert to analyst |
| MTTR | <30 minutes | Containment action |

## High Availability

### Agent Resilience
- Offline buffering (10K events in memory, 1GB on disk)
- Automatic reconnection
- Graceful degradation

### Backend Resilience
- Multi-node Elasticsearch cluster (3+ nodes)
- API server redundancy
- Database replication
- Automated failover

## Monitoring & Observability

### Metrics Collected
- Agent health (CPU, memory, connectivity)
- Event ingestion rate
- Detection performance
- Alert volume and trends
- API latency and errors
- Elasticsearch cluster health

### Alerting
- Agent offline > 5 minutes
- High error rate (>5% of requests)
- Disk space < 10%
- Elasticsearch cluster status: yellow/red
- Detection engine failure

## Threat Model

### Threats Mitigated
1. **Agent Tampering**: Self-protection, integrity monitoring
2. **Network Interception**: TLS 1.3, certificate pinning
3. **Credential Compromise**: API key rotation, MFA
4. **Data Exfiltration**: PII redaction, access controls
5. **Denial of Service**: Rate limiting, resource quotas

### Residual Risks
1. **Kernel-level rootkits**: Requires additional boot attestation
2. **Physical access**: Drive encryption recommended
3. **Advanced evasion**: Continuous rule tuning required
4. **Zero-day exploits**: Defense-in-depth strategy

## Deployment Considerations

### Sizing Guidance

**Endpoints**: 1,000 hosts
- Backend Servers: 2x (8 CPU, 16GB RAM)
- Elasticsearch: 3x (16 CPU, 64GB RAM, 1TB SSD)
- Redis: 1x (4 CPU, 8GB RAM)
- Network: 1 Gbps

**Endpoints**: 10,000 hosts
- Backend Servers: 4x (16 CPU, 32GB RAM)
- Elasticsearch: 6x (32 CPU, 128GB RAM, 2TB SSD)
- Redis: 3x (8 CPU, 16GB RAM)
- Network: 10 Gbps

### Network Requirements
- Agents → Backend: TCP 8443 (HTTPS)
- Backend → Elasticsearch: TCP 9200 (HTTPS)
- Backend → Redis: TCP 6379
- Dashboard → Backend: TCP 8443 (HTTPS/WSS)

---

**Document Version**: 1.0  
**Last Updated**: January 2026  
**Classification**: Internal Use Only
