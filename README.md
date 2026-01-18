# Enterprise EDR Solution (EDRSB)

## 🎯 Overview

EDRSB (Endpoint Detection & Response Security Baseline) is a production-grade EDR system designed for Windows endpoints, capable of real-time threat detection, behavioral analysis, and automated response capabilities.

Built following enterprise security engineering principles, EDRSB provides SOC teams with comprehensive visibility into endpoint activity and the tools to detect, investigate, and respond to security incidents.

## 🏗️ Architecture

### System Components

```
┌─────────────────────────────────────────────────────────────┐
│                    Windows Endpoints                         │
│  ┌──────────────────────────────────────────────────────┐  │
│  │  EDR Agent (Python)                                   │  │
│  │  ├─ Sysmon Integration                                │  │
│  │  ├─ OSQuery Integration                               │  │
│  │  ├─ Local Detection Engine                            │  │
│  │  └─ Response Module                                   │  │
│  └──────────────────────────────────────────────────────┘  │
│                          ▼ TLS                               │
└─────────────────────────────────────────────────────────────┘
                           ▼
┌─────────────────────────────────────────────────────────────┐
│                    Backend Infrastructure                    │
│  ┌──────────────────────────────────────────────────────┐  │
│  │  Collection Server (Python/FastAPI)                   │  │
│  │  ├─ Authentication & Authorization                    │  │
│  │  ├─ Event Ingestion Pipeline                          │  │
│  │  └─ Response Orchestration                            │  │
│  └──────────────────────────────────────────────────────┘  │
│                          ▼                                   │
│  ┌──────────────────────────────────────────────────────┐  │
│  │  Detection & Correlation Engine                       │  │
│  │  ├─ MITRE ATT&CK Mapping                              │  │
│  │  ├─ Behavioral Analytics                              │  │
│  │  ├─ Threat Intelligence Integration                   │  │
│  │  └─ Confidence Scoring                                │  │
│  └──────────────────────────────────────────────────────┘  │
│                          ▼                                   │
│  ┌──────────────────────────────────────────────────────┐  │
│  │  Data Storage (Elasticsearch)                         │  │
│  │  ├─ Event Storage                                     │  │
│  │  ├─ Alert Storage                                     │  │
│  │  └─ Investigation Workspace                           │  │
│  └──────────────────────────────────────────────────────┘  │
│                          ▼                                   │
│  ┌──────────────────────────────────────────────────────┐  │
│  │  SOC Interface (Web Dashboard)                        │  │
│  │  ├─ Real-time Alert Console                           │  │
│  │  ├─ Incident Timeline Viewer                          │  │
│  │  ├─ Response Action Panel                             │  │
│  │  └─ Investigation Workspace                           │  │
│  └──────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────┘
```

## 🔧 Technical Stack

- **Endpoint Agent**: Python 3.10+
- **Telemetry Sources**: Sysmon, OSQuery
- **Backend Server**: Python FastAPI
- **Data Storage**: Elasticsearch 8.x
- **Message Queue**: Redis (for offline buffering)
- **API Communication**: REST/JSON over TLS
- **SOC Interface**: React + WebSocket
- **Detection Framework**: MITRE ATT&CK v13

## 📋 Features

### Endpoint Telemetry Collection
- Process creation with full command-line arguments
- Parent-child process relationships and lineage
- Registry modifications (Run keys, services)
- Scheduled task creation and modification
- Network connections (IP, port, process)
- File system operations (creation, modification, deletion)
- Windows Event Log integration
- Performance-optimized with minimal overhead (<2% CPU)

### Detection Capabilities

#### Behavioral Detections
- **Command-Line Abuse**
  - PowerShell encoded/obfuscated commands
  - LOLBins abuse (certutil, rundll32, mshta, wmic, regsvr32)
  - Suspicious parent-child execution chains
  - Script interpreter invocations

- **Persistence Mechanisms**
  - Registry Run keys modification
  - Startup folder abuse
  - Scheduled task weaponization
  - Service installation/modification
  - WMI event subscriptions

- **Malware Indicators**
  - Process injection patterns
  - Credential dumping tools (Mimikatz signatures)
  - Reconnaissance commands (net, whoami, ipconfig patterns)
  - Lateral movement attempts
  - Suspicious network behaviors

#### MITRE ATT&CK Coverage
Detections mapped to 50+ techniques across:
- Initial Access (T1566)
- Execution (T1059, T1047, T1053)
- Persistence (T1547, T1053, T1543)
- Privilege Escalation (T1055, T1134)
- Defense Evasion (T1027, T1140, T1218)
- Credential Access (T1003, T1552)
- Discovery (T1087, T1018, T1069)
- Lateral Movement (T1021, T1047)
- Collection (T1560)
- Command and Control (T1071, T1095)
- Exfiltration (T1041, T1048)

### Response Capabilities
- **Automated Actions**
  - Process termination
  - Network isolation (Windows Firewall rules)
  - File quarantine
  - Hash/command pattern blocking
  - User session termination

- **Manual Analyst Actions**
  - Remote shell access
  - Memory dump collection
  - File retrieval
  - Registry snapshot
  - Live forensics

### SOC Operations
- Real-time alert dashboard
- Incident timeline reconstruction
- Host-centric investigation view
- Analyst collaboration (notes, tagging)
- Case management integration
- Alert tuning interface
- False positive suppression

## 🚀 Quick Start

### Prerequisites
```powershell
# Windows 10/11 or Windows Server 2016+
# Python 3.10+
# Administrator privileges for installation
```

### 1. Install Sysmon
```powershell
# Download Sysmon from Microsoft Sysinternals
.\Sysmon64.exe -accepteula -i config\sysmon-config.xml
```

### 2. Install OSQuery
```powershell
# Download OSQuery from official repository
msiexec /i osquery.msi /quiet
```

### 3. Deploy EDR Agent
```powershell
cd agent
pip install -r requirements.txt
python install_agent.py --server https://edr-server.corp.local:8443 --api-key <API_KEY>
```

### 4. Deploy Backend Server
```powershell
cd backend
pip install -r requirements.txt

# Configure Elasticsearch connection
# Edit config\server_config.yaml

# Start services
python server.py
```

### 5. Access SOC Dashboard
```
Navigate to: https://edr-server.corp.local:8443/dashboard
```

## 📁 Project Structure

```
EDRSB/
├── agent/                          # Endpoint agent
│   ├── core/
│   │   ├── collector.py           # Telemetry collection
│   │   ├── detector.py            # Local detection engine
│   │   ├── responder.py           # Response actions
│   │   └── transport.py           # Secure communication
│   ├── integrations/
│   │   ├── sysmon.py              # Sysmon integration
│   │   └── osquery.py             # OSQuery integration
│   ├── config/
│   │   ├── agent_config.yaml      # Agent configuration
│   │   └── detection_rules.yaml   # Local detection rules
│   ├── install_agent.py           # Agent installer
│   ├── main.py                    # Agent entry point
│   └── requirements.txt
├── backend/
│   ├── api/
│   │   ├── events.py              # Event ingestion endpoints
│   │   ├── alerts.py              # Alert management
│   │   └── response.py            # Response orchestration
│   ├── detection/
│   │   ├── engine.py              # Detection engine
│   │   ├── rules/                 # Detection rule definitions
│   │   ├── correlation.py         # Event correlation
│   │   └── scoring.py             # Confidence scoring
│   ├── storage/
│   │   ├── elasticsearch.py       # ES integration
│   │   └── models.py              # Data models
│   ├── config/
│   │   └── server_config.yaml     # Server configuration
│   ├── server.py                  # Main server
│   └── requirements.txt
├── detection-rules/                # Detection rule library
│   ├── command_line_abuse/
│   ├── persistence/
│   ├── malware_behavior/
│   └── lateral_movement/
├── dashboard/                      # SOC interface
│   ├── src/
│   │   ├── components/
│   │   ├── views/
│   │   └── services/
│   └── package.json
├── config/
│   ├── sysmon-config.xml          # Sysmon configuration
│   └── osquery-packs/             # OSQuery query packs
├── docs/
│   ├── architecture.md            # Detailed architecture
│   ├── detection_logic.md         # Detection engineering guide
│   ├── response_playbooks.md      # Incident response playbooks
│   ├── soc_workflows.md           # SOC analyst workflows
│   ├── threat_model.md            # Security & threat model
│   └── api_documentation.md       # API reference
├── scripts/
│   ├── deploy.ps1                 # Deployment automation
│   └── health_check.ps1           # System health check
└── tests/
    ├── agent_tests/
    ├── detection_tests/
    └── integration_tests/
```

## 🔐 Security Considerations

### Agent Security
- **Authentication**: Mutual TLS with certificate pinning
- **Authorization**: Role-based access control (RBAC)
- **Tamper Resistance**: 
  - Protected process (PPL) registration
  - Self-integrity monitoring
  - Encrypted configuration storage
- **Privilege Model**: Runs as SYSTEM but drops privileges where possible
- **Code Signing**: All binaries signed with trusted certificate

### Communication Security
- TLS 1.3 only
- Certificate validation
- Perfect Forward Secrecy (PFS)
- Encrypted offline buffer (AES-256-GCM)

### Data Protection
- Sensitive data tokenization
- PII redaction capabilities
- Encrypted storage at rest
- Retention policies enforced

## 🎯 Detection Engineering

### Detection Confidence Levels
- **CRITICAL (90-100%)**: High-fidelity IOCs, known malware signatures
- **HIGH (75-89%)**: Behavioral chains matching attack patterns
- **MEDIUM (50-74%)**: Single suspicious behavior with context
- **LOW (25-49%)**: Anomalous but potentially legitimate
- **INFO (<25%)**: Baseline telemetry, enrichment data

### False Positive Handling
1. **Baseline Learning**: 14-day behavioral baseline per host
2. **Allow Lists**: Process/command patterns marked safe
3. **Context Enrichment**: User, time, frequency analysis
4. **Analyst Feedback Loop**: Tune rules based on dispositions
5. **Machine Learning**: Anomaly detection for unknowns

## 📊 Performance Characteristics

### Agent Performance
- **CPU Usage**: <2% average, <5% peak
- **Memory Footprint**: ~100MB
- **Network Bandwidth**: ~5-10 KB/s average
- **Disk I/O**: Minimal (buffered writes)
- **Event Throughput**: 1000+ events/sec per host

### Backend Performance
- **Event Ingestion**: 100K+ events/sec
- **Detection Latency**: <500ms (average)
- **Query Performance**: <2s for 30-day searches
- **Scalability**: Horizontal scaling supported

## 🔍 Investigation Workflow

### Typical SOC Workflow
1. **Alert Triage** → Review alert details and confidence score
2. **Initial Assessment** → Check host context and user activity
3. **Timeline Analysis** → Build chronological event sequence
4. **Lateral Analysis** → Search for similar activity on other hosts
5. **Containment Decision** → Isolate, monitor, or dismiss
6. **Response Execution** → Deploy automated or manual actions
7. **Documentation** → Add analyst notes and update case
8. **Lessons Learned** → Tune detections, update playbooks

## 📚 Documentation

- [Detailed Architecture](docs/architecture.md)
- [Detection Logic Guide](docs/detection_logic.md)
- [Response Playbooks](docs/response_playbooks.md)
- [SOC Workflows](docs/soc_workflows.md)
- [Threat Model](docs/threat_model.md)
- [API Documentation](docs/api_documentation.md)

## 🧪 Testing

```powershell
# Run unit tests
pytest tests/

# Run detection tests
python tests/detection_tests/test_rules.py

# Run integration tests
python tests/integration_tests/test_end_to_end.py
```

## 🤝 Contributing

This is an enterprise security project. Contributions should:
- Follow security best practices
- Include detection rule testing
- Update MITRE ATT&CK mappings
- Document false positive considerations

## 📜 License

Proprietary - Internal Use Only

## ⚠️ Disclaimer

This EDR system is designed for legitimate security operations only. Unauthorized deployment or misuse may violate laws and regulations.

## 🔗 References

- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [Sysmon Documentation](https://docs.microsoft.com/sysinternals/sysmon)
- [OSQuery Documentation](https://osquery.io/)
- [Elasticsearch Documentation](https://www.elastic.co/guide/)

---

**Version**: 1.0.0  
**Last Updated**: January 2026  
**Maintainer**: Security Engineering Team
