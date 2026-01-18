# Incident Response Playbooks

## Overview

This document provides standardized incident response playbooks for common security scenarios detected by the EDR system. Each playbook follows the NIST incident response lifecycle: Preparation → Detection → Analysis → Containment → Eradication → Recovery → Lessons Learned.

---

## Playbook Index

1. [Malware Infection](#playbook-1-malware-infection)
2. [Credential Dumping](#playbook-2-credential-dumping)
3. [Lateral Movement](#playbook-3-lateral-movement)
4. [Ransomware](#playbook-4-ransomware)
5. [PowerShell Abuse](#playbook-5-powershell-abuse)
6. [Process Injection](#playbook-6-process-injection)
7. [Persistence Mechanism](#playbook-7-persistence-mechanism)
8. [Data Exfiltration](#playbook-8-data-exfiltration)
9. [Reconnaissance Activity](#playbook-9-reconnaissance-activity)
10. [Suspicious Network Connection](#playbook-10-suspicious-network-connection)

---

## Playbook 1: Malware Infection

**MITRE ATT&CK**: T1204 (User Execution), T1566 (Phishing)  
**Typical Alerts**: Suspicious process creation, file creation in unusual locations, unknown binary execution  
**Severity**: HIGH to CRITICAL

### Phase 1: Initial Triage (5 minutes)

**Actions**:
1. Review alert details:
   - Process name, path, command line
   - Parent process (was it spawned by Word/Excel/Outlook?)
   - File hash and VirusTotal results
   - Network connections made

2. Check timeline:
   - What happened before? (email opened, USB inserted, download)
   - What happened after? (additional processes, persistence, network)

3. Assess scope:
   - Single host or multiple?
   - What user account?
   - Business-critical system?

**Decision Point**: Proceed to containment if high confidence in malicious activity.

### Phase 2: Containment (10 minutes)

**Immediate Actions**:

```
Priority 1: Prevent spread
✓ Isolate endpoint from network
  Command: POST /api/v1/isolate/{agent_id}
  
✓ Kill malicious process
  Command: Kill Process (PID: <pid>)
  
✓ Block file hash
  Command: Block Hash (SHA256: <hash>)
```

**Secondary Actions**:
- Terminate user session if user-initiated
- Disable user account if compromised
- Block C2 domain/IP at firewall (if network activity detected)

### Phase 3: Investigation (30 minutes)

**Collect Evidence**:
1. Timeline analysis (24 hours before/after):
   ```
   Query: hostname:<host> AND timestamp:[now-24h TO now+1h]
   ```

2. Process tree reconstruction:
   - Identify parent-child relationships
   - Find all child processes spawned
   - Check for persistence mechanisms

3. File system analysis:
   - Check for dropped files
   - Look for renamed/moved executables
   - Review quarantined file details

4. Network indicators:
   - C2 servers contacted
   - Data volumes transferred
   - Lateral movement attempts

5. Registry analysis:
   - Run key modifications
   - Service installations
   - Scheduled tasks created

**Document Findings**:
- Initial infection vector
- Malware family (if identified)
- Persistence mechanisms used
- Lateral movement attempts
- Data accessed/stolen

### Phase 4: Eradication (20 minutes)

**Remove Malware Components**:
```
✓ Quarantine all related files
  Files: [list identified malicious files]
  
✓ Remove persistence mechanisms
  - Delete registry Run keys
  - Delete scheduled tasks
  - Remove services
  - Remove startup folder items
  
✓ Clear temp directories
  C:\Users\<user>\AppData\Local\Temp
  C:\Windows\Temp
```

**Verify Removal**:
- Re-scan endpoint with antivirus
- Check process list for suspicious activity
- Verify all persistence mechanisms removed

### Phase 5: Recovery (30 minutes)

**Restore Normal Operations**:
```
1. Restore network connectivity
   Command: POST /api/v1/restore/{agent_id}
   Reason: "Malware removed and verified clean"

2. Monitor for 24 hours
   - Set alert for process creation
   - Watch for network connections to known C2
   - Check for re-infection indicators

3. Enable user account (if disabled)
   Note: Force password reset if credentials potentially compromised
```

### Phase 6: Lessons Learned

**Document**:
- Root cause (phishing email, drive-by download, etc.)
- Detection gaps (was it caught quickly?)
- Containment effectiveness
- Prevention recommendations

**Prevent Recurrence**:
- Update email filters if phishing
- Patch vulnerable software
- Add hash to global blocklist
- Update detection rules
- User security awareness training

**Metrics**:
- Time to detect
- Time to contain
- Time to eradicate
- Systems affected

---

## Playbook 2: Credential Dumping

**MITRE ATT&CK**: T1003 (OS Credential Dumping), T1558 (Steal or Forge Kerberos Tickets)  
**Typical Alerts**: LSASS access, Mimikatz indicators, ntds.dit access  
**Severity**: CRITICAL

### Phase 1: Immediate Response (3 minutes)

**CRITICAL - Time Sensitive**:
```
✓ Isolate endpoint IMMEDIATELY
  Command: POST /api/v1/isolate/{agent_id}
  Rationale: Prevent attacker from using stolen credentials

✓ Kill credential dumping process
  Command: Kill Process (Name: <process>)
  
✓ Collect memory dump (if possible)
  Command: Collect Memory (PID: <pid>)
  Purpose: Forensic analysis of what credentials were accessed
```

### Phase 2: Damage Assessment (15 minutes)

**Determine What Was Compromised**:

1. Identify accessed processes:
   - Was LSASS memory dumped?
   - Was SAM hive accessed?
   - Was ntds.dit copied (domain controller)?

2. Identify logged-on users at time of incident:
   ```
   Query: event_type:logged_in_users AND hostname:<host> AND timestamp:<incident_time>
   ```
   - List all user accounts potentially compromised

3. Check for lateral movement:
   ```
   Query: (event_type:network_connection OR event_type:process_create) 
          AND hostname:<host> 
          AND timestamp:[<incident_time> TO now]
   ```
   - Did attacker move to other systems?
   - What credentials were used?

### Phase 3: Containment & Lockdown (10 minutes)

**Credential Mitigation**:
```
✓ Force password reset for ALL compromised accounts
  Priority:
  1. Administrator accounts
  2. Service accounts
  3. Regular user accounts
  
✓ Revoke all active sessions
  Command: Terminate Session (all sessions for compromised users)
  
✓ Reset Kerberos KRBTGT account (if domain-wide compromise)
  Note: Requires domain admin, perform twice within 24 hours
  
✓ Disable compromised accounts temporarily
  Until password reset confirmed
```

**System Lockdown**:
- Isolate all systems accessed by attacker
- Disable remote access (RDP, WinRM, PS Remoting)
- Block attacker IP addresses at firewall

### Phase 4: Investigation (30 minutes)

**Forensic Analysis**:

1. Identify attack origin:
   - How did attacker gain initial access?
   - What privileges did they have initially?
   - How did they elevate?

2. Timeline reconstruction:
   ```
   Key events to identify:
   - Initial compromise
   - Credential dumping execution
   - Lateral movement attempts
   - Domain controller access (if applicable)
   ```

3. Scope assessment:
   - How many systems compromised?
   - What data was accessed?
   - Were credentials used elsewhere?

**Check for Indicators**:
- Mimikatz: sekurlsa, logonpasswords, lsadump
- ProcDump: lsass.exe dumping
- Task Manager: lsass.exe dump file
- PowerShell: reflection techniques, memory access
- DCSync: replication permissions abuse

### Phase 5: Eradication (20 minutes)

**Remove Attacker Access**:
```
✓ Remove persistence mechanisms
  - Check scheduled tasks
  - Check services
  - Check registry Run keys
  
✓ Remove tools/payloads
  - Mimikatz binaries
  - Custom tools
  - Scripts used
  
✓ Clear credentials from memory
  - Reboot affected systems
  - Clear credential caches
```

### Phase 6: Recovery (Variable)

**Restore Operations**:
1. Verify all credentials reset
2. Verify all persistence removed
3. Restore network connectivity
4. Monitor for 48-72 hours

**Enhanced Monitoring**:
```
Set alerts for:
- LSASS process access
- Suspicious authentication patterns
- Unusual privilege usage
- Lateral movement indicators
```

### Phase 7: Lessons Learned

**Critical Questions**:
- How did attacker gain initial access?
- Why was credential dumping successful?
- Were credentials stored securely?
- Was MFA in use? (If not, implement)

**Prevention**:
- Enable Credential Guard (Windows 10+)
- Implement LAPS for local admin passwords
- Deploy MFA for all privileged accounts
- Restrict admin account usage
- Implement privileged access workstations (PAWs)

---

## Playbook 3: Lateral Movement

**MITRE ATT&CK**: T1021 (Remote Services), T1047 (WMI), T1569 (System Services)  
**Typical Alerts**: PsExec, Remote WMI, Remote PowerShell, RDP from unusual source  
**Severity**: HIGH to CRITICAL

### Phase 1: Immediate Containment (5 minutes)

**Stop the Spread**:
```
✓ Isolate source system
  Command: POST /api/v1/isolate/{source_agent_id}
  
✓ Isolate target system(s)
  Command: POST /api/v1/isolate/{target_agent_id}
  For each identified target
  
✓ Kill remote execution tools
  - psexec.exe / psexesvc.exe
  - paexec.exe
  - Remote PowerShell sessions
```

### Phase 2: Scope Assessment (15 minutes)

**Map the Attack Path**:

1. Identify all compromised systems:
   ```
   Query: event_type:network_connection 
          AND (source_hostname:<initial_host> OR destination_hostname:<initial_host>)
          AND (destination_port:445 OR destination_port:135 OR destination_port:3389)
   ```

2. Identify credentials used:
   ```
   Query: event_type:logon 
          AND hostname:<target_hosts>
          AND timestamp:[<incident_start> TO now]
   ```

3. Create compromise map:
   - Source → Target 1 → Target 2 → ...
   - Credentials used at each hop
   - Tools/methods used

### Phase 3: Investigation (30 minutes)

**Analyze Each Hop**:

For each compromised system:
1. Entry method (PsExec, WMI, RDP, etc.)
2. Actions performed (data access, tool deployment, further movement)
3. Persistence established?
4. Data exfiltration?

**Key Queries**:
```
# Find PsExec usage
event_type:process_create AND process_name:(psexec.exe OR psexesvc.exe)

# Find WMI lateral movement
event_type:process_create AND parent_process_name:wmiprvse.exe

# Find remote PowerShell
event_type:process_create AND process_name:wsmprovhost.exe
```

### Phase 4: Containment & Eradication (30 minutes)

**For Each Compromised System**:
```
✓ Remove persistence mechanisms
✓ Remove attacker tools
✓ Force password reset for used credentials
✓ Clear cached credentials
✓ Reboot system
```

**Network-Wide Actions**:
```
✓ Disable admin$ and C$ shares (if not needed)
✓ Restrict RDP access
✓ Disable WMI remote access (where possible)
✓ Implement firewall rules blocking SMB/RPC between workstations
```

### Phase 5: Recovery (Variable)

**Phased Restoration**:
1. Restore most critical systems first
2. Implement enhanced monitoring
3. Monitor for re-compromise attempts

**Enhanced Security**:
- Deploy LAPS for local admin passwords
- Implement network segmentation
- Restrict admin account usage
- Enable SMB signing

---

## Playbook 4: Ransomware

**MITRE ATT&CK**: T1486 (Data Encrypted for Impact), T1490 (Inhibit System Recovery)  
**Typical Alerts**: Mass file encryption, shadow copy deletion, rapid file modifications  
**Severity**: CRITICAL

### Phase 1: Immediate Response (2 minutes)

**STOP THE ENCRYPTION**:
```
✓ Isolate endpoint IMMEDIATELY
  Command: POST /api/v1/isolate/{agent_id}
  Every second counts - isolate first, ask questions later
  
✓ Kill ransomware process
  Command: Kill Process (Name: <suspicious_process>)
  Check for multiple processes
  
✓ Power off system (if actively encrypting)
  In extreme cases, hard power off to preserve unencrypted files
```

### Phase 2: Assess Damage (5 minutes)

**Quick Assessment**:
1. Percentage of files encrypted?
2. Backups affected?
3. Other systems infected?
4. Ransom note present? (do NOT pay)

**Rapid Containment**:
```
Query: Find related activity across all hosts
event_type:file_create AND file_name:*.* AND hostname:*

If lateral movement detected:
- Isolate ALL potentially affected systems
- Disable network shares
- Take backups offline
```

### Phase 3: Investigation (15 minutes)

**Determine Ransomware Variant**:
- Ransom note file name/content
- File extension used (.locked, .encrypted, etc.)
- Encryption method indicators

**Identify Initial Infection Vector**:
- Phishing email?
- RDP brute force?
- Vulnerability exploitation?
- Supply chain compromise?

**Timeline**:
```
Query: Build complete timeline on patient zero
hostname:<patient_zero> AND timestamp:[<suspected_start> TO now]

Key events:
- Initial access
- Privilege escalation
- Discovery/reconnaissance
- Lateral movement
- Shadow copy deletion (vssadmin delete shadows)
- Encryption start
```

### Phase 4: Containment (10 minutes)

**Network-Wide Actions**:
```
✓ Isolate all affected systems
✓ Disable network shares
✓ Take backups offline
✓ Scan all systems for IoCs
✓ Block C2 infrastructure at firewall
✓ Disable RDP/SMB between workstations
```

### Phase 5: Eradication & Recovery (Variable - Hours to Days)

**DO NOT Pay Ransom** (unless executive decision after legal/business consultation)

**Recovery Options** (in order of preference):
1. **Restore from backups**:
   - Verify backup integrity
   - Ensure backups are clean (pre-infection)
   - Restore to clean systems
   - Test thoroughly before production

2. **Use decryption tools** (if available):
   - Check NoMoreRansom.org
   - Engage with security researchers
   - NEVER trust attacker's decryption tool

3. **Rebuild from scratch** (if necessary):
   - Reinstall OS
   - Restore data from clean backups
   - Reconfigure systems

**Before Restoration**:
```
✓ Remove all ransomware artifacts
✓ Patch vulnerabilities
✓ Reset ALL passwords
✓ Implement detection rules for this variant
✓ Test restoration in isolated environment
```

### Phase 6: Lessons Learned

**Critical Review**:
- How did ransomware enter?
- Why were backups vulnerable?
- What early indicators were missed?
- How fast was detection/response?

**Prevention Measures**:
- Implement offline/immutable backups
- Enable VSS protection
- Deploy anti-ransomware tools
- Segment network
- Restrict admin privileges
- User security training
- Disable RDP from Internet
- Implement MFA
- Deploy email filtering

---

## Playbook 5: PowerShell Abuse

**MITRE ATT&CK**: T1059.001 (PowerShell), T1027 (Obfuscated Files)  
**Typical Alerts**: Encoded PowerShell, download cradles, suspicious parent-child relationships  
**Severity**: MEDIUM to HIGH

### Phase 1: Triage (5 minutes)

**Review Alert Details**:
```
Key indicators:
- Full command line
- Parent process (Word, Excel, Outlook = suspicious)
- Encoding detected? (Base64, XOR, etc.)
- Download attempt? (IEX, DownloadString, etc.)
- Network connections made
```

**Decode Command** (if encoded):
```powershell
# Base64 decode
[System.Text.Encoding]::Unicode.GetString([System.Convert]::FromBase64String("<encoded_string>"))
```

**Decision Point**: 
- Legitimate admin script? → Allow-list and close
- Suspicious/malicious? → Proceed to containment

### Phase 2: Containment (5 minutes)

```
✓ Kill PowerShell process
  Command: Kill Process (PID: <pid>)
  
✓ Check for child processes spawned
  Review process tree, kill if malicious
  
✓ Block downloaded file (if any)
  Quarantine file, block hash
  
✓ Block C2 domain/IP (if network activity)
```

### Phase 3: Investigation (20 minutes)

**Analyze PowerShell Activity**:
```
Query: All PowerShell executions on this host (last 24h)
event_type:process_create AND process_name:powershell.exe 
AND hostname:<host> AND timestamp:[now-24h TO now]

Look for:
- Multiple encoded commands
- Download activity
- Persistence mechanisms
- Lateral movement attempts
```

**Check for Artifacts**:
- PSConsoleHost_history.txt
- PowerShell transcript logs (if enabled)
- Downloaded files in temp directories
- Registry Run keys added via PowerShell

**Identify Attack Chain**:
1. How was PowerShell launched? (phishing, exploit, etc.)
2. What did PowerShell download/execute?
3. What persistence was established?
4. What data was accessed?

### Phase 4: Eradication (15 minutes)

```
✓ Remove downloaded files/tools
✓ Remove persistence mechanisms
✓ Clear PowerShell history
✓ Update allow-lists/block-lists
```

**Recommend**:
- Enable PowerShell logging (module, script block, transcription)
- Implement Constrained Language Mode
- Use AppLocker/WDAC to restrict PowerShell

### Phase 5: Recovery

- Monitor for similar activity
- Update detection rules
- User awareness (if phishing vector)

---

## General Response Guidelines

### Response Time Objectives

| Severity | Alert Review | Containment | Investigation Complete |
|----------|-------------|-------------|----------------------|
| CRITICAL | <5 min | <10 min | <1 hour |
| HIGH | <15 min | <30 min | <4 hours |
| MEDIUM | <1 hour | <2 hours | <24 hours |
| LOW | <4 hours | <1 day | <1 week |

### Escalation Paths

**Tier 1 (SOC Analyst)**:
- Alert triage and initial investigation
- Execute standard containment actions
- Document findings

**Tier 2 (Senior Analyst)**:
- Complex investigations
- Custom detection rule creation
- Coordinate response actions

**Tier 3 (Incident Response Team)**:
- Major incidents (ransomware, data breach)
- Forensic analysis
- Executive communication

**Management Notification**:
- CRITICAL alerts: Immediate
- HIGH alerts with business impact: Within 1 hour
- All incidents: Daily summary

### Documentation Requirements

Every incident must document:
1. Alert details and severity
2. Initial triage findings
3. Containment actions taken
4. Investigation timeline
5. Root cause analysis
6. Eradication steps
7. Recovery verification
8. Lessons learned
9. Prevention recommendations

**Use the EDR case management system for all documentation**

---

**Document Version**: 1.0  
**Last Updated**: January 2026  
**Next Review**: Quarterly
