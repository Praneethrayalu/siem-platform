# Detection Engine Rules

This directory contains the Splunk configurations (`savedsearches.conf` and `macros.conf`) and documentation for the SIEM detection engine.

## Overview
There are 30 built-in rules mapped to the MITRE ATT&CK framework covering Windows, Linux, Network, Web, and Cloud logs.

## Triaging Guide

### 1. Brute Force (T1110)
- **Description**: Multiple failed login attempts detected.
- **False Positives**: Misconfigured service accounts, forgotten passwords.
- **Triage**: Check if the IP is internal or external. Correlate with successful logins.
- **Response**: Disable account if external success. Block source IP.

### 2. Mimikatz Execution (T1003)
- **Description**: Mimikatz credential dumping tool executed.
- **False Positives**: Security team testing.
- **Triage**: Check the parent process and user context. 
- **Response**: Immediate host isolation, revoke user credentials, kick off IR playbook.

### 3. Encoded PowerShell (T1059.001)
- **Description**: PowerShell executed with `-EncodedCommand` flag.
- **False Positives**: SCCM, legitimate admin scripts.
- **Triage**: Decode the Base64 payload and analyze the script intent.
- **Response**: Kill process, investigate parent process.

### 4. Ransomware File Extensions (T1486)
- **Description**: Files created with known ransomware extensions (`.encrypted`, `.locked`, `.wannacry`).
- **False Positives**: User intentionally renaming files (rare).
- **Triage**: Validate the host, check for shadow copy deletion (Event ID 4688 vssadmin.exe).
- **Response**: Isolate host immediately, start forensic collection playbook.

### 5. Suspicious Office Child Process (T1204.002)
- **Description**: MS Word/Excel spawning `cmd.exe` or `powershell.exe`.
- **False Positives**: Legacy macro-based workflows.
- **Triage**: Extract the document, analyze macros.
- **Response**: Quarantine file, scan host, block malicious domains contacted.

## Playbook Mapping
Many of these detections trigger automated SOAR playbooks:
- `Brute Force -> playbook_brute_force`
- `Mimikatz -> playbook_malware`
- `Ransomware -> playbook_ransomware`
- `Privilege Escalation -> playbook_privilege_escalation`
- `Lateral Movement -> playbook_lateral_movement`
