# Threat Hunting Guide

This module contains SPL queries and methodology for proactive threat hunting. Unlike the Detection Engine which runs on a cron schedule, threat hunts are manually executed by analysts to find anomalies that evade deterministic rules.

## Hunt 1: Encoded PowerShell (T1059.001)
**Hypothesis**: Adversaries are using encoded or obfuscated PowerShell to execute commands while avoiding basic string matching.
**SPL Query**:
```spl
`windows_logs` EventCode=4104 
| eval ScriptBlockLength=len(ScriptBlockText)
| where ScriptBlockLength > 1000
| regex ScriptBlockText="(?i)[a-zA-Z0-9+/]{100,}={0,2}"
| stats count by Computer, User, ScriptBlockText
```
**Investigation Steps**: Decode the base64, check for download cradles (`Net.WebClient`, `Invoke-WebRequest`).

## Hunt 2: Rare Processes (T1059)
**Hypothesis**: Attackers drop custom malware binaries with unique names not seen broadly in the enterprise.
**SPL Query**:
```spl
`windows_logs` EventCode=1 
| stats count, values(Computer) as Hosts, dc(Computer) as HostCount by Image 
| where count < 5 AND HostCount < 3
| sort count
```
**Investigation Steps**: Look at the file path. Is it in `C:\Users\*\AppData\Local\Temp` or `C:\ProgramData`? Submit hash to VirusTotal.

## Hunt 3: Lateral Movement via PsExec (T1569.002)
**Hypothesis**: Admins or attackers are using PsExec to move laterally, bypassing RDP.
**SPL Query**:
```spl
`windows_logs` EventCode=5145 ShareName="*\\IPC$" RelativeTargetName="*psexecsvc*"
| stats count by src_ip, dest_ip, user
```
**Investigation Steps**: Ensure this isn't an approved admin jump box. Check subsequent EventCode 4688 on the destination machine.

## Hunt 4: Excessive Failed Logins from Single Source (T1110)
**Hypothesis**: A distributed brute force is occurring below the detection threshold for a single account.
**SPL Query**:
```spl
`windows_logs` EventCode=4625
| bucket _time span=1h
| stats dc(TargetUserName) as UniqueUsersTargeted, count as TotalFailed by _time, IpAddress
| where UniqueUsersTargeted > 20
```
**Investigation Steps**: Check if the IP belongs to a known proxy, VPN, or scanner. If not, block the IP immediately.

## Hunt 5: Long Connections to Rare Destinations (T1071.001)
**Hypothesis**: C2 beaconing or exfiltration occurring over a long, continuous connection to an unknown IP.
**SPL Query**:
```spl
`network_logs` 
| stats sum(bytes_out) as BytesOut, sum(bytes_in) as BytesIn, duration by src_ip, dest_ip, dest_port
| where duration > 3600 AND dest_port IN (80, 443, 53)
| sort - duration
```
**Investigation Steps**: Analyze the destination IP reputation using AlienVault OTX.
