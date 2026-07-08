# SOC Analyst Runbook

This runbook defines standard operating procedures for handling incidents surfaced by the SIEM platform.

## Shift Handoff
1. Review the **SOC Overview Dashboard** for unacknowledged critical/high alerts.
2. Check the Case Management API for active "Investigating" incidents.
3. Review Slack #soc-alerts channel for automated playbook failures.

## Incident Triage Workflow
1. **Acknowledge**: Open the incident in the Case Management system.
2. **Contextualize**: 
   - Check related `Evidence` attachments.
   - Run a Threat Hunt in Splunk using the source IP or username.
   - Check the VT/AbuseIPDB enrichment scores.
3. **Contain**: 
   - If a host is compromised, execute the network isolation script.
   - If an account is compromised, force an AD password reset and kill active sessions.
4. **Eradicate & Recover**:
   - Work with IT ops to re-image hosts or restore from backups.
5. **Post-Incident**:
   - Close the incident.
   - Ensure a final PDF report is generated and sent to management.

## Escalation Matrix
- **Tier 1 (Analyst)**: Initial triage, playbook verification, false positive closure.
- **Tier 2 (Engineer)**: Malware analysis, host isolation, custom Splunk query writing.
- **Tier 3 (Principal/IR)**: Threat hunting, wide-scale containment, communication with executives.
