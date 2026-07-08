# Platform Architecture

The SIEM/SOAR platform uses a microservices approach to ensure scalability and reliability.

## 1. Data Ingestion (Splunk)
- Universal Forwarders collect logs from endpoints (Sysmon, Windows Event Logs) and servers (auth.log, syslog, apache).
- Network sensors (Zeek/Suricata) forward PCAPs and protocol metadata.
- Splunk parses, normalizes, and indexes these logs into appropriate sourcetypes (`windows_logs`, `linux_logs`, `network_logs`, `web_logs`).

## 2. Detection Engine
- Runs as Scheduled Searches in Splunk (defined in `savedsearches.conf`).
- On detection, a webhook payload is fired containing the `incident_id`, `source_ip`, `user`, and `raw_log`.

## 3. Case Management API (FastAPI)
- Receives webhooks from Splunk.
- Stores incident metadata in PostgreSQL using SQLAlchemy.
- Provides REST APIs for SOC Analysts to query incidents, add notes, and upload evidence.

## 4. SOAR Workers (Celery & Redis)
- Triggered by the API upon specific incident types (e.g., Ransomware).
- Python workers pick up tasks from Redis.
- They execute playbooks, integrating with Threat Intelligence (VT, AbuseIPDB), ticketing (Jira), and notifications (Slack).
