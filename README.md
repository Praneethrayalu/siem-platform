# Enterprise SIEM & SOAR Platform

This repository contains a production-grade Security Information and Event Management (SIEM) and Security Orchestration, Automation, and Response (SOAR) platform.

## Features
- **SIEM Engine**: 30+ MITRE ATT&CK mapped detection rules (SPL) built for Splunk.
- **SOAR Engine**: Python/Celery automated playbooks for Brute Force, Malware, Ransomware, and more.
- **Case Management**: FastAPI based incident tracking, evidence collection, and API.
- **Threat Intelligence**: Integrations with VirusTotal, AbuseIPDB, and AlienVault OTX.
- **Dashboards**: Executive Splunk XML dashboards.
- **Automated Reporting**: PDF generation via Jinja2/pdfkit.

## Quick Start
1. Clone the repository.
2. Run `docker-compose up -d`.
3. Access FastAPI Case Management at `http://localhost:8000/docs`.
4. Access Splunk at `http://localhost:8080`.

## Architecture
See `docs/Architecture.md`.

## Detections
See `detections/README.md`.
