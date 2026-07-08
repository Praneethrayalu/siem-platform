from celery import shared_task
from config import logger, settings
from integrations.threat_intel import VirusTotalClient, AbuseIPDBClient
from integrations.notifications import SlackClient, JiraClient
import time

# Initialize clients
vt_client = VirusTotalClient()
abuseipdb_client = AbuseIPDBClient()
slack_client = SlackClient()
jira_client = JiraClient()

@shared_task(bind=True, max_retries=3)
def playbook_brute_force(self, incident_id: int, source_ip: str, target_user: str):
    logger.info(f"Starting Brute Force Playbook for Incident {incident_id}")
    try:
        # Step 1: Check IP Reputation
        ip_report = abuseipdb_client.check_ip(source_ip)
        risk_score = ip_report.get("data", {}).get("abuseConfidenceScore", 0)
        
        # Step 2: Notify Slack
        slack_client.send_message(
            f":warning: *Brute Force Alert* - Incident {incident_id}\n"
            f"User: `{target_user}`\n"
            f"Source IP: `{source_ip}` (Risk Score: {risk_score}/100)"
        )
        
        # Step 3: Create Jira Ticket
        if risk_score > 50:
            jira_client.create_issue(
                project_key="SOC",
                summary=f"Automated Block: High Risk IP {source_ip}",
                description=f"Incident {incident_id} detected brute force from {source_ip} targeting {target_user}."
            )
            logger.info(f"High risk IP {source_ip}. Action required to block.")
            
        return {"status": "completed", "risk_score": risk_score}
    except Exception as exc:
        logger.error(f"Playbook failed: {exc}")
        self.retry(exc=exc, countdown=60)

@shared_task(bind=True, max_retries=3)
def playbook_malware(self, incident_id: int, file_hash: str, hostname: str):
    logger.info(f"Starting Malware Playbook for Incident {incident_id}")
    try:
        # Step 1: Check File Hash in VirusTotal
        vt_report = vt_client.get_file_report(file_hash)
        stats = vt_report.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        
        # Step 2: Notify Slack
        slack_client.send_message(
            f":biohazard_sign: *Malware Alert* - Incident {incident_id}\n"
            f"Host: `{hostname}`\n"
            f"Hash: `{file_hash}`\n"
            f"VT Malicious Score: {malicious}"
        )
        
        # Step 3: Create Jira Ticket if highly malicious
        if malicious > 5:
            jira_client.create_issue(
                project_key="SOC",
                summary=f"Host Isolation Required: {hostname}",
                description=f"Malware detected on {hostname}. Hash: {file_hash}. VT Score: {malicious}."
            )
            logger.info(f"Malware playbook recommends isolation for {hostname}.")
            
        return {"status": "completed", "malicious_score": malicious}
    except Exception as exc:
        logger.error(f"Playbook failed: {exc}")
        self.retry(exc=exc, countdown=60)

@shared_task(bind=True)
def playbook_ransomware(self, incident_id: int, hostname: str):
    logger.info(f"Starting Ransomware Playbook for Incident {incident_id}")
    # High priority actions:
    # 1. Isolate machine
    slack_client.send_message(f":rotating_light: *RANSOMWARE ALERT* - Incident {incident_id}\nHost: `{hostname}`\nImmediate action required!")
    jira_client.create_issue(
        project_key="SOC",
        summary=f"CRITICAL: Ransomware on {hostname}",
        description="Ransomware behavior detected. Immediate network isolation required.",
        issue_type="Bug"
    )
    return {"status": "completed", "action": "isolation_requested"}

@shared_task(bind=True)
def playbook_privilege_escalation(self, incident_id: int, target_user: str, hostname: str):
    logger.info(f"Starting Privilege Escalation Playbook for Incident {incident_id}")
    slack_client.send_message(
        f":shield: *Privilege Escalation Alert* - Incident {incident_id}\n"
        f"Host: `{hostname}`\n"
        f"User: `{target_user}`"
    )
    return {"status": "completed"}

@shared_task(bind=True)
def playbook_lateral_movement(self, incident_id: int, source_host: str, dest_host: str):
    logger.info(f"Starting Lateral Movement Playbook for Incident {incident_id}")
    slack_client.send_message(
        f":footprints: *Lateral Movement Alert* - Incident {incident_id}\n"
        f"Source: `{source_host}`\n"
        f"Destination: `{dest_host}`"
    )
    return {"status": "completed"}
