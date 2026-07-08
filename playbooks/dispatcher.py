from sqlalchemy.orm import Session
from database.models import Incident, Alert, ResponseAction
from config import logger
from playbooks.tasks import (
    playbook_brute_force,
    playbook_malware,
    playbook_ransomware,
    playbook_privilege_escalation,
    playbook_lateral_movement
)
from playbooks.yara_scanner import playbook_yara_scan

def dispatch_playbooks_for_incident(db: Session, incident: Incident, alert: Alert = None):
    """
    Evaluates incident and alert telemetry, matching against MITRE techniques or rules
    to automatically trigger asynchronous SOAR Celery tasks.
    """
    logger.info(f"Evaluating SOAR playbooks for Incident #{incident.id} (MITRE: {incident.mitre_technique})")
    
    # Extract telemetry from alert or incident
    source_ip = None
    destination_ip = None
    target_user = None
    hostname = None
    file_hash = None
    
    if alert:
        source_ip = alert.source_ip
        destination_ip = alert.destination_ip
        hostname = alert.hostname
        
    technique = (incident.mitre_technique or "").upper()
    title_upper = (incident.title or "").upper()
    desc_upper = (incident.description or "").upper()
    
    dispatched = []
    
    # 1. Brute Force (T1110)
    if "T1110" in technique or "BRUTE FORCE" in title_upper or "LOGIN" in title_upper:
        src = source_ip or "0.0.0.0"
        usr = target_user or "unknown_user"
        try:
            playbook_brute_force.delay(incident.id, src, usr)
            dispatched.append(("block_ip / brute_force_remediation", f"Dispatched brute force playbook for IP {src}"))
        except Exception as e:
            logger.error(f"Failed to dispatch brute force playbook: {e}")
            dispatched.append(("brute_force_remediation", f"Dispatch failed: {e}"))
            
    # 2. Malware / Malicious Hash (T1204, T1203, or malware in title)
    if any(t in technique for t in ["T1204", "T1203", "T1059"]) or any(k in title_upper for k in ["MALWARE", "VIRUS", "POWERSHELL", "MIMIKATZ"]):
        f_hash = file_hash or "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        host = hostname or "unknown_host"
        try:
            playbook_malware.delay(incident.id, f_hash, host)
            dispatched.append(("quarantine / malware_remediation", f"Dispatched malware playbook for host {host}"))
        except Exception as e:
            logger.error(f"Failed to dispatch malware playbook: {e}")
            
    # 3. Ransomware (T1486)
    if "T1486" in technique or any(k in title_upper for k in ["RANSOMWARE", "ENCRYPTED", "LOCKED", "WANNACRY"]):
        host = hostname or "unknown_host"
        try:
            playbook_ransomware.delay(incident.id, host)
            dispatched.append(("isolate_host / ransomware_containment", f"Dispatched emergency ransomware isolation for host {host}"))
        except Exception as e:
            logger.error(f"Failed to dispatch ransomware playbook: {e}")

    # 4. Privilege Escalation (T1078, T1068, T1548)
    if any(t in technique for t in ["T1078", "T1068", "T1548", "T1003"]) or any(k in title_upper for k in ["PRIVILEGE", "ROOT", "SUDOERS", "LSASS"]):
        usr = target_user or "root"
        host = hostname or "unknown_host"
        try:
            playbook_privilege_escalation.delay(incident.id, usr, host)
            dispatched.append(("audit_user / priv_esc_response", f"Dispatched priv esc playbook for user {usr}"))
        except Exception as e:
            logger.error(f"Failed to dispatch priv esc playbook: {e}")
            
    # 5. Lateral Movement (T1021, T1569, T1047)
    if any(t in technique for t in ["T1021", "T1569", "T1047"]) or any(k in title_upper for k in ["LATERAL", "PSEXEC", "WMI", "RDP"]):
        src = source_ip or "unknown_source"
        dest = destination_ip or "unknown_dest"
        try:
            playbook_lateral_movement.delay(incident.id, src, dest)
            dispatched.append(("network_contain / lateral_movement_response", f"Dispatched lateral movement playbook from {src} to {dest}"))
        except Exception as e:
            logger.error(f"Failed to dispatch lateral movement playbook: {e}")
            
    # Record response actions in database
    for action_type, details in dispatched:
        try:
            db_action = ResponseAction(
                incident_id=incident.id,
                action_type=action_type,
                status="dispatched",
                details=details
            )
            db.add(db_action)
            db.commit()
        except Exception as e:
            logger.error(f"Failed to log ResponseAction: {e}")
            db.rollback()
            
    return len(dispatched)
