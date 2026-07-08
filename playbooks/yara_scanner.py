import yara
import os
from celery import shared_task
from config import logger
from integrations.notifications import SlackClient, JiraClient

slack_client = SlackClient()
jira_client = JiraClient()

def compile_yara_rules(rules_dir="yara"):
    filepaths = {}
    for root, _, files in os.walk(rules_dir):
        for file in files:
            if file.endswith(".yar") or file.endswith(".yara"):
                # Use a unique namespace for each file
                namespace = f"{os.path.basename(root)}_{file}"
                filepaths[namespace] = os.path.join(root, file)
    
    if not filepaths:
        logger.warning("No YARA rules found to compile.")
        return None
        
    try:
        rules = yara.compile(filepaths=filepaths)
        return rules
    except Exception as e:
        logger.error(f"Failed to compile YARA rules: {e}")
        return None

@shared_task(bind=True)
def playbook_yara_scan(self, incident_id: int, file_path: str):
    logger.info(f"Starting YARA Scan Playbook for Incident {incident_id} on file {file_path}")
    
    rules = compile_yara_rules()
    if not rules:
        return {"status": "failed", "reason": "Rule compilation failed"}
        
    if not os.path.exists(file_path):
        logger.error(f"File {file_path} does not exist.")
        return {"status": "failed", "reason": "File not found"}
        
    try:
        matches = rules.match(file_path)
        
        if matches:
            match_names = [match.rule for match in matches]
            logger.warning(f"YARA Matches found: {match_names}")
            
            # Notify
            slack_client.send_message(
                f":microscope: *YARA Match Alert* - Incident {incident_id}\n"
                f"File: `{file_path}`\n"
                f"Matches: {', '.join(match_names)}"
            )
            
            jira_client.create_issue(
                project_key="SOC",
                summary=f"YARA Match: {match_names[0]} in {os.path.basename(file_path)}",
                description=f"Automated YARA scan detected {match_names} in {file_path} for incident {incident_id}."
            )
            
            return {"status": "completed", "matches": match_names}
        else:
            logger.info("No YARA matches found.")
            return {"status": "completed", "matches": []}
            
    except Exception as exc:
        logger.error(f"YARA scan failed: {exc}")
        self.retry(exc=exc, countdown=60)
