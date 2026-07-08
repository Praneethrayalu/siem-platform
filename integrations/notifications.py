from .base import BaseAPIClient
from config import settings
from requests.auth import HTTPBasicAuth

class SlackClient(BaseAPIClient):
    def __init__(self):
        super().__init__(base_url="")
        self.webhook_url = settings.SLACK_WEBHOOK_URL

    def send_message(self, text: str, blocks: list = None):
        if not self.webhook_url:
            return {"status": "disabled"}
            
        payload = {"text": text}
        if blocks:
            payload["blocks"] = blocks
            
        return self._make_request("POST", self.webhook_url, json=payload)

class JiraClient(BaseAPIClient):
    def __init__(self):
        super().__init__(base_url=settings.JIRA_URL)
        self.auth = HTTPBasicAuth(settings.JIRA_USERNAME, settings.JIRA_API_TOKEN)
        
    def create_issue(self, project_key: str, summary: str, description: str, issue_type: str = "Task"):
        if not settings.JIRA_URL or not settings.JIRA_API_TOKEN:
            return {"id": "10001", "key": f"{project_key}-101", "self": "http://localhost/jira/issue/10001", "status": "simulated"}
        payload = {
            "fields": {
                "project": {"key": project_key},
                "summary": summary,
                "description": description,
                "issuetype": {"name": issue_type}
            }
        }
        return self._make_request("POST", "/rest/api/2/issue", json=payload, auth=self.auth)

    def transition_issue(self, issue_key: str, transition_id: str):
        if not settings.JIRA_URL or not settings.JIRA_API_TOKEN:
            return {"status": "simulated_transition"}
        payload = {
            "transition": {"id": transition_id}
        }
        return self._make_request("POST", f"/rest/api/2/issue/{issue_key}/transitions", json=payload, auth=self.auth)

