from .base import BaseAPIClient
from config import settings, logger

class VirusTotalClient(BaseAPIClient):
    def __init__(self):
        super().__init__(base_url="https://www.virustotal.com/api/v3")
        self.headers = {
            "x-apikey": settings.VIRUSTOTAL_API_KEY
        }

    def get_ip_report(self, ip_address: str):
        if not settings.VIRUSTOTAL_API_KEY:
            logger.warning("VIRUSTOTAL_API_KEY not set. Returning simulated report.")
            return {"data": {"attributes": {"last_analysis_stats": {"malicious": 2}}}}
        return self._make_request("GET", f"/ip_addresses/{ip_address}", headers=self.headers)

    def get_domain_report(self, domain: str):
        if not settings.VIRUSTOTAL_API_KEY:
            return {"data": {"attributes": {"last_analysis_stats": {"malicious": 1}}}}
        return self._make_request("GET", f"/domains/{domain}", headers=self.headers)

    def get_file_report(self, file_hash: str):
        if not settings.VIRUSTOTAL_API_KEY:
            logger.warning(f"VIRUSTOTAL_API_KEY not set. Returning simulated report for hash {file_hash}.")
            return {"data": {"attributes": {"last_analysis_stats": {"malicious": 8}}}}
        return self._make_request("GET", f"/files/{file_hash}", headers=self.headers)


class AbuseIPDBClient(BaseAPIClient):
    def __init__(self):
        super().__init__(base_url="https://api.abuseipdb.com/api/v2")
        self.headers = {
            "Key": settings.ABUSEIPDB_API_KEY,
            "Accept": "application/json"
        }

    def check_ip(self, ip_address: str, max_age_in_days: int = 90):
        if not settings.ABUSEIPDB_API_KEY:
            logger.warning(f"ABUSEIPDB_API_KEY not set. Returning simulated score for IP {ip_address}.")
            return {"data": {"abuseConfidenceScore": 75, "ipAddress": ip_address}}
        params = {
            "ipAddress": ip_address,
            "maxAgeInDays": max_age_in_days
        }
        return self._make_request("GET", "/check", headers=self.headers, params=params)


class AlienVaultOTXClient(BaseAPIClient):
    def __init__(self):
        super().__init__(base_url="https://otx.alienvault.com/api/v1")
        self.headers = {
            "X-OTX-API-KEY": settings.ALIENVAULT_API_KEY
        }

    def get_ip_reputation(self, ip_address: str):
        if not settings.ALIENVAULT_API_KEY:
            return {"reputation": 5, "indicator": ip_address}
        return self._make_request("GET", f"/indicators/IPv4/{ip_address}/reputation", headers=self.headers)
        
    def get_domain_reputation(self, domain: str):
        if not settings.ALIENVAULT_API_KEY:
            return {"reputation": 2, "indicator": domain}
        return self._make_request("GET", f"/indicators/domain/{domain}/reputation", headers=self.headers)

