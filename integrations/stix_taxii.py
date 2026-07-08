from taxii2client.v20 import Server, Collection
from config import logger

class TAXIIClient:
    def __init__(self, discover_url="https://limo.anomali.com/api/v1/taxii2/feeds/", user="guest", password="guest"):
        self.discover_url = discover_url
        self.user = user
        self.password = password
        self.server = None

    def connect(self):
        try:
            self.server = Server(self.discover_url, user=self.user, password=self.password)
            logger.info(f"Connected to TAXII Server: {self.server.title}")
        except Exception as e:
            logger.error(f"Failed to connect to TAXII server: {e}")

    def fetch_iocs(self, collection_title="Limo - Malware Domains"):
        if not self.server:
            self.connect()
            
        if not self.server:
            return []

        # Find the collection
        target_collection = None
        for api_root in self.server.api_roots:
            for collection in api_root.collections:
                if collection_title in collection.title:
                    target_collection = collection
                    break
        
        if not target_collection:
            logger.error(f"Collection {collection_title} not found.")
            return []
            
        try:
            # Get STIX bundle
            bundle = target_collection.get_objects()
            iocs = []
            for obj in bundle.get("objects", []):
                if obj.get("type") == "indicator":
                    iocs.append(obj.get("pattern"))
            
            logger.info(f"Fetched {len(iocs)} IOCs from {collection_title}")
            return iocs
        except Exception as e:
            logger.error(f"Failed to fetch objects: {e}")
            return []
