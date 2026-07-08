from confluent_kafka import Consumer, KafkaError
import json
import requests
from elasticsearch import Elasticsearch
from config import settings, logger

# Initialize connections
es = Elasticsearch(["http://localhost:9200"])
SPLUNK_HEC_URL = "http://localhost:8088/services/collector/event"
SPLUNK_HEC_TOKEN = "Splunk-HEC-Token-Placeholder"

conf = {
    'bootstrap.servers': 'localhost:9092',
    'group.id': 'siem-log-router',
    'auto.offset.reset': 'earliest'
}

consumer = Consumer(conf)
consumer.subscribe(['windows_logs', 'network_logs', 'auth_logs'])

def send_to_splunk(topic, event_data):
    payload = {
        "index": "main",
        "sourcetype": topic,
        "event": event_data
    }
    headers = {"Authorization": f"Splunk {SPLUNK_HEC_TOKEN}"}
    try:
        requests.post(SPLUNK_HEC_URL, headers=headers, json=payload, verify=False)
    except Exception as e:
        logger.error(f"Failed to send to Splunk: {e}")

def send_to_elastic(topic, event_data):
    try:
        es.index(index=f"siem-{topic}", document=event_data)
    except Exception as e:
        logger.error(f"Failed to send to Elasticsearch: {e}")

def run_consumer():
    logger.info("Starting Kafka Consumer (Routing to Splunk & Elastic)...")
    try:
        while True:
            msg = consumer.poll(1.0)
            if msg is None:
                continue
            if msg.error():
                if msg.error().code() == KafkaError._PARTITION_EOF:
                    continue
                else:
                    logger.error(msg.error())
                    break
                    
            topic = msg.topic()
            data = json.loads(msg.value().decode('utf-8'))
            
            # Dual-routing
            send_to_splunk(topic, data)
            send_to_elastic(topic, data)
            
    except KeyboardInterrupt:
        logger.info("Stopping consumer...")
    finally:
        consumer.close()

if __name__ == "__main__":
    run_consumer()
