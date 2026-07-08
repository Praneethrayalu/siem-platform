from confluent_kafka import Consumer, Producer, KafkaError
import json
import numpy as np
import requests
from datetime import datetime
from ml_engine.models.isolation_forest import RareProcessDetector
from ml_engine.models.xgboost_beacon import BeaconingDetector
from ml_engine.models.autoencoder import UserAnomalyAutoencoder
from config import logger, settings

# Initialize Models
iforest = RareProcessDetector()
xgb_model = BeaconingDetector()
autoencoder = UserAnomalyAutoencoder()

# Kafka config
consumer_conf = {
    'bootstrap.servers': 'localhost:9092',
    'group.id': 'siem-ml-engine',
    'auto.offset.reset': 'latest'
}
producer_conf = {
    'bootstrap.servers': 'localhost:9092',
    'client.id': 'siem-ml-engine-producer'
}

consumer = Consumer(consumer_conf)
consumer.subscribe(['windows_logs', 'network_logs', 'auth_logs'])
producer = Producer(producer_conf)

def extract_auth_features(data: dict) -> np.ndarray:
    """
    Extracts a 10-dimensional feature vector deterministically from authentication telemetry.
    """
    ts_str = data.get("timestamp", "")
    try:
        dt = datetime.fromisoformat(ts_str) if ts_str else datetime.utcnow()
    except Exception:
        dt = datetime.utcnow()
        
    hour_feat = dt.hour / 24.0
    day_feat = dt.weekday() / 7.0
    is_weekend = 1.0 if dt.weekday() >= 5 else 0.0
    
    user = str(data.get("user") or data.get("username") or "")
    user_len = min(len(user), 20) / 20.0
    is_admin = 1.0 if user.lower() in ["root", "admin", "administrator", "system"] else 0.0
    
    ip = str(data.get("src_ip") or data.get("ip") or "0.0.0.0")
    is_private = 1.0 if (ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("172.16.")) else 0.0
    try:
        first_octet = int(ip.split(".")[0]) / 255.0
    except Exception:
        first_octet = 0.5
        
    attempts = min(int(data.get("attempts", 1)), 10) / 10.0
    success = 1.0 if str(data.get("status", "success")).lower() == "success" else 0.0
    proto_risk = 1.0 if data.get("protocol") in ["SSH", "RDP"] else 0.2
    
    return np.array([[hour_feat, day_feat, is_weekend, user_len, is_admin, is_private, first_octet, attempts, success, proto_risk]])

def process_event(topic, data):
    ml_result = None
    
    try:
        if topic == 'windows_logs' and data.get("EventCode") in [1, 4688]:
            features = {"name_length": len(data.get("message", "")), "arg_length": 5, "host_frequency": 0.01}
            ml_result = iforest.score(features)
            ml_result["model"] = "IsolationForest"
            
        elif topic == 'network_logs':
            features = {"bytes_out": data.get("bytes_out", 0), "bytes_in": 100, "duration": 3600, "iat_variance": 0.5}
            ml_result = xgb_model.score(features)
            ml_result["model"] = "XGBoost"
            
        elif topic == 'auth_logs':
            features = extract_auth_features(data)
            ml_result = autoencoder.score(features)
            ml_result["model"] = "Autoencoder"

        # If anomalous, send to ml_events topic AND trigger SIEM case webhook
        if ml_result and (ml_result.get("is_anomaly") or ml_result.get("is_beacon")):
            enriched_event = {**data, "ml_enrichment": ml_result}
            try:
                producer.produce("ml_events", value=json.dumps(enriched_event))
            except Exception as prod_err:
                logger.warning(f"Kafka produce error: {prod_err}")
                
            logger.info(f"Anomaly detected by {ml_result['model']}: {ml_result}")
            
            # Forward to Case Management Webhook API
            alert_payload = {
                "title": f"ML Anomaly: {ml_result['model']} Detection",
                "description": f"AI Engine detected anomalous behavior in topic '{topic}'. Details: {ml_result}",
                "severity": "high",
                "mitre_technique": "T1071" if topic == 'network_logs' else ("T1078" if topic == 'auth_logs' else "T1059"),
                "source_ip": str(data.get("src_ip") or data.get("source_ip") or data.get("IpAddress") or ""),
                "hostname": str(data.get("host") or data.get("hostname") or ""),
                "user": str(data.get("user") or data.get("username") or data.get("TargetUserName") or ""),
                "raw_log": json.dumps(data)
            }
            try:
                requests.post("http://localhost:8000/api/v1/incidents/webhook", json=alert_payload, timeout=3)
            except Exception as req_err:
                logger.debug(f"Could not forward ML alert to webhook API (API may be offline in standalone test): {req_err}")
            
    except Exception as e:
        logger.error(f"ML Scoring Error: {e}")

def run_ml_consumer():
    logger.info("Starting ML Engine Kafka Consumer...")
    try:
        while True:
            msg = consumer.poll(1.0)
            if msg is None: continue
            if msg.error():
                if msg.error().code() == KafkaError._PARTITION_EOF: continue
                logger.error(msg.error())
                break
                
            topic = msg.topic()
            data = json.loads(msg.value().decode('utf-8'))
            
            process_event(topic, data)
            producer.poll(0)
    except KeyboardInterrupt:
        logger.info("Stopping ML consumer...")
    finally:
        consumer.close()
        producer.flush()

if __name__ == "__main__":
    run_ml_consumer()
