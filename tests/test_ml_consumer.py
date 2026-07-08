import pytest
import numpy as np
from unittest.mock import patch, MagicMock
from ml_engine.consumers.kafka_ml_consumer import extract_auth_features, process_event

def test_extract_auth_features():
    sample_log = {
        "timestamp": "2026-07-08T10:15:30",
        "user": "root",
        "src_ip": "192.168.1.50",
        "attempts": 5,
        "status": "failure",
        "protocol": "SSH"
    }
    
    features = extract_auth_features(sample_log)
    assert isinstance(features, np.ndarray)
    assert features.shape == (1, 10)
    
    # Check specific feature extractions
    # is_admin (idx 4) -> root is admin (1.0)
    assert features[0, 4] == 1.0
    # is_private ip (idx 5) -> 192.168.1.50 is private (1.0)
    assert features[0, 5] == 1.0
    # login success (idx 8) -> failure is 0.0
    assert features[0, 8] == 0.0
    # protocol ssh (idx 9) -> SSH is 1.0
    assert features[0, 9] == 1.0

@patch("ml_engine.consumers.kafka_ml_consumer.producer")
@patch("ml_engine.consumers.kafka_ml_consumer.requests.post")
def test_process_event_anomalous_auth(mock_post, mock_producer):
    sample_auth = {
        "timestamp": "2026-07-08T03:00:00",
        "user": "admin",
        "src_ip": "10.0.0.1",
        "attempts": 10,
        "status": "failure",
        "protocol": "SSH"
    }
    
    with patch("ml_engine.consumers.kafka_ml_consumer.autoencoder.score") as mock_score:
        mock_score.return_value = {"is_anomaly": True, "score": 0.95, "model": "Autoencoder"}
        process_event("auth_logs", sample_auth)
        
        # Verify kafka producer called
        mock_producer.produce.assert_called_once()
        
        # Verify webhook forwarded to Case Management API
        mock_post.assert_called_once()
        call_args = mock_post.call_args
        assert "http://localhost:8000/api/v1/incidents/webhook" in call_args[0][0]
        assert call_args[1]["json"]["severity"] == "high"
        assert call_args[1]["json"]["mitre_technique"] == "T1078"
