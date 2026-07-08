import pytest
from fastapi.testclient import TestClient
from unittest.mock import patch
from case_management.main import app
from database.session import get_db
from database.models import Base, Incident, Alert, ResponseAction
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# Set up test database
SQLALCHEMY_DATABASE_URL = "sqlite:///./test_webhook.db"
engine = create_engine(SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False})
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base.metadata.create_all(bind=engine)

def override_get_db():
    try:
        db = TestingSessionLocal()
        yield db
    finally:
        db.close()

app.dependency_overrides[get_db] = override_get_db
client = TestClient(app)

@pytest.fixture(autouse=True)
def clean_db():
    db = TestingSessionLocal()
    for table in reversed(Base.metadata.sorted_tables):
        db.execute(table.delete())
    db.commit()
    db.close()

@patch("playbooks.dispatcher.playbook_brute_force")
def test_webhook_ingestion_and_dispatch(mock_brute_force):
    payload = {
        "search_name": "Brute Force - Multiple Failed Logins",
        "result": {
            "TargetUserName": "admin",
            "IpAddress": "192.168.1.100",
            "count": "15",
            "Severity": "high",
            "MITRE": "T1110",
            "Description": "Multiple failed login attempts detected."
        }
    }
    
    response = client.post("/api/v1/incidents/webhook", json=payload)
    assert response.status_code == 201
    data = response.json()
    assert data["title"] == "Brute Force - Multiple Failed Logins"
    assert data["mitre_technique"] == "T1110"
    assert data["severity"] == "high"
    assert len(data["alerts"]) == 1
    assert data["alerts"][0]["source_ip"] == "192.168.1.100"
    
    # Verify SOAR playbook was dispatched
    mock_brute_force.delay.assert_called_once()
    
    # Verify ResponseAction recorded in DB
    db = TestingSessionLocal()
    actions = db.query(ResponseAction).filter(ResponseAction.incident_id == data["id"]).all()
    assert len(actions) == 1
    assert actions[0].action_type == "block_ip / brute_force_remediation"
    db.close()

@patch("playbooks.dispatcher.playbook_brute_force")
def test_webhook_deduplication(mock_brute_force):
    payload = {
        "search_name": "Brute Force - Multiple Failed Logins",
        "result": {
            "TargetUserName": "admin",
            "IpAddress": "192.168.1.100",
            "Severity": "high",
            "MITRE": "T1110",
            "Description": "First alert."
        }
    }
    
    # Send first alert
    resp1 = client.post("/api/v1/incidents/webhook", json=payload)
    assert resp1.status_code == 201
    inc_id_1 = resp1.json()["id"]
    
    # Send second identical alert within 15 mins
    payload["result"]["Description"] = "Second alert."
    resp2 = client.post("/api/v1/incidents/webhook", json=payload)
    assert resp2.status_code == 201
    inc_id_2 = resp2.json()["id"]
    
    # Assert same incident returned (deduplicated)
    assert inc_id_1 == inc_id_2
    
    # Verify that incident in DB now has 2 alerts attached
    db = TestingSessionLocal()
    incident = db.query(Incident).filter(Incident.id == inc_id_1).first()
    assert len(incident.alerts) == 2
    db.close()

@patch("playbooks.dispatcher.playbook_malware")
def test_malware_playbook_dispatch(mock_malware):
    payload = {
        "title": "Malware Detected by EDR",
        "severity": "critical",
        "mitre_technique": "T1204",
        "hostname": "workstation-01",
        "file_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    }
    
    response = client.post("/api/v1/incidents/webhook", json=payload)
    assert response.status_code == 201
    data = response.json()
    assert data["mitre_technique"] == "T1204"
    
    mock_malware.delay.assert_called_once_with(data["id"], payload["file_hash"], payload["hostname"])
