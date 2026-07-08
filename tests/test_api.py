import pytest
from fastapi.testclient import TestClient
from case_management.main import app
from database.session import get_db
from database.models import Base
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# Set up test database
SQLALCHEMY_DATABASE_URL = "sqlite:///./test.db"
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

def test_health_check():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "version": "1.0.0"}

def test_register_user():
    response = client.post(
        "/api/v1/auth/register",
        json={"username": "testuser", "email": "test@example.com", "password": "testpassword", "role": "admin"}
    )
    assert response.status_code == 201
    assert response.json()["username"] == "testuser"

def test_login_user():
    response = client.post(
        "/api/v1/auth/login",
        data={"username": "testuser", "password": "testpassword"}
    )
    assert response.status_code == 200
    assert "access_token" in response.json()
    return response.json()["access_token"]

def test_create_incident():
    token = test_login_user()
    response = client.post(
        "/api/v1/incidents/",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "title": "Test Brute Force",
            "description": "Detected multiple failed logins",
            "severity": "high",
            "status": "open",
            "mitre_technique": "T1110",
            "alerts": []
        }
    )
    assert response.status_code == 201
    assert response.json()["title"] == "Test Brute Force"
