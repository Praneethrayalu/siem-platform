from sqlalchemy.orm import Session
from datetime import datetime, timedelta
from database.models import User, Incident, Alert, Evidence, ResponseAction
from . import schemas
from .security import get_password_hash
from playbooks.dispatcher import dispatch_playbooks_for_incident

# --- Users ---
def get_user(db: Session, user_id: int):
    return db.query(User).filter(User.id == user_id).first()

def get_user_by_username(db: Session, username: str):
    return db.query(User).filter(User.username == username).first()

def create_user(db: Session, user: schemas.UserCreate):
    hashed_password = get_password_hash(user.password)
    db_user = User(
        username=user.username,
        email=user.email,
        hashed_password=hashed_password,
        role=user.role
    )
    db.add(db_user)
    db.commit()
    db.refresh(db_user)
    return db_user

# --- Incidents ---
def get_incident(db: Session, incident_id: int):
    return db.query(Incident).filter(Incident.id == incident_id).first()

def get_incidents(db: Session, skip: int = 0, limit: int = 100):
    return db.query(Incident).offset(skip).limit(limit).all()

def create_incident(db: Session, incident: schemas.IncidentCreate):
    db_incident = Incident(
        title=incident.title,
        description=incident.description,
        severity=incident.severity,
        status=incident.status,
        mitre_technique=incident.mitre_technique
    )
    db.add(db_incident)
    db.commit()
    db.refresh(db_incident)
    
    # Create associated alerts
    first_alert = None
    if incident.alerts:
        for idx, alert in enumerate(incident.alerts):
            db_alert = Alert(**alert.dict(), incident_id=db_incident.id)
            db.add(db_alert)
            if idx == 0:
                first_alert = db_alert
        db.commit()
        db.refresh(db_incident)
        
    dispatch_playbooks_for_incident(db, db_incident, first_alert)
    return db_incident

def create_webhook_incident(db: Session, webhook_data: schemas.WebhookAlertCreate):
    res = webhook_data.result or {}
    
    title = webhook_data.title or webhook_data.search_name or res.get("search_name") or "Automated SIEM Alert"
    description = webhook_data.description or res.get("Description") or res.get("description") or "Automated alert from detection engine"
    
    sev_raw = str(webhook_data.severity or res.get("Severity") or res.get("severity") or "low").lower()
    if sev_raw not in ["low", "medium", "high", "critical"]:
        sev_raw = "low"
        
    mitre = webhook_data.mitre_technique or res.get("MITRE") or res.get("mitre_technique") or res.get("mitre")
    source_ip = webhook_data.source_ip or res.get("IpAddress") or res.get("src_ip") or res.get("source_ip")
    dest_ip = webhook_data.destination_ip or res.get("dest_ip") or res.get("destination_ip")
    hostname = webhook_data.hostname or res.get("hostname") or res.get("host")
    user = webhook_data.user or res.get("TargetUserName") or res.get("user") or res.get("username")
    file_hash = webhook_data.file_hash or res.get("file_hash") or res.get("hash")
    raw_log = webhook_data.raw_log or res.get("raw") or str(res) if res else None
    rule_name = webhook_data.rule_name or title

    # Deduplication Window: Check last 15 minutes for open incident with same MITRE or Title
    time_threshold = datetime.utcnow() - timedelta(minutes=15)
    query = db.query(Incident).filter(
        Incident.status == "open",
        Incident.created_at >= time_threshold
    )
    if mitre:
        query = query.filter(Incident.mitre_technique == mitre)
    else:
        query = query.filter(Incident.title == title)
        
    existing_incident = query.first()
    
    if existing_incident:
        target_incident = existing_incident
    else:
        target_incident = Incident(
            title=title,
            description=description,
            severity=sev_raw,
            status="open",
            mitre_technique=mitre
        )
        db.add(target_incident)
        db.commit()
        db.refresh(target_incident)
        
    # Create alert record attached to incident
    db_alert = Alert(
        incident_id=target_incident.id,
        rule_name=rule_name,
        raw_log=raw_log,
        source_ip=source_ip,
        destination_ip=dest_ip,
        hostname=hostname
    )
    db.add(db_alert)
    db.commit()
    db.refresh(target_incident)
    
    # Trigger SOAR automation
    dispatch_playbooks_for_incident(db, target_incident, db_alert)
    
    return target_incident


def update_incident(db: Session, incident_id: int, incident_update: schemas.IncidentUpdate):
    db_incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if db_incident:
        update_data = incident_update.dict(exclude_unset=True)
        for key, value in update_data.items():
            setattr(db_incident, key, value)
        db.commit()
        db.refresh(db_incident)
    return db_incident

def delete_incident(db: Session, incident_id: int):
    db_incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if db_incident:
        db.delete(db_incident)
        db.commit()
    return db_incident

# --- Evidence ---
def create_evidence(db: Session, incident_id: int, evidence: schemas.EvidenceCreate):
    db_evidence = Evidence(**evidence.dict(), incident_id=incident_id)
    db.add(db_evidence)
    db.commit()
    db.refresh(db_evidence)
    return db_evidence

# --- Response Actions ---
def create_response_action(db: Session, incident_id: int, action: schemas.ResponseActionBase):
    db_action = ResponseAction(**action.dict(), incident_id=incident_id)
    db.add(db_action)
    db.commit()
    db.refresh(db_action)
    return db_action
