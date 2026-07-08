from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import List

from database.session import get_db
from case_management import schemas, crud, deps
from database.models import User

router = APIRouter()

@router.post("/", response_model=schemas.IncidentResponse, status_code=status.HTTP_201_CREATED)
def create_incident(
    incident: schemas.IncidentCreate, 
    db: Session = Depends(get_db),
    current_user: User = Depends(deps.get_current_user)
):
    return crud.create_incident(db=db, incident=incident)

@router.post("/webhook", response_model=schemas.IncidentResponse, status_code=status.HTTP_201_CREATED)
def receive_webhook(
    webhook_data: schemas.WebhookAlertCreate, 
    db: Session = Depends(get_db)
):
    return crud.create_webhook_incident(db=db, webhook_data=webhook_data)


@router.get("/", response_model=List[schemas.IncidentResponse])
def read_incidents(
    skip: int = 0, 
    limit: int = 100, 
    db: Session = Depends(get_db),
    current_user: User = Depends(deps.get_current_user)
):
    incidents = crud.get_incidents(db, skip=skip, limit=limit)
    return incidents

@router.get("/{incident_id}", response_model=schemas.IncidentResponse)
def read_incident(
    incident_id: int, 
    db: Session = Depends(get_db),
    current_user: User = Depends(deps.get_current_user)
):
    db_incident = crud.get_incident(db, incident_id=incident_id)
    if db_incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return db_incident

@router.put("/{incident_id}", response_model=schemas.IncidentResponse)
def update_incident(
    incident_id: int, 
    incident_update: schemas.IncidentUpdate, 
    db: Session = Depends(get_db),
    current_user: User = Depends(deps.get_current_user)
):
    db_incident = crud.update_incident(db, incident_id=incident_id, incident_update=incident_update)
    if db_incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return db_incident

@router.post("/{incident_id}/evidence", response_model=schemas.EvidenceResponse, status_code=status.HTTP_201_CREATED)
def add_evidence(
    incident_id: int, 
    evidence: schemas.EvidenceCreate, 
    db: Session = Depends(get_db),
    current_user: User = Depends(deps.get_current_user)
):
    db_incident = crud.get_incident(db, incident_id=incident_id)
    if db_incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return crud.create_evidence(db=db, incident_id=incident_id, evidence=evidence)
