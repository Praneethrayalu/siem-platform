from pydantic import BaseModel, EmailStr, Field
from typing import Optional, List, Dict, Any
from datetime import datetime
from database.models import SeverityEnum, StatusEnum, RoleEnum

# --- Token Schemas ---
class Token(BaseModel):
    access_token: str
    token_type: str

class TokenData(BaseModel):
    username: Optional[str] = None

# --- User Schemas ---
class UserBase(BaseModel):
    username: str
    email: EmailStr
    role: RoleEnum = RoleEnum.analyst
    is_active: bool = True

class UserCreate(UserBase):
    password: str

class UserResponse(UserBase):
    id: int
    created_at: datetime
    
    class Config:
        from_attributes = True

# --- Alert Schemas ---
class AlertBase(BaseModel):
    rule_name: str
    raw_log: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    hostname: Optional[str] = None

class AlertCreate(AlertBase):
    pass

class AlertResponse(AlertBase):
    id: int
    incident_id: int
    created_at: datetime
    
    class Config:
        from_attributes = True

# --- Evidence Schemas ---
class EvidenceBase(BaseModel):
    evidence_type: str
    file_path: str
    description: Optional[str] = None

class EvidenceCreate(EvidenceBase):
    pass

class EvidenceResponse(EvidenceBase):
    id: int
    incident_id: int
    uploaded_at: datetime
    
    class Config:
        from_attributes = True

# --- Response Action Schemas ---
class ResponseActionBase(BaseModel):
    action_type: str
    status: str
    details: Optional[str] = None

class ResponseActionResponse(ResponseActionBase):
    id: int
    incident_id: int
    executed_at: datetime
    
    class Config:
        from_attributes = True

# --- Incident Schemas ---
class IncidentBase(BaseModel):
    title: str
    description: Optional[str] = None
    severity: SeverityEnum = SeverityEnum.low
    status: StatusEnum = StatusEnum.open
    mitre_technique: Optional[str] = None

class IncidentCreate(IncidentBase):
    alerts: Optional[List[AlertCreate]] = []

class IncidentUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[SeverityEnum] = None
    status: Optional[StatusEnum] = None
    mitre_technique: Optional[str] = None

class IncidentResponse(IncidentBase):
    id: int
    created_at: datetime
    updated_at: Optional[datetime] = None
    alerts: List[AlertResponse] = []
    evidence: List[EvidenceResponse] = []
    responses: List[ResponseActionResponse] = []
    
    class Config:
        from_attributes = True

# --- Webhook Schemas ---
class WebhookAlertCreate(BaseModel):
    title: Optional[str] = None
    search_name: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[str] = None
    mitre_technique: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    hostname: Optional[str] = None
    user: Optional[str] = None
    file_hash: Optional[str] = None
    raw_log: Optional[str] = None
    result: Optional[Dict[str, Any]] = None
    rule_name: Optional[str] = None

class SplunkWebhookPayload(BaseModel):
    search_name: Optional[str] = None
    sid: Optional[str] = None
    owner: Optional[str] = None
    result: Optional[Dict[str, Any]] = None
    results_link: Optional[str] = None

