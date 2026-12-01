from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, Field, field_validator

class EventIn(BaseModel):
    timestamp: datetime
    source_ip: str = Field(..., min_length=7, max_length=45)
    user: str = Field(..., min_length=1, max_length=100)
    event_type: str = Field(..., min_length=1, max_length=100)
    host: str = Field(..., min_length=1, max_length=100)
    bytes: int = Field(..., ge=0)
    failed_logins: int = Field(..., ge=0)
    port: int = Field(..., ge=1, le=65535)
    is_synthetic: bool = True
    threat_label: Optional[str] = None

class EventOut(EventIn):
    id: int
    anomaly_score: Optional[float] = None
    risk_score: Optional[float] = None
    predicted_label: Optional[str] = None
    rules_fired: Optional[str] = None

class IncidentUpdate(BaseModel):
    status: Optional[str] = None
    assignee: Optional[str] = None
    notes: Optional[str] = None
    @field_validator("status")
    @classmethod
    def _status(cls, v):
        if v is not None and v not in ("open", "investigating", "contained", "resolved"):
            raise ValueError("status must be open/investigating/contained/resolved")
        return v

class AssistantAsk(BaseModel):
    question: str = Field(..., min_length=1, max_length=1000)
    event_id: Optional[int] = None
    incident_id: Optional[int] = None

class SimulateIn(BaseModel):
    attack_type: str = Field("brute_force", pattern="^(brute_force|exfiltration|port_scan)$")
    count: int = Field(20, ge=1, le=100)
