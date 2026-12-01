from datetime import datetime
from sqlalchemy import Column, DateTime, Float, Integer, String, Text
from app.database import Base

class Event(Base):
    __tablename__ = "events"
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, nullable=False)
    source_ip = Column(String(45), nullable=False, index=True)
    user = Column(String(100), nullable=False)
    event_type = Column(String(100), nullable=False)
    host = Column(String(100), nullable=False)
    bytes = Column(Integer, nullable=False, default=0)
    failed_logins = Column(Integer, nullable=False, default=0)
    port = Column(Integer, nullable=False, default=443)
    is_synthetic = Column(Integer, nullable=False, default=1)  # 1 = synthetic/labelled demo data
    threat_label = Column(String(50), nullable=True)  # ground-truth label for synthetic data only
    anomaly_score = Column(Float, nullable=True)
    risk_score = Column(Float, nullable=True)
    predicted_label = Column(String(50), nullable=True)
    rules_fired = Column(Text, nullable=True)  # JSON list
    created_at = Column(DateTime, default=datetime.utcnow)

class Incident(Base):
    __tablename__ = "incidents"
    id = Column(Integer, primary_key=True, index=True)
    source_ip = Column(String(45), nullable=False, index=True)
    threat_type = Column(String(50), nullable=False)
    status = Column(String(30), nullable=False, default="open")  # open/investigating/contained/resolved
    assignee = Column(String(100), nullable=True)
    notes = Column(Text, nullable=True, default="")
    risk_score = Column(Float, nullable=False, default=0)
    event_count = Column(Integer, nullable=False, default=1)
    first_seen = Column(DateTime, nullable=False)
    last_seen = Column(DateTime, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow)

class IncidentAudit(Base):
    __tablename__ = "incident_audit"
    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, nullable=False, index=True)
    action = Column(String(100), nullable=False)
    actor = Column(String(100), nullable=False, default="system")
    detail = Column(Text, nullable=True, default="")
    created_at = Column(DateTime, default=datetime.utcnow)
