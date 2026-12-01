import os, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from app.database import Base
from app.main import app, get_db

TEST_DB = os.path.join(tempfile.mkdtemp(prefix="sentinel_test_"), "test.db")
engine = create_engine(f"sqlite:///{TEST_DB}", connect_args={"check_same_thread": False})
TestingSession = sessionmaker(bind=engine)
Base.metadata.create_all(bind=engine)

def override_db():
    db = TestingSession()
    try:
        yield db
    finally:
        db.close()

app.dependency_overrides[get_db] = override_db
HEADERS = {"X-API-Key": "dev-key-change-me"}

@pytest.fixture()
def client():
    # clean tables between tests
    from app import models
    with TestingSession() as db:
        db.query(models.IncidentAudit).delete(); db.query(models.Incident).delete(); db.query(models.Event).delete(); db.commit()
    return TestClient(app)

@pytest.fixture()
def sample_event():
    return {"timestamp": "2026-06-01T10:00:00", "source_ip": "10.0.0.5", "user": "alice",
            "event_type": "login", "host": "web-01", "bytes": 1200, "failed_logins": 0, "port": 443}
