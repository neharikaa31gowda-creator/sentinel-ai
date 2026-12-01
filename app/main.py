"""Sentinel AI — Autonomous Cybersecurity Operations Platform (synthetic-data demo).

FastAPI app. All detection is local (scikit-learn on synthetic data).
Auth: X-API-Key header, key from SENTINEL_API_KEY (default dev-only key).
/health is public; all /api/* endpoints require the key.
"""
import csv
import io
import json
import os
from datetime import datetime, timedelta
from typing import List, Optional

from fastapi import Depends, FastAPI, File, Header, HTTPException, UploadFile, WebSocket
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session

from app import models
from app.assistant import ask as assistant_ask
from app.database import get_db, init_db
from app.detection import rule_engine, score_rows
from app.schemas import AssistantAsk, EventIn, IncidentUpdate, SimulateIn
from app.synthetic import generate_attack_sequence, generate_synthetic_events

API_KEY = os.getenv("SENTINEL_API_KEY", "dev-key-change-me")
app = FastAPI(title="Sentinel AI", version="0.1.0",
              description="Autonomous SOC demo — local ML detection on synthetic logs only.")
init_db()

def require_key(x_api_key: Optional[str] = Header(default=None)):
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Missing or invalid X-API-Key header")
    return True

def event_to_dict(e):
    return {"id": e.id, "timestamp": e.timestamp.isoformat(), "source_ip": e.source_ip,
            "user": e.user, "event_type": e.event_type, "host": e.host, "bytes": e.bytes,
            "failed_logins": e.failed_logins, "port": e.port, "is_synthetic": bool(e.is_synthetic),
            "threat_label": e.threat_label, "anomaly_score": e.anomaly_score,
            "risk_score": e.risk_score, "predicted_label": e.predicted_label,
            "rules_fired": e.rules_fired}

def incident_to_dict(i):
    return {"id": i.id, "source_ip": i.source_ip, "threat_type": i.threat_type,
            "status": i.status, "assignee": i.assignee, "notes": i.notes,
            "risk_score": i.risk_score, "event_count": i.event_count,
            "first_seen": i.first_seen.isoformat(), "last_seen": i.last_seen.isoformat(),
            "created_at": i.created_at.isoformat(), "updated_at": i.updated_at.isoformat()}

def _audit(db, incident_id, action, detail="", actor="system"):
    db.add(models.IncidentAudit(incident_id=incident_id, action=action, actor=actor, detail=detail))

def _maybe_create_incident(db, scored, actor="system"):
    """Auto-create incidents for risk>=70, dedup by source_ip+threat within 6h."""
    created, linked = [], []
    for s in scored:
        if s["risk_score"] is None or s["risk_score"] < 70:
            continue
        threat = s["predicted_label"] or "unknown"
        ts = datetime.fromisoformat(s["timestamp"]) if isinstance(s["timestamp"], str) else s["timestamp"]
        window_start = ts - timedelta(hours=6)
        existing = (db.query(models.Incident)
                    .filter(models.Incident.source_ip == s["source_ip"],
                            models.Incident.threat_type == threat,
                            models.Incident.status != "resolved",
                            models.Incident.last_seen >= window_start)
                    .order_by(models.Incident.last_seen.desc()).first())
        if existing:
            existing.event_count += 1
            existing.last_seen = max(existing.last_seen, ts)
            existing.risk_score = max(existing.risk_score, s["risk_score"])
            existing.updated_at = datetime.utcnow()
            _audit(db, existing.id, "event_linked", f"Linked high-risk event risk={s['risk_score']}")
            linked.append(existing.id)
        else:
            inc = models.Incident(source_ip=s["source_ip"], threat_type=threat, status="open",
                                  risk_score=s["risk_score"], event_count=1,
                                  first_seen=ts, last_seen=ts)
            db.add(inc); db.flush()
            _audit(db, inc.id, "created", f"Auto-created from event risk={s['risk_score']} label={threat}")
            created.append(inc.id)
    db.commit()
    return created, linked

def _store_events(db, rows):
    stored = []
    for r in rows:
        e = models.Event(timestamp=r["timestamp"] if isinstance(r["timestamp"], datetime) else datetime.fromisoformat(str(r["timestamp"])),
                         source_ip=r["source_ip"], user=r["user"], event_type=r["event_type"],
                         host=r["host"], bytes=int(r["bytes"]), failed_logins=int(r["failed_logins"]),
                         port=int(r["port"]), is_synthetic=bool(r.get("is_synthetic", True)),
                         threat_label=r.get("threat_label"))
        db.add(e); stored.append(e)
    db.commit()
    for e in stored:
        db.refresh(e)
    return stored

def _score_and_persist(db, events):
    rows = [event_to_dict(e) for e in events]
    scored = score_rows(rows)
    for e, s in zip(events, scored):
        e.anomaly_score = s["anomaly_score"]; e.risk_score = s["risk_score"]
        e.predicted_label = s["predicted_label"]
        e.rules_fired = json.dumps(s["rules_fired"])
    db.commit()
    return scored

@app.get("/health")
def health():
    return {"status": "ok", "service": "sentinel-ai", "version": "0.1.0",
            "detection": "local scikit-learn on synthetic data", "threat_intel": "none — local KB only"}

@app.get("/api/stats", dependencies=[Depends(require_key)])
def stats(db: Session = Depends(get_db)):
    total = db.query(models.Event).count()
    incidents = db.query(models.Incident).count()
    open_inc = db.query(models.Incident).filter(models.Incident.status != "resolved").count()
    high = db.query(models.Event).filter(models.Event.risk_score >= 70).count()
    from sqlalchemy import func
    dist = {"low (0-39)": 0, "medium (40-69)": 0, "high (70-100)": 0}
    for (r,) in db.query(models.Event.risk_score).filter(models.Event.risk_score.isnot(None)).all():
        if r < 40: dist["low (0-39)"] += 1
        elif r < 70: dist["medium (40-69)"] += 1
        else: dist["high (70-100)"] += 1
    by_label = {k: v for k, v in db.query(models.Event.predicted_label, func.count()).filter(models.Event.predicted_label.isnot(None)).group_by(models.Event.predicted_label).all()}
    return {"total_events": total, "total_incidents": incidents, "open_incidents": open_inc,
            "high_risk_events": high, "risk_distribution": dist, "by_predicted_label": by_label}

@app.get("/api/events", dependencies=[Depends(require_key)])
def list_events(limit: int = 100, offset: int = 0, source_ip: Optional[str] = None,
                min_risk: Optional[float] = None, predicted_label: Optional[str] = None,
                db: Session = Depends(get_db)):
    q = db.query(models.Event)
    if source_ip: q = q.filter(models.Event.source_ip == source_ip)
    if min_risk is not None: q = q.filter(models.Event.risk_score >= min_risk)
    if predicted_label: q = q.filter(models.Event.predicted_label == predicted_label)
    total = q.count()
    rows = q.order_by(models.Event.id.desc()).offset(offset).limit(min(limit, 500)).all()
    return {"total": total, "events": [event_to_dict(e) for e in rows]}

@app.post("/api/events", dependencies=[Depends(require_key)])
def add_events(events: List[EventIn], db: Session = Depends(get_db)):
    if not events or len(events) > 1000:
        raise HTTPException(status_code=400, detail="Provide 1-1000 events")
    stored = _store_events(db, [e.model_dump() for e in events])
    return {"stored": len(stored), "ids": [e.id for e in stored]}

@app.post("/api/events/upload", dependencies=[Depends(require_key)])
async def upload_events(file: UploadFile = File(...), db: Session = Depends(get_db)):
    name = (file.filename or "").lower()
    raw = await file.read()
    try:
        if name.endswith(".csv"):
            reader = csv.DictReader(io.StringIO(raw.decode("utf-8")))
            rows = []
            for r in reader:
                rows.append({"timestamp": r["timestamp"], "source_ip": r["source_ip"], "user": r["user"],
                             "event_type": r["event_type"], "host": r["host"], "bytes": int(r["bytes"]),
                             "failed_logins": int(r["failed_logins"]), "port": int(r["port"]),
                             "is_synthetic": r.get("is_synthetic", "true").lower() in ("true", "1"),
                             "threat_label": r.get("threat_label") or None})
        elif name.endswith(".json"):
            data = json.loads(raw.decode("utf-8"))
            if isinstance(data, dict): data = data.get("events", [])
            rows = [EventIn(**item).model_dump() for item in data]
        else:
            raise HTTPException(status_code=400, detail="Upload a .json or .csv file")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Could not parse file: {exc}")
    if not rows:
        raise HTTPException(status_code=422, detail="File contained no events")
    try:
        validated = [EventIn(**r).model_dump() for r in rows]
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Validation failed: {exc}")
    stored = _store_events(db, validated)
    return {"stored": len(stored), "ids": [e.id for e in stored]}

@app.post("/api/events/generate", dependencies=[Depends(require_key)])
def generate_events(count: int = 200, seed: int = 42, db: Session = Depends(get_db)):
    if count < 1 or count > 5000:
        raise HTTPException(status_code=400, detail="count must be 1-5000")
    rows = generate_synthetic_events(count, seed=seed)
    stored = _store_events(db, [EventIn(**{k: v for k, v in r.items() if k in EventIn.model_fields}).model_dump() for r in rows])
    # keep ground-truth labels for training/evaluation visibility
    for e, r in zip(stored, rows):
        e.threat_label = r["threat_label"]
    db.commit()
    return {"stored": len(stored), "synthetic": True, "note": "Synthetic data only — labelled for demo/evaluation."}

@app.post("/api/detect", dependencies=[Depends(require_key)])
def run_detection(db: Session = Depends(get_db)):
    events = db.query(models.Event).filter(models.Event.risk_score.is_(None)).order_by(models.Event.id).all()
    if not events:
        events = db.query(models.Event).order_by(models.Event.id.desc()).limit(500).all()
    scored = _score_and_persist(db, events)
    created, linked = _maybe_create_incident(db, scored)
    return {"scored": len(scored), "incidents_created": created, "incidents_linked": linked,
            "results": scored[:100]}

@app.get("/api/feed", dependencies=[Depends(require_key)])
def feed(since_id: int = 0, limit: int = 50, db: Session = Depends(get_db)):
    rows = (db.query(models.Event).filter(models.Event.id > since_id)
            .order_by(models.Event.id).limit(min(limit, 100)).all())
    return {"events": [event_to_dict(e) for e in rows], "latest_id": rows[-1].id if rows else since_id}

@app.post("/api/feed/tick", dependencies=[Depends(require_key)])
def feed_tick(count: int = 3, db: Session = Depends(get_db)):
    """Generate a few fresh synthetic events (live-feed simulation) and score them."""
    import random
    rows = generate_synthetic_events(count, seed=random.randint(1, 10**9))
    stored = _store_events(db, [EventIn(**{k: v for k, v in r.items() if k in EventIn.model_fields}).model_dump() for r in rows])
    for e, r in zip(stored, rows):
        e.threat_label = r["threat_label"]
    db.commit()
    scored = _score_and_persist(db, stored)
    _maybe_create_incident(db, scored)
    return {"generated": len(scored), "events": scored}

@app.post("/api/simulate", dependencies=[Depends(require_key)])
def simulate(payload: SimulateIn, db: Session = Depends(get_db)):
    rows = generate_attack_sequence(payload.attack_type, payload.count)
    stored = _store_events(db, [EventIn(**{k: v for k, v in r.items() if k in EventIn.model_fields}).model_dump() for r in rows])
    for e, r in zip(stored, rows):
        e.threat_label = r["threat_label"]
    db.commit()
    scored = _score_and_persist(db, stored)
    created, linked = _maybe_create_incident(db, scored)
    return {"simulation": "synthetic only — no real network touched, no real attack run",
            "attack_type": payload.attack_type, "generated": len(scored),
            "incidents_created": created, "incidents_linked": linked, "events": scored}

@app.get("/api/incidents", dependencies=[Depends(require_key)])
def list_incidents(status: Optional[str] = None, db: Session = Depends(get_db)):
    q = db.query(models.Incident)
    if status: q = q.filter(models.Incident.status == status)
    return {"incidents": [incident_to_dict(i) for i in q.order_by(models.Incident.updated_at.desc()).all()]}

@app.get("/api/incidents/{incident_id}", dependencies=[Depends(require_key)])
def get_incident(incident_id: int, db: Session = Depends(get_db)):
    inc = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if not inc: raise HTTPException(status_code=404, detail="Incident not found")
    audit = db.query(models.IncidentAudit).filter(models.IncidentAudit.incident_id == incident_id).order_by(models.IncidentAudit.id).all()
    d = incident_to_dict(inc)
    d["audit_trail"] = [{"action": a.action, "actor": a.actor, "detail": a.detail, "created_at": a.created_at.isoformat()} for a in audit]
    return d

@app.patch("/api/incidents/{incident_id}", dependencies=[Depends(require_key)])
def update_incident(incident_id: int, patch: IncidentUpdate, db: Session = Depends(get_db)):
    inc = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if not inc: raise HTTPException(status_code=404, detail="Incident not found")
    changes = []
    if patch.status is not None and patch.status != inc.status:
        changes.append(f"status {inc.status} -> {patch.status}"); inc.status = patch.status
    if patch.assignee is not None:
        changes.append(f"assignee -> {patch.assignee}"); inc.assignee = patch.assignee
    if patch.notes is not None:
        changes.append("notes updated"); inc.notes = patch.notes
    inc.updated_at = datetime.utcnow()
    _audit(db, inc.id, "triage_update", "; ".join(changes) or "no change", actor="analyst")
    db.commit()
    return incident_to_dict(inc)

@app.post("/api/assistant/ask", dependencies=[Depends(require_key)])
def assistant(payload: AssistantAsk, db: Session = Depends(get_db)):
    context = ""
    if payload.event_id:
        e = db.query(models.Event).filter(models.Event.id == payload.event_id).first()
        if e: context = f"Event: {e.event_type} from {e.source_ip} risk={e.risk_score} predicted={e.predicted_label} failed_logins={e.failed_logins} bytes={e.bytes} port={e.port}."
    if payload.incident_id:
        inc = db.query(models.Incident).filter(models.Incident.id == payload.incident_id).first()
        if inc: context += f" Incident: {inc.threat_type} from {inc.source_ip} status={inc.status} risk={inc.risk_score}."
    result = assistant_ask(payload.question, context=context)
    result["retrieval_based"] = True
    result["note"] = "Retrieval over a local knowledge base — not a generative LLM."
    return result

@app.websocket("/ws/feed")
async def ws_feed(ws: WebSocket):
    await ws.accept()
    try:
        await ws.send_json({"type": "info", "message": "Live feed is polling-based in the dashboard; this socket sends a snapshot."})
        await ws.close()
    except Exception:
        pass

# Static frontend (served last so API routes take precedence)
_static = os.path.join(os.path.dirname(__file__), "..", "static")
if os.path.isdir(_static):
    app.mount("/static", StaticFiles(directory=_static), name="static")

@app.get("/")
def index():
    return FileResponse(os.path.join(_static, "index.html"))
