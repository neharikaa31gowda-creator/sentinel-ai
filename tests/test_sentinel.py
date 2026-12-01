from app.detection import anomaly_scores, classify, rule_engine, risk_score, score_rows
from app.synthetic import generate_synthetic_events

HEADERS = {"X-API-Key": "dev-key-change-me"}

def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"

def test_auth_required(client):
    assert client.get("/api/events").status_code == 401

def test_event_upload_validation(client, sample_event):
    # invalid port / negative bytes must be rejected with 422
    bad = {**sample_event, "port": 99999}
    assert client.post("/api/events", json=[bad], headers=HEADERS).status_code == 422
    bad2 = {**sample_event, "bytes": -5}
    assert client.post("/api/events", json=[bad2], headers=HEADERS).status_code == 422
    ok = client.post("/api/events", json=[sample_event], headers=HEADERS)
    assert ok.status_code == 200 and ok.json()["stored"] == 1

def test_upload_csv_validation(client):
    csv_body = b"timestamp,source_ip,user,event_type,host,bytes,failed_logins,port\n2026-06-01T10:00:00,10.0.0.5,alice,login,web-01,1200,0,443\n"
    r = client.post("/api/events/upload", files={"file": ("events.csv", csv_body, "text/csv")}, headers=HEADERS)
    assert r.status_code == 200 and r.json()["stored"] == 1
    bad = client.post("/api/events/upload", files={"file": ("x.txt", b"hello", "text/plain")}, headers=HEADERS)
    assert bad.status_code == 400

def test_rule_engine():
    rules = rule_engine({"timestamp": "2026-06-01T10:00:00", "failed_logins": 8, "bytes": 100, "port": 22})
    assert any(r["id"] == "R1" for r in rules)
    assert rule_engine({"timestamp": "2026-06-01T10:00:00", "failed_logins": 0, "bytes": 100, "port": 443}) == []

def test_anomaly_detection():
    rows = generate_synthetic_events(60, seed=99)
    scores = anomaly_scores(rows)
    assert len(scores) == 60 and all(0 <= s <= 1 for s in scores)
    # exfiltration rows should on average score more anomalous than normal rows
    ex = [s for r, s in zip(rows, scores) if r["threat_label"] == "exfiltration"]
    nm = [s for r, s in zip(rows, scores) if r["threat_label"] == "normal"]
    assert ex and nm and sum(ex) / len(ex) > sum(nm) / len(nm)

def test_classification():
    rows = generate_synthetic_events(60, seed=98)
    labels, probs = classify(rows)
    assert len(labels) == 60 and set(labels) <= {"brute_force", "exfiltration", "normal", "off_hours_access", "port_scan"}
    # brute-force rows should often be classified as brute_force
    bf = [l for r, l in zip(rows, labels) if r["threat_label"] == "brute_force"]
    assert bf.count("brute_force") >= len(bf) // 2

def test_risk_scoring():
    score, breakdown = risk_score(0.9, 0.9, "brute_force", [{"id": "R1", "description": "x"}])
    assert 70 <= score <= 100
    assert breakdown["rule_points"] == 15 and breakdown["predicted_label"] == "brute_force"
    low, _ = risk_score(0.1, 0.0, "normal", [])
    assert low < 40

def test_detection_and_incident_dedup(client):
    # 20 synthetic brute-force events from one IP -> detection should create ONE incident (dedup)
    from app.synthetic import generate_attack_sequence
    rows = generate_attack_sequence("brute_force", 20)
    client.post("/api/events", json=rows, headers=HEADERS)
    d = client.post("/api/detect", headers=HEADERS)
    assert d.status_code == 200 and d.json()["scored"] >= 20
    inc = client.get("/api/incidents", headers=HEADERS).json()["incidents"]
    assert len(inc) == 1, inc
    assert inc[0]["event_count"] >= 10 and inc[0]["source_ip"] == "203.0.113.99"

def test_triage_workflow_and_audit(client):
    from app.synthetic import generate_attack_sequence
    client.post("/api/events", json=generate_attack_sequence("exfiltration", 10), headers=HEADERS)
    client.post("/api/detect", headers=HEADERS)
    inc = client.get("/api/incidents", headers=HEADERS).json()["incidents"][0]
    r = client.patch(f"/api/incidents/{inc['id']}", json={"status": "investigating", "assignee": "neharika", "notes": "checking host"}, headers=HEADERS)
    assert r.status_code == 200 and r.json()["status"] == "investigating" and r.json()["assignee"] == "neharika"
    detail = client.get(f"/api/incidents/{inc['id']}", headers=HEADERS).json()
    assert any(a["action"] == "triage_update" for a in detail["audit_trail"])
    bad = client.patch(f"/api/incidents/{inc['id']}", json={"status": "bogus"}, headers=HEADERS)
    assert bad.status_code == 422

def test_assistant_citations(client):
    r = client.post("/api/assistant/ask", json={"question": "What should I do about a brute-force login attack?"}, headers=HEADERS)
    assert r.status_code == 200
    body = r.json()
    assert "KB-001" in body["citations"], body
    assert body["recommended_actions"] and body["retrieval_based"] is True

def test_simulation_is_synthetic_only(client):
    r = client.post("/api/simulate", json={"attack_type": "port_scan", "count": 10}, headers=HEADERS)
    assert r.status_code == 200
    assert "synthetic only" in r.json()["simulation"]
    assert all(e["is_synthetic"] for e in r.json()["events"])
