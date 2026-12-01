"""ML detection + transparent rule engine + explainable risk scoring.

Models are trained on labelled SYNTHETIC data (app.synthetic) — no external
threat-intel feeds. IsolationForest finds numeric outliers; LogisticRegression
classifies the threat type from the same numeric features.
"""
import math
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler

from app.synthetic import COMMON_PORTS, generate_synthetic_events

FEATURES = ["log_bytes", "failed_logins", "hour", "port", "is_unusual_port",
            "is_login_failure", "is_data_transfer", "is_connection_attempt"]
LABELS = ["brute_force", "exfiltration", "normal", "off_hours_access", "port_scan"]

def build_features(rows):
    """rows: list of dicts with timestamp/bytes/failed_logins/port. Returns DataFrame."""
    df = pd.DataFrame(rows)
    if df.empty:
        return pd.DataFrame(columns=FEATURES)
    ts = pd.to_datetime(df["timestamp"])
    df["hour"] = ts.dt.hour
    df["log_bytes"] = np.log1p(df["bytes"].astype(float))
    df["is_unusual_port"] = (~df["port"].astype(int).isin(COMMON_PORTS)).astype(int)
    df["is_login_failure"] = (df["event_type"] == "login_failure").astype(int)
    df["is_data_transfer"] = (df["event_type"] == "data_transfer").astype(int)
    df["is_connection_attempt"] = (df["event_type"] == "connection_attempt").astype(int)
    df["failed_logins"] = df["failed_logins"].astype(int)
    df["port"] = df["port"].astype(int)
    return df[FEATURES].fillna(0)

_models = None

def get_models():
    """Train (once, cached) on 800 labelled synthetic events. Deterministic seed."""
    global _models
    if _models is not None:
        return _models
    rows = generate_synthetic_events(800, seed=123)
    X = build_features(rows)
    y = pd.Series([r["threat_label"] for r in rows])
    scaler = StandardScaler()
    Xs = scaler.fit_transform(X)
    iso = IsolationForest(contamination=0.12, random_state=42, n_estimators=150)
    # Fit the anomaly model on NORMAL events only (one-class): attacks then
    # stand out as outliers instead of being absorbed into the baseline.
    iso.fit(Xs[y.values == "normal"])
    clf = LogisticRegression(max_iter=1000)
    clf.fit(Xs, y)
    _models = {"scaler": scaler, "iso": iso, "clf": clf, "classes": list(clf.classes_)}
    return _models

def anomaly_scores(rows):
    """Return list of 0..1 scores (higher = more anomalous) for each row."""
    m = get_models()
    X = build_features(rows)
    if X.empty:
        return []
    Xs = m["scaler"].transform(X)
    decision = m["iso"].decision_function(Xs)  # higher = more normal
    # decision is tightly clustered near 0, so rescale it before mapping to 0..1
    scores = [float(min(1.0, max(0.0, 0.5 - 2 * d))) for d in decision]
    return scores

def classify(rows):
    """Return (labels, probabilities) per row from LogisticRegression."""
    m = get_models()
    X = build_features(rows)
    if X.empty:
        return [], []
    Xs = m["scaler"].transform(X)
    probs = m["clf"].predict_proba(Xs)
    labels = [str(m["classes"][int(i)]) for i in probs.argmax(axis=1)]
    max_probs = [float(p.max()) for p in probs]
    return labels, max_probs

# ---- Rule engine (transparent, auditable) ----
def rule_engine(ev):
    """ev: dict. Returns list of fired rules {id, description}."""
    rules = []
    try:
        hour = pd.to_datetime(ev["timestamp"]).hour
    except Exception:
        hour = 12
    if int(ev.get("failed_logins", 0)) >= 5:
        rules.append({"id": "R1", "description": ">=5 failed logins (possible brute force)"})
    if int(ev.get("bytes", 0)) > 5_000_000:
        rules.append({"id": "R2", "description": "Bytes > 5,000,000 (possible exfiltration)"})
    if int(ev.get("port", 443)) not in COMMON_PORTS:
        rules.append({"id": "R3", "description": "Unusual destination port"})
    if hour < 6 or hour > 22:
        rules.append({"id": "R4", "description": "Off-hours access (00:00-06:00 or after 22:00)"})
    if int(ev.get("failed_logins", 0)) >= 2 and int(ev.get("port", 443)) not in COMMON_PORTS:
        rules.append({"id": "R5", "description": "Failed logins + unusual port combined"})
    return rules

def risk_score(anomaly, threat_prob, predicted_label, rules):
    """0-100 explainable score: anomaly 30pts + model threat prob 40pts + rules 15pts each (max 30)."""
    rule_pts = min(len(rules), 2) * 15
    # threat_prob is the classifier's confidence in a non-normal label
    model_pts = round(40 * float(threat_prob), 1)
    anomaly_pts = round(30 * float(anomaly), 1)
    total = int(round(min(100, anomaly_pts + model_pts + rule_pts)))
    return total, {
        "anomaly_points": anomaly_pts,
        "model_points": model_pts,
        "rule_points": rule_pts,
        "predicted_label": predicted_label,
        "rules_fired": [r["id"] for r in rules],
    }

def score_rows(rows):
    """Score a list of event dicts. Returns list of dicts with all ML outputs."""
    if not rows:
        return []
    anomalies = anomaly_scores(rows)
    labels, probs = classify(rows)
    out = []
    for ev, anom, label, prob in zip(rows, anomalies, labels, probs):
        rules = rule_engine(ev)
        threat_prob = 0.0 if label == "normal" else float(prob)
        # If classifier says normal but rules/anomaly are strong, threat_prob reflects that
        if label == "normal":
            threat_prob = min(0.9, max(0.0, anom - 0.3))
        score, breakdown = risk_score(anom, threat_prob, label, rules)
        out.append({
            **ev,
            "anomaly_score": round(float(anom), 3),
            "predicted_label": label,
            "model_probability": round(float(prob), 3),
            "threat_probability": round(float(threat_prob), 3),
            "rules_fired": rules,
            "risk_score": score,
            "risk_breakdown": breakdown,
        })
    return out
