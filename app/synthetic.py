"""Clearly labelled SYNTHETIC log generator. No real network data, no real attacks.

Patterns injected (with ground-truth labels):
- normal: ordinary daytime traffic, common ports, low bytes / few failures
- brute_force: many failed logins from one IP, often off-hours
- exfiltration: very large byte counts to an unusual port
- port_scan: many events from one IP across many unusual ports, low bytes
- off_hours_access: legitimate-looking login at 02:00-05:00 (anomaly, low threat)
"""
import random
from datetime import datetime, timedelta

USERS = ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi"]
HOSTS = ["web-01", "web-02", "db-01", "app-01", "vpn-01", "file-01"]
COMMON_PORTS = [22, 53, 80, 443, 3389]
UNUSUAL_PORTS = [4444, 5555, 8080, 9001, 1337, 31337, 6667]

def _ip(rng, prefix=None):
    if prefix:
        return f"{prefix}.{rng.randint(1, 254)}"
    return f"10.{rng.randint(0, 9)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"

def generate_synthetic_events(n=2000, seed=42, start=None):
    rng = random.Random(seed)
    start = start or (datetime.utcnow() - timedelta(days=7))
    events = []
    # Mix: 70% normal, 10% brute_force, 8% exfiltration, 7% port_scan, 5% off_hours
    labels = (["normal"] * 70 + ["brute_force"] * 10 + ["exfiltration"] * 8
              + ["port_scan"] * 7 + ["off_hours_access"] * 5)
    for i in range(n):
        label = rng.choice(labels)
        ts = start + timedelta(minutes=rng.randint(0, 7 * 24 * 60))
        ev = {
            "timestamp": ts.isoformat(),
            "source_ip": _ip(rng),
            "user": rng.choice(USERS),
            "event_type": "login",
            "host": rng.choice(HOSTS),
            "bytes": rng.randint(500, 200_000),
            "failed_logins": rng.randint(0, 2),
            "port": rng.choice(COMMON_PORTS),
            "is_synthetic": True,
            "threat_label": label,
        }
        if label == "brute_force":
            ev.update(source_ip=_ip(rng, "203.0.113"), event_type="login_failure",
                      failed_logins=rng.randint(6, 40), bytes=rng.randint(500, 5000),
                      port=22, timestamp=(start + timedelta(minutes=rng.randint(0, 7*24*60))).isoformat())
        elif label == "exfiltration":
            ev.update(event_type="data_transfer", bytes=rng.randint(8_000_000, 80_000_000),
                      port=rng.choice(UNUSUAL_PORTS), failed_logins=0)
        elif label == "port_scan":
            ev.update(event_type="connection_attempt", port=rng.choice(UNUSUAL_PORTS),
                      bytes=rng.randint(100, 2000), failed_logins=rng.randint(0, 1))
        elif label == "off_hours_access":
            # force hour 02-05
            ts2 = ts.replace(hour=rng.randint(2, 5))
            ev.update(timestamp=ts2.isoformat(), event_type="login", port=443)
        events.append(ev)
    # Make brute-force / port-scan IPs repeat so dedup + grouping is visible
    return events

def generate_attack_sequence(attack_type="brute_force", count=20, seed=7):
    """Synthetic attack sequence for the simulation endpoint. Never touches a real network."""
    rng = random.Random(seed)
    now = datetime.utcnow()
    src = "203.0.113.99"  # TEST-NET-3 documentation IP — never a real host
    events = []
    for i in range(count):
        base = {
            "timestamp": (now - timedelta(minutes=count - i)).isoformat(),
            "source_ip": src, "user": rng.choice(USERS), "host": "web-01",
            "is_synthetic": True,
        }
        if attack_type == "brute_force":
            base.update(event_type="login_failure", bytes=rng.randint(400, 3000),
                        failed_logins=rng.randint(5, 12), port=22, threat_label="brute_force")
        elif attack_type == "exfiltration":
            base.update(event_type="data_transfer", bytes=rng.randint(10_000_000, 50_000_000),
                        failed_logins=0, port=4444, threat_label="exfiltration")
        elif attack_type == "port_scan":
            base.update(event_type="connection_attempt", bytes=rng.randint(100, 1500),
                        failed_logins=0, port=rng.choice(UNUSUAL_PORTS), threat_label="port_scan")
        else:
            base.update(event_type="login", bytes=rng.randint(500, 2000),
                        failed_logins=0, port=443, threat_label="normal")
        events.append(base)
    return events
