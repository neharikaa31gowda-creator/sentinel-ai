#!/usr/bin/env python3
"""Generate clearly labelled SYNTHETIC logs. Usage:
    python scripts/generate_synthetic_logs.py --count 2000 --out data/sample_events.json
    python scripts/generate_synthetic_logs.py --count 200 --out data/sample_events.json --format csv
No real data, no real network access.
"""
import argparse, csv, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app.synthetic import generate_synthetic_events

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--count", type=int, default=2000)
    p.add_argument("--out", default="data/sample_events.json")
    p.add_argument("--format", choices=["json", "csv"], default="json")
    p.add_argument("--seed", type=int, default=42)
    args = p.parse_args()
    events = generate_synthetic_events(args.count, seed=args.seed)
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    if args.format == "json":
        with open(args.out, "w") as f:
            json.dump(events, f, indent=2)
    else:
        with open(args.out, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(events[0].keys()))
            w.writeheader(); w.writerows(events)
    print(f"Wrote {len(events)} SYNTHETIC events to {args.out}")

if __name__ == "__main__":
    main()
