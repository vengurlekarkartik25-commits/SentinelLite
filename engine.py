#!/usr/bin/env python3
"""SentinelLite - Day 2: YAML rule engine.

Usage:
    python engine.py detect              # run all rules over stored events
    python engine.py detect --reset      # clear old alerts first (handy while testing)
    python engine.py alerts              # list alerts
    python engine.py alerts --severity high
"""
import argparse
import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import yaml

RULES_DIR = Path(__file__).with_name("rules")

# Group values that tell us nothing (typical for local logons)
IGNORED_GROUP_VALUES = {"", "-", "::1", "127.0.0.1", "::ffff:127.0.0.1"}

EVENT_FIELDS = {
    "host", "user", "source_ip", "workstation", "logon_type", "image",
    "command_line", "parent_image", "parent_command_line", "dest_ip",
    "dest_port", "target_object",
}
OPERATORS = {
    "equals", "contains", "contains_any", "startswith",
    "endswith", "endswith_any", "regex",
}
SEVERITIES = {"low", "medium", "high", "critical"}


# ---------- loading and validating rules ----------

def validate_rule(rule: dict, name: str = "rule") -> None:
    for key in ("id", "name", "source", "condition", "severity", "mitre"):
        if key not in rule:
            raise ValueError(f"{name}: missing '{key}'")
    if rule["severity"] not in SEVERITIES:
        raise ValueError(f"{name}: severity must be one of {sorted(SEVERITIES)}")
    src = rule["source"]
    if "channel" not in src or "event_id" not in src:
        raise ValueError(f"{name}: source needs 'channel' and 'event_id'")

    cond = rule["condition"]
    ctype = cond.get("type")
    if ctype == "threshold":
        for key in ("count", "timeframe", "group_by"):
            if key not in cond:
                raise ValueError(f"{name}: threshold condition needs '{key}'")
        if not isinstance(cond["group_by"], list):
            raise ValueError(f"{name}: group_by must be a list")
    elif ctype == "match":
        if not cond.get("all"):
            raise ValueError(f"{name}: match condition needs a non-empty 'all' list")
        for item in cond["all"]:
            if item.get("field") not in EVENT_FIELDS:
                raise ValueError(f"{name}: unknown field {item.get('field')!r}")
            ops = [k for k in item if k in OPERATORS]
            if len(ops) != 1:
                raise ValueError(f"{name}: each item needs exactly one operator")
            if ops[0] == "regex":
                re.compile(item["regex"])
        # optional: a list of exclusions; each exclusion is a list of items that
        # must ALL match for the event to be skipped
        for group in cond.get("exclude", []):
            if not isinstance(group, list) or not group:
                raise ValueError(f"{name}: each exclude entry must be a list of items")
            for item in group:
                if item.get("field") not in EVENT_FIELDS:
                    raise ValueError(f"{name}: unknown field {item.get('field')!r}")
                if len([k for k in item if k in OPERATORS]) != 1:
                    raise ValueError(f"{name}: each exclude item needs one operator")
    elif ctype == "sequence":
        for key in ("failures", "timeframe", "group_by"):
            if key not in cond:
                raise ValueError(f"{name}: sequence condition needs '{key}'")
        if not isinstance(cond["group_by"], list):
            raise ValueError(f"{name}: group_by must be a list")
    else:
        raise ValueError(
            f"{name}: condition type must be 'threshold', 'match' or 'sequence'"
        )


def load_rules(rules_dir: Path = RULES_DIR) -> list:
    rules, seen = [], set()
    for path in sorted(Path(rules_dir).glob("*.yml")):
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        validate_rule(rule, path.name)
        if rule["id"] in seen:
            raise ValueError(f"duplicate rule id {rule['id']}")
        seen.add(rule["id"])
        rules.append(rule)
    return rules


# ---------- matching helpers ----------

def check_item(item: dict, event: dict) -> bool:
    value = str(event.get(item["field"]) or "")
    low = value.lower()
    if "equals" in item:
        return low == str(item["equals"]).lower()
    if "contains" in item:
        return str(item["contains"]).lower() in low
    if "contains_any" in item:
        return any(str(x).lower() in low for x in item["contains_any"])
    if "startswith" in item:
        return low.startswith(str(item["startswith"]).lower())
    if "endswith" in item:
        return low.endswith(str(item["endswith"]).lower())
    if "endswith_any" in item:
        return any(low.endswith(str(x).lower()) for x in item["endswith_any"])
    if "regex" in item:
        return re.search(item["regex"], value, re.IGNORECASE) is not None
    return False


def group_key(event: dict, fields: list) -> str:
    for field in fields:
        value = str(event.get(field) or "")
        if value not in IGNORED_GROUP_VALUES:
            return value
    return "unknown"


def to_epoch(ts: str) -> float:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc
    ).timestamp()


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------- running rules ----------

def fetch_events(conn, rule: dict) -> list:
    ids = rule["source"]["event_id"]
    ids = ids if isinstance(ids, list) else [ids]
    marks = ",".join("?" for _ in ids)
    rows = conn.execute(
        f"SELECT * FROM events WHERE channel = ? AND event_id IN ({marks}) "
        "ORDER BY timestamp, id",
        [rule["source"]["channel"], *ids],
    ).fetchall()
    return [dict(r) for r in rows]


def already_alerted(conn, rule_id: str) -> set:
    seen = set()
    for (blob,) in conn.execute(
        "SELECT event_ids FROM alerts WHERE rule_id = ?", (rule_id,)
    ):
        seen.update(json.loads(blob or "[]"))
    return seen


def store_alert(conn, rule: dict, key: str, description: str, ids: list) -> dict:
    alert = {
        "rule_id": rule["id"],
        "rule_name": rule["name"],
        "severity": rule["severity"],
        "mitre_technique": rule["mitre"].get("technique"),
        "created_at": utc_now(),
        "group_key": key,
        "description": description,
        "event_ids": json.dumps(ids),
    }
    cur = conn.execute(
        """INSERT INTO alerts (rule_id, rule_name, severity, mitre_technique,
                               created_at, group_key, description, event_ids)
           VALUES (:rule_id, :rule_name, :severity, :mitre_technique,
                   :created_at, :group_key, :description, :event_ids)""",
        alert,
    )
    alert["id"] = cur.lastrowid
    return alert


def run_threshold(conn, rule: dict) -> list:
    cond = rule["condition"]
    count, window_s = int(cond["count"]), int(cond["timeframe"])
    suppress = int(rule.get("suppress_seconds", 300))
    seen = already_alerted(conn, rule["id"])
    groups = {}
    for ev in fetch_events(conn, rule):
        groups.setdefault(group_key(ev, cond["group_by"]), []).append(ev)

    new_alerts = []
    for key, evs in groups.items():
        times = [to_epoch(e["timestamp"]) for e in evs]
        left, last_alert = 0, None
        for right in range(len(evs)):
            while times[right] - times[left] > window_s:
                left += 1
            window = evs[left:right + 1]
            if len(window) < count:
                continue
            if last_alert is not None and times[right] - last_alert < suppress:
                continue
            ids = [e["id"] for e in window]
            if seen & set(ids):          # these events already caused an alert
                continue
            desc = (f"{len(window)} events for '{key}' within "
                    f"{window_s}s ({window[0]['timestamp']} to {window[-1]['timestamp']})")
            new_alerts.append(store_alert(conn, rule, key, desc, ids))
            seen.update(ids)
            last_alert = times[right]
    return new_alerts


def run_match(conn, rule: dict) -> list:
    cond = rule["condition"]
    seen = already_alerted(conn, rule["id"])
    excludes = cond.get("exclude", [])
    new_alerts = []
    for ev in fetch_events(conn, rule):
        if ev["id"] in seen:
            continue
        if any(all(check_item(i, ev) for i in group) for group in excludes):
            continue                      # known-good, tuned out
        if all(check_item(item, ev) for item in cond["all"]):
            detail = ev["command_line"] or ev["target_object"] or ev["image"]
            desc = f"{ev['timestamp']} {ev['user']} [{ev['image']}]: {detail[:200]}"
            key = group_key(ev, cond.get("group_by", ["user", "host"]))
            new_alerts.append(store_alert(conn, rule, key, desc, [ev["id"]]))
            seen.add(ev["id"])
    return new_alerts


def run_sequence(conn, rule: dict) -> list:
    """Correlation: N failed logons, then a successful logon, within `timeframe`."""
    cond = rule["condition"]
    need, window = int(cond["failures"]), int(cond["timeframe"])
    fail_id = cond.get("failure_event_id", 4625)
    ok_id = cond.get("success_event_id", 4624)
    types = {str(t) for t in cond.get("success_logon_types", ["3", "10"])}
    same_user = cond.get("same_user", True)
    seen = already_alerted(conn, rule["id"])

    groups = {}
    for ev in fetch_events(conn, rule):
        key = group_key(ev, cond["group_by"])
        if same_user:
            key = f"{key} / {ev['user'] or 'unknown'}".lower()
        groups.setdefault(key, []).append(ev)

    new_alerts = []
    for key, evs in groups.items():
        failures = []                                  # (epoch, event)
        for ev in evs:
            t = to_epoch(ev["timestamp"])
            if ev["event_id"] == fail_id:
                failures.append((t, ev))
                continue
            if ev["event_id"] != ok_id or str(ev["logon_type"]) not in types:
                continue                               # e.g. noisy service logons
            recent = [(ft, fe) for ft, fe in failures
                      if 0 <= t - ft <= window and fe["id"] not in seen]
            if len(recent) < need:
                continue
            ids = [fe["id"] for _, fe in recent] + [ev["id"]]
            desc = (f"{len(recent)} failed logons then a SUCCESS (logon type "
                    f"{ev['logon_type']}) for '{key}' at {ev['timestamp']}")
            new_alerts.append(store_alert(conn, rule, key, desc, ids))
            seen.update(ids)
    return new_alerts


RUNNERS = {"threshold": run_threshold, "match": run_match, "sequence": run_sequence}


def run_detection(conn, rules: list) -> list:
    conn.row_factory = sqlite3.Row
    alerts = []
    for rule in rules:
        alerts.extend(RUNNERS[rule["condition"]["type"]](conn, rule))
    conn.commit()
    return alerts


# ---------- command line ----------

def print_alerts(rows) -> None:
    if not rows:
        print("No alerts.")
    for r in rows:
        print(f"#{r['id']:<3} {r['created_at']}  {r['severity'].upper():<8} "
              f"{r['rule_id']} {r['rule_name']}  [{r['mitre_technique']}]")
        print(f"     {r['description']}")


def fetch_alerts(conn, severity: str | None = None) -> list:
    if severity:
        rows = conn.execute(
            "SELECT * FROM alerts WHERE severity = ? ORDER BY id", (severity,)
        ).fetchall()
    else:
        rows = conn.execute("SELECT * FROM alerts ORDER BY id").fetchall()
    return [dict(r) for r in rows]


# ---------- investigate ----------

def rule_by_id(rule_id: str) -> dict | None:
    for rule in load_rules():
        if rule["id"] == rule_id:
            return rule
    return None


def investigate(conn, alert_id: int) -> None:
    row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    if not row:
        print(f"No alert with id {alert_id}.")
        return
    alert = dict(row)
    rule = rule_by_id(alert["rule_id"])
    event_ids = json.loads(alert["event_ids"] or "[]")
    marks = ",".join("?" for _ in event_ids)
    events = []
    if event_ids:
        events = [dict(r) for r in conn.execute(
            f"SELECT * FROM events WHERE id IN ({marks}) ORDER BY timestamp", event_ids
        ).fetchall()]

    print("=" * 70)
    print(f"ALERT #{alert['id']}  {alert['severity'].upper()}  {alert['rule_name']} "
          f"({alert['rule_id']})")
    print(f"MITRE: {alert['mitre_technique']}  |  detected at: {alert['created_at']}")
    print(f"Group: {alert['group_key']}")
    print("-" * 70)
    print("WHAT FIRED:")
    print(f"  {alert['description']}")
    if rule:
        print(f"\nDETECTION LOGIC ({rule['id']}):")
        print(f"  {rule.get('description', 'n/a')}")
        print(f"  Condition type: {rule['condition']['type']}")
        print(f"\nKNOWN FALSE POSITIVES:")
        print(f"  {rule.get('false_positives', 'Not documented.')}")
    print(f"\nSUPPORTING EVENTS ({len(events)}):")
    for e in events:
        detail = e.get("command_line") or e.get("target_object") or e.get("user") or ""
        print(f"  [{e['id']}] {e['timestamp']}  event {e['event_id']}  "
              f"{e.get('user', '')}  {detail[:100]}")
    print("\nANALYST NOTES:")
    print("  (not yet triaged - add your own assessment here)")
    print("=" * 70)


# ---------- report ----------

def build_report(conn) -> dict:
    alerts = fetch_alerts(conn)
    by_severity: dict = {}
    by_rule: dict = {}
    for a in alerts:
        by_severity[a["severity"]] = by_severity.get(a["severity"], 0) + 1
        by_rule[a["rule_id"]] = by_rule.get(a["rule_id"], 0) + 1
    event_total = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    return {
        "generated_at": utc_now(),
        "total_events": event_total,
        "total_alerts": len(alerts),
        "alerts_by_severity": by_severity,
        "alerts_by_rule": by_rule,
        "alerts": alerts,
    }


def main() -> None:
    from sentinel import get_db  # imported here so tests don't need a real DB file

    parser = argparse.ArgumentParser(description="SentinelLite detection engine")
    sub = parser.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("detect", help="run rules over stored events")
    d.add_argument("--reset", action="store_true", help="delete existing alerts first")

    a = sub.add_parser("alerts", help="list stored alerts")
    a.add_argument("--severity", choices=sorted(SEVERITIES))

    i = sub.add_parser("investigate", help="show full detail for one alert")
    i.add_argument("alert_id", type=int)

    r = sub.add_parser("report", help="summary report of events and alerts")
    r.add_argument("--format", choices=["text", "json"], default="text")

    args = parser.parse_args()
    conn = get_db()
    conn.row_factory = sqlite3.Row

    if args.cmd == "detect":
        if args.reset:
            conn.execute("DELETE FROM alerts")
            conn.commit()
        rules = load_rules()
        print(f"Loaded {len(rules)} rules")
        new = run_detection(conn, rules)
        print(f"{len(new)} new alert(s)")
        print_alerts(new)

    elif args.cmd == "alerts":
        print_alerts(fetch_alerts(conn, args.severity))

    elif args.cmd == "investigate":
        investigate(conn, args.alert_id)

    elif args.cmd == "report":
        report = build_report(conn)
        if args.format == "json":
            print(json.dumps(report, indent=2))
        else:
            print(f"SentinelLite report - generated {report['generated_at']}")
            print(f"Total events stored: {report['total_events']}")
            print(f"Total alerts: {report['total_alerts']}")
            print("\nBy severity:")
            for sev, n in sorted(report["alerts_by_severity"].items()):
                print(f"  {sev:<10} {n}")
            print("\nBy rule:")
            for rid, n in sorted(report["alerts_by_rule"].items()):
                print(f"  {rid:<10} {n}")


if __name__ == "__main__":
    main()