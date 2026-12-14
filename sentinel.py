#!/usr/bin/env python3
"""SentinelLite - Day 1: collector + normalizer + SQLite storage.

Usage (run from an ADMINISTRATOR terminal, needed to read the Security log):
    python sentinel.py collect              # collect once
    python sentinel.py collect --watch      # keep polling every 5 seconds
    python sentinel.py stats                # event counts per channel / event id
"""
import argparse
import json
import sqlite3
import time
import xml.etree.ElementTree as ET
from pathlib import Path

try:
    import win32evtlog
except ImportError:  # lets you run tests on non-Windows machines
    win32evtlog = None

DB_PATH = Path(__file__).with_name("sentinel.db")
SCHEMA_PATH = Path(__file__).with_name("schema.sql")

SYSMON = "Microsoft-Windows-Sysmon/Operational"
CHANNELS = {
    "Security": [4624, 4625],
    SYSMON: [1, 3, 10, 12, 13, 14],
}
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


# ---------- storage ----------

def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
    return conn


def get_checkpoint(conn, channel: str) -> int:
    row = conn.execute(
        "SELECT last_record_id FROM checkpoints WHERE channel = ?", (channel,)
    ).fetchone()
    return row[0] if row else 0


def set_checkpoint(conn, channel: str, record_id: int) -> None:
    conn.execute(
        "INSERT INTO checkpoints (channel, last_record_id) VALUES (?, ?) "
        "ON CONFLICT(channel) DO UPDATE SET last_record_id = excluded.last_record_id",
        (channel, record_id),
    )


def insert_event(conn, ev: dict) -> bool:
    cur = conn.execute(
        """INSERT OR IGNORE INTO events
           (channel, record_id, event_id, timestamp, host, user, source_ip,
            workstation, logon_type, image, command_line, parent_image,
            parent_command_line, dest_ip, dest_port, target_object,
            event_data, raw_xml)
           VALUES (:channel, :record_id, :event_id, :timestamp, :host, :user,
                   :source_ip, :workstation, :logon_type, :image, :command_line,
                   :parent_image, :parent_command_line, :dest_ip, :dest_port,
                   :target_object, :event_data, :raw_xml)""",
        ev,
    )
    return cur.rowcount > 0


# ---------- normalization ----------

def normalize(xml_text: str) -> dict:
    """Turn one Windows event (XML) into the common SentinelLite schema."""
    root = ET.fromstring(xml_text)
    system = root.find("e:System", NS)
    data = {
        d.get("Name"): (d.text or "")
        for d in root.findall("e:EventData/e:Data", NS)
        if d.get("Name")
    }
    port = data.get("DestinationPort")
    return {
        "channel": system.find("e:Channel", NS).text,
        "record_id": int(system.find("e:EventRecordID", NS).text),
        "event_id": int(system.find("e:EventID", NS).text),
        # SystemTime is already UTC, e.g. 2026-12-12T10:30:00.1234567Z
        "timestamp": system.find("e:TimeCreated", NS).get("SystemTime")[:19] + "Z",
        "host": system.find("e:Computer", NS).text,
        # Security events use TargetUserName, Sysmon uses User
        "user": data.get("TargetUserName") or data.get("User") or "",
        # Security: IpAddress ("-" or "::1" for local logons!), Sysmon 3: SourceIp
        "source_ip": data.get("IpAddress") or data.get("SourceIp") or "",
        "workstation": data.get("WorkstationName", ""),
        "logon_type": data.get("LogonType", ""),
        "image": data.get("Image", ""),
        "command_line": data.get("CommandLine", ""),
        "parent_image": data.get("ParentImage", ""),
        "parent_command_line": data.get("ParentCommandLine", ""),
        "dest_ip": data.get("DestinationIp", ""),
        "dest_port": int(port) if port and port.isdigit() else None,
        "target_object": data.get("TargetObject", ""),
        "event_data": json.dumps(data),
        "raw_xml": xml_text,
    }


# ---------- collection ----------

def build_query(event_ids: list, last_record: int, first_run_hours: int) -> str:
    ids = " or ".join(f"EventID={i}" for i in event_ids)
    if last_record:
        return f"*[System[({ids}) and EventRecordID > {last_record}]]"
    ms = first_run_hours * 3600 * 1000
    return f"*[System[({ids}) and TimeCreated[timediff(@SystemTime) <= {ms}]]]"


def collect_channel(conn, channel: str, first_run_hours: int = 24) -> int:
    last = get_checkpoint(conn, channel)
    query = build_query(CHANNELS[channel], last, first_run_hours)
    flags = win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryForwardDirection
    try:
        handle = win32evtlog.EvtQuery(channel, flags, query, None)
    except Exception as exc:
        print(f"[!] Cannot read '{channel}': {exc}")
        print("    Run as Administrator, and check Sysmon is installed.")
        return 0

    stored, max_id = 0, last
    while True:
        batch = win32evtlog.EvtNext(handle, 100)
        if not batch:
            break
        for raw in batch:
            xml_text = win32evtlog.EvtRender(raw, win32evtlog.EvtRenderEventXml)
            ev = normalize(xml_text)
            if insert_event(conn, ev):
                stored += 1
            max_id = max(max_id, ev["record_id"])
        conn.commit()
    if max_id > last:
        set_checkpoint(conn, channel, max_id)
        conn.commit()
    return stored


def cmd_collect(args) -> None:
    if win32evtlog is None:
        raise SystemExit("pywin32 not installed. Run: pip install pywin32")
    conn = get_db()
    while True:
        for channel in CHANNELS:
            n = collect_channel(conn, channel, args.hours)
            print(f"[{channel}] stored {n} new events")
        if not args.watch:
            break
        time.sleep(5)


def cmd_stats(_args) -> None:
    conn = get_db()
    rows = conn.execute(
        "SELECT channel, event_id, COUNT(*) FROM events "
        "GROUP BY channel, event_id ORDER BY channel, event_id"
    ).fetchall()
    if not rows:
        print("No events stored yet. Run: python sentinel.py collect")
    for channel, event_id, count in rows:
        print(f"{channel:40} event {event_id:<6} {count}")


def main() -> None:
    parser = argparse.ArgumentParser(description="SentinelLite")
    sub = parser.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect", help="read Windows logs into SQLite")
    c.add_argument("--watch", action="store_true", help="poll continuously")
    c.add_argument("--hours", type=int, default=24, help="first-run lookback")
    c.set_defaults(func=cmd_collect)
    s = sub.add_parser("stats", help="show stored event counts")
    s.set_defaults(func=cmd_stats)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
