import sqlite3
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import engine  # noqa: E402

SYSMON = "Microsoft-Windows-Sysmon/Operational"
_counter = {"n": 0}


@pytest.fixture
def conn():
    c = sqlite3.connect(":memory:")
    c.executescript((ROOT / "schema.sql").read_text(encoding="utf-8"))
    return c


def add_event(conn, **kw):
    _counter["n"] += 1
    ev = {
        "channel": "Security", "record_id": _counter["n"], "event_id": 4625,
        "timestamp": "2026-12-12T10:00:00Z", "host": "PC1", "user": "bob",
        "source_ip": "", "workstation": "", "logon_type": "", "image": "",
        "command_line": "", "parent_image": "", "parent_command_line": "",
        "dest_ip": "", "dest_port": None, "target_object": "",
        "event_data": "{}", "raw_xml": "",
    }
    ev.update(kw)
    cols = ", ".join(ev)
    marks = ", ".join(f":{k}" for k in ev)
    conn.execute(f"INSERT INTO events ({cols}) VALUES ({marks})", ev)
    conn.commit()


def failed_logins(conn, n, start=0, gap=10, **kw):
    for i in range(n):
        sec = start + i * gap
        add_event(conn, timestamp=f"2026-12-12T10:{sec // 60:02d}:{sec % 60:02d}Z", **kw)


def detect(conn):
    return engine.run_detection(conn, engine.load_rules())


# ---------- rule files ----------

def test_all_rule_files_are_valid():
    rules = engine.load_rules()
    assert {r["id"] for r in rules} >= {"SL-001", "SL-002", "SL-003"}


def test_invalid_rule_is_rejected():
    with pytest.raises(ValueError):
        engine.validate_rule({"id": "X"})


# ---------- SL-001 failed logons ----------

def test_failed_logon_burst_fires(conn):
    failed_logins(conn, 5, source_ip="10.0.0.5")
    alerts = detect(conn)
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "SL-001"
    assert alerts[0]["group_key"] == "10.0.0.5"


def test_four_failures_do_not_fire(conn):
    failed_logins(conn, 4, source_ip="10.0.0.5")
    assert detect(conn) == []


def test_slow_failures_do_not_fire(conn):
    failed_logins(conn, 5, gap=60, source_ip="10.0.0.5")   # 5 minutes apart
    assert detect(conn) == []


def test_local_logon_falls_back_to_workstation(conn):
    failed_logins(conn, 6, source_ip="-", workstation="LAPTOP-1")
    alerts = detect(conn)
    assert len(alerts) == 1
    assert alerts[0]["group_key"] == "LAPTOP-1"


def test_different_sources_are_counted_separately(conn):
    failed_logins(conn, 3, source_ip="10.0.0.5")
    failed_logins(conn, 3, source_ip="10.0.0.6")
    assert detect(conn) == []


def test_burst_gives_one_alert_and_rerun_adds_none(conn):
    failed_logins(conn, 12, gap=2, source_ip="10.0.0.5")
    assert len(detect(conn)) == 1
    assert detect(conn) == []


# ---------- SL-002 encoded PowerShell ----------

ENC = "powershell -enc VwByAGkAdABlAC0ASABvAHMAdAAgAHQAZQBzAHQA"


def test_encoded_powershell_fires(conn):
    add_event(conn, channel=SYSMON, event_id=1,
              image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
              command_line=ENC)
    alerts = detect(conn)
    assert [a["rule_id"] for a in alerts] == ["SL-002"]


def test_normal_powershell_does_not_fire(conn):
    add_event(conn, channel=SYSMON, event_id=1,
              image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
              command_line="powershell Get-Process | Out-File -Encoding utf8 x.txt")
    assert detect(conn) == []


def test_encoded_command_in_other_program_does_not_fire(conn):
    add_event(conn, channel=SYSMON, event_id=1, image=r"C:\tools\notepad.exe",
              command_line=ENC)
    assert detect(conn) == []


# ---------- SL-003 Run key ----------

def test_run_key_write_fires(conn):
    add_event(conn, channel=SYSMON, event_id=13,
              target_object=r"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run\Evil")
    assert [a["rule_id"] for a in detect(conn)] == ["SL-003"]


def test_other_registry_write_does_not_fire(conn):
    add_event(conn, channel=SYSMON, event_id=13,
              target_object=r"HKU\S-1-5-21-1\Software\Microsoft\Office\Settings\Theme")
    assert detect(conn) == []


# ---------- SL-003 tuning (exclusions) ----------

EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
EDGE_KEY = r"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run\MicrosoftEdgeAutoLaunch_ABC"


def test_edge_writing_its_own_run_key_is_excluded(conn):
    add_event(conn, channel=SYSMON, event_id=13, image=EDGE, target_object=EDGE_KEY)
    assert detect(conn) == []


def test_other_program_using_edge_key_name_still_fires(conn):
    add_event(conn, channel=SYSMON, event_id=13,
              image=r"C:\Users\bob\AppData\Local\Temp\evil.exe", target_object=EDGE_KEY)
    assert [a["rule_id"] for a in detect(conn)] == ["SL-003"]


def test_edge_writing_a_different_run_key_still_fires(conn):
    add_event(conn, channel=SYSMON, event_id=13, image=EDGE,
              target_object=r"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run\Backdoor")
    assert [a["rule_id"] for a in detect(conn)] == ["SL-003"]


# ---------- SL-004 certutil / bitsadmin download ----------

CERTUTIL = r"C:\Windows\System32\certutil.exe"
BITSADMIN = r"C:\Windows\System32\bitsadmin.exe"


def test_certutil_urlcache_fires(conn):
    add_event(conn, channel=SYSMON, event_id=1, image=CERTUTIL,
              command_line="certutil -urlcache -split -f https://example.com/a.txt a.txt")
    assert [a["rule_id"] for a in detect(conn)] == ["SL-004"]


def test_bitsadmin_transfer_fires(conn):
    add_event(conn, channel=SYSMON, event_id=1, image=BITSADMIN,
              command_line="bitsadmin /transfer job https://example.com/a.txt C:\\Temp\\a.txt")
    assert [a["rule_id"] for a in detect(conn)] == ["SL-004"]


def test_certutil_hashfile_does_not_fire(conn):
    add_event(conn, channel=SYSMON, event_id=1, image=CERTUTIL,
              command_line="certutil -hashfile report.pdf SHA256")
    assert detect(conn) == []


def test_other_program_with_same_flag_does_not_fire(conn):
    add_event(conn, channel=SYSMON, event_id=1, image=r"C:\tools\mytool.exe",
              command_line="mytool -urlcache")
    assert detect(conn) == []


# ---------- SL-005 failed logons then success ----------

def fired(conn, rule_id):
    return [a for a in detect(conn) if a["rule_id"] == rule_id]


def success(conn, ts="2026-12-12T10:02:00Z", **kw):
    base = dict(event_id=4624, timestamp=ts, logon_type="3", source_ip="10.0.0.5")
    base.update(kw)
    add_event(conn, **base)


def test_failures_then_success_fires(conn):
    failed_logins(conn, 5, source_ip="10.0.0.5")
    success(conn)
    alerts = fired(conn, "SL-005")
    assert len(alerts) == 1
    assert alerts[0]["group_key"] == "10.0.0.5 / bob"


def test_too_few_failures_then_success_does_not_fire(conn):
    failed_logins(conn, 4, source_ip="10.0.0.5")
    success(conn)
    assert fired(conn, "SL-005") == []


def test_service_logon_type_is_ignored(conn):
    failed_logins(conn, 5, source_ip="10.0.0.5")
    success(conn, logon_type="5")
    assert fired(conn, "SL-005") == []


def test_success_for_different_user_does_not_fire(conn):
    failed_logins(conn, 5, source_ip="10.0.0.5")
    success(conn, user="alice")
    assert fired(conn, "SL-005") == []


def test_success_too_late_does_not_fire(conn):
    failed_logins(conn, 5, source_ip="10.0.0.5")
    success(conn, ts="2026-12-12T10:30:00Z")
    assert fired(conn, "SL-005") == []


def test_sequence_alert_is_not_repeated(conn):
    failed_logins(conn, 5, source_ip="10.0.0.5")
    success(conn)
    assert len(fired(conn, "SL-005")) == 1
    assert fired(conn, "SL-005") == []