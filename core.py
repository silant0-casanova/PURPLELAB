from __future__ import annotations

import hashlib
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

VERSION = "0.3.0"
BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = Path(__file__).resolve().parent / "static"


def db_path() -> Path:
    path = Path(os.getenv("PURPLELAB_DB") or BASE_DIR / "data" / "purplelab.db")
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hours_ago(hours: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()


@contextmanager
def db() -> Iterator[sqlite3.Connection]:
    con = sqlite3.connect(db_path(), timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    try:
        yield con
        con.commit()
    except BaseException:
        con.rollback()
        raise
    finally:
        con.close()


def rows(query: str, params: tuple = ()) -> list[dict[str, Any]]:
    with db() as con:
        return [dict(r) for r in con.execute(query, params).fetchall()]


SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    host TEXT NOT NULL UNIQUE,
    asset_type TEXT NOT NULL DEFAULT 'server',
    environment TEXT NOT NULL DEFAULT 'lab',
    owner TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scopes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hostname TEXT NOT NULL UNIQUE,
    protocol TEXT NOT NULL,
    approved_by TEXT NOT NULL,
    authorization_note TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    status TEXT NOT NULL,
    findings_json TEXT NOT NULL,
    started_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    details TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    description TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS remediation_tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    asset TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS internal_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    network TEXT NOT NULL,
    status TEXT NOT NULL,
    hosts_found INTEGER NOT NULL DEFAULT 0,
    results_json TEXT NOT NULL,
    started_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS internal_hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL UNIQUE,
    hostname TEXT NOT NULL DEFAULT '',
    open_ports_json TEXT NOT NULL DEFAULT '[]',
    last_seen TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'network-discovery'
);
CREATE TABLE IF NOT EXISTS endpoint_agents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL UNIQUE,
    hostname TEXT NOT NULL,
    os_name TEXT NOT NULL,
    os_version TEXT NOT NULL DEFAULT '',
    ip_addresses TEXT NOT NULL DEFAULT '',
    last_seen TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    level TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    link_type TEXT NOT NULL DEFAULT '',
    link_id INTEGER,
    is_read INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS threat_intel (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator TEXT NOT NULL UNIQUE,
    indicator_type TEXT NOT NULL DEFAULT 'ip',
    reputation TEXT NOT NULL DEFAULT 'malicious',
    confidence INTEGER NOT NULL DEFAULT 85,
    threat_family TEXT NOT NULL DEFAULT '',
    country TEXT NOT NULL DEFAULT 'External',
    source TEXT NOT NULL DEFAULT 'PURPLELAB-TI',
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id TEXT NOT NULL,
    cvss_score REAL NOT NULL DEFAULT 5.0,
    severity TEXT NOT NULL,
    asset TEXT NOT NULL,
    port INTEGER,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    remediation TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    detected_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS forensic_artifacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_title TEXT NOT NULL,
    host TEXT NOT NULL,
    artifact_type TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    summary TEXT NOT NULL,
    ioc_matches_json TEXT NOT NULL DEFAULT '[]',
    collected_by TEXT NOT NULL DEFAULT 'operator',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS user_activities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    target_host TEXT NOT NULL,
    action TEXT NOT NULL,
    hour_utc INTEGER NOT NULL DEFAULT 12,
    status TEXT NOT NULL DEFAULT 'success',
    anomaly_score INTEGER NOT NULL DEFAULT 0,
    anomaly_reasons TEXT NOT NULL DEFAULT '[]',
    is_simulated INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS blocked_indicators (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator TEXT NOT NULL UNIQUE,
    indicator_type TEXT NOT NULL DEFAULT 'ip',
    reason TEXT NOT NULL,
    blocked_by TEXT NOT NULL DEFAULT 'operator',
    incident_id INTEGER,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'analyst',
    mfa_enabled INTEGER NOT NULL DEFAULT 0,
    mfa_secret TEXT NOT NULL DEFAULT '',
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS user_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""

MIGRATIONS: list[tuple[str, str, str]] = [
    ("remediation_tasks", "verification_note", "TEXT NOT NULL DEFAULT ''"),
    ("remediation_tasks", "verified_at", "TEXT"),
    ("remediation_tasks", "updated_at", "TEXT"),
    ("remediation_tasks", "incident_id", "INTEGER"),
    ("remediation_tasks", "priority", "TEXT NOT NULL DEFAULT 'medium'"),
    ("remediation_tasks", "action_type", "TEXT NOT NULL DEFAULT 'manual'"),
    ("internal_scans", "progress", "INTEGER NOT NULL DEFAULT 0"),
    ("internal_scans", "total", "INTEGER NOT NULL DEFAULT 0"),
    ("internal_scans", "finished_at", "TEXT"),
    ("internal_hosts", "status", "TEXT NOT NULL DEFAULT 'active'"),
    ("internal_hosts", "first_seen", "TEXT NOT NULL DEFAULT ''"),
    ("events", "dedupe_key", "TEXT NOT NULL DEFAULT ''"),
    ("events", "incident_id", "INTEGER"),
    ("events", "source_ip", "TEXT NOT NULL DEFAULT ''"),
    ("events", "target_asset", "TEXT NOT NULL DEFAULT ''"),
    ("events", "threat_type", "TEXT NOT NULL DEFAULT ''"),
    ("events", "mitre_id", "TEXT NOT NULL DEFAULT ''"),
    ("events", "mitre_name", "TEXT NOT NULL DEFAULT ''"),
    ("events", "is_simulated", "INTEGER NOT NULL DEFAULT 0"),
    ("events", "confidence", "TEXT NOT NULL DEFAULT 'medium'"),
    ("events", "risk_score_impact", "INTEGER NOT NULL DEFAULT 0"),
    ("events", "detection_rule", "TEXT NOT NULL DEFAULT ''"),
    ("incidents", "source_ip", "TEXT NOT NULL DEFAULT ''"),
    ("incidents", "target_asset", "TEXT NOT NULL DEFAULT ''"),
    ("incidents", "mitre_id", "TEXT NOT NULL DEFAULT ''"),
    ("incidents", "recommended_playbook", "TEXT NOT NULL DEFAULT '[]'"),
    ("incidents", "auto_created", "INTEGER NOT NULL DEFAULT 0"),
    ("incidents", "updated_at", "TEXT"),
    ("incidents", "resolved_at", "TEXT"),
]


def _ensure_column(con: sqlite3.Connection, table: str, column: str, ddl: str) -> None:
    existing = {r["name"] for r in con.execute(f"PRAGMA table_info({table})")}
    if column not in existing:
        con.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


def create_notification(
    con: sqlite3.Connection,
    level: str,
    title: str,
    message: str,
    link_type: str = "",
    link_id: int | None = None,
) -> int:
    cur = con.execute(
        "INSERT INTO notifications(level,title,message,link_type,link_id,is_read,created_at) VALUES(?,?,?,?,?,0,?)",
        (level.lower(), title[:160], message[:500], link_type, link_id, now()),
    )
    return int(cur.lastrowid)


def init_db() -> None:
    with db() as con:
        con.execute("PRAGMA journal_mode = WAL")
        con.executescript(SCHEMA)
        for table, column, ddl in MIGRATIONS:
            _ensure_column(con, table, column, ddl)
        con.execute("UPDATE internal_scans SET status='interrupted', finished_at=? WHERE status='running'", (now(),))

        if os.getenv("PURPLELAB_SEED_DEMO") != "1":
            return

        if con.execute("SELECT COUNT(*) FROM assets").fetchone()[0] == 0:
            con.executemany(
                "INSERT INTO assets(name,host,asset_type,environment,owner,created_at) VALUES(?,?,?,?,?,?)",
                [
                    ("Local Demo Host", "127.0.0.1", "server", "lab", "Lab Admin", _hours_ago(140)),
                    ("Ubuntu Lab (sample)", "192.168.1.20", "linux-server", "lab", "Lab Admin", _hours_ago(120)),
                    ("Windows DC Lab (sample)", "192.168.1.10", "domain-controller", "lab", "SOC Team", _hours_ago(110)),
                    ("Web App Staging (sample)", "192.168.1.35", "web-server", "staging", "AppSec", _hours_ago(96)),
                ],
            )

        if con.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0:
            samples = [
                # (source, severity, title, details, source_ip, target_asset, threat_type, mitre_id, mitre_name, detection_rule, impact, hours_ago)
                ("Windows Server / Sysmon", "medium", "Unusual PowerShell process observed",
                 "Synthetic demo event: encoded-command pattern detected in a test event. Validate parent process and command line.",
                 "192.168.1.55", "192.168.1.10", "Suspicious Execution", "T1059.001",
                 "Command and Scripting Interpreter: PowerShell", "R-PS-ENC", 12, 2),
                ("Ubuntu / auth.log", "high", "Repeated failed SSH authentication",
                 "Synthetic demo event: 24 failed SSH authentication attempts from a lab source within 90 seconds. Review authentication logs and access policy.",
                 "203.0.113.45", "192.168.1.20", "Brute Force", "T1110",
                 "Brute Force", "R-BRUTE", 22, 5),
                ("Wazuh Integration", "low", "Agent connectivity status changed",
                 "Synthetic demo event: an endpoint agent changed status. Confirm heartbeat and network connectivity.",
                 "192.168.1.35", "192.168.1.35", "Defense Evasion / Health", "T1562.001",
                 "Impair Defenses", "R-AGENT", 5, 14),
                ("IDS Sensor / Network", "high", "SMB lateral movement probe detected",
                 "Synthetic demo event: multiple TCP/445 SMB connection attempts across internal lab subnet targeting 192.168.1.10.",
                 "192.168.1.77", "192.168.1.10", "Lateral Movement", "T1021.002",
                 "Remote Services: SMB", "R-SMB", 20, 28),
                ("Web WAF / Reverse Proxy", "medium", "SQL injection pattern in query string",
                 "Synthetic demo event: union select payload probed on /api/login against 192.168.1.35.",
                 "198.51.100.88", "192.168.1.35", "Web Application Attack", "T1190",
                 "Exploit Public-Facing Application", "R-SQLI-WEB", 14, 52),
                ("IDS Sensor / Network", "low", "Internal TCP port sweep observed",
                 "Synthetic demo event: sequential port scan across 14 service ports on 192.168.1.20.",
                 "192.168.1.91", "192.168.1.20", "Reconnaissance / Port Scan", "T1046",
                 "Network Service Discovery", "R-PORT-SCAN", 8, 76),
                ("Endpoint EDR / Telemetry", "critical", "Anomalous outbound C2 beacon transfer",
                 "Synthetic demo event: repeated high-entropy HTTPS beacons to external sink 203.0.113.99 from 192.168.1.10.",
                 "203.0.113.99", "192.168.1.10", "Exfiltration / C2", "T1041",
                 "Exfiltration Over C2 Channel", "R-EXFIL", 30, 100),
            ]
            for src, sev, title, details, sip, tgt, ttype, mid, mname, rule, impact, hrs in samples:
                con.execute(
                    """INSERT INTO events(source,severity,title,details,status,created_at,
                       source_ip,target_asset,threat_type,mitre_id,mitre_name,is_simulated,confidence,risk_score_impact,detection_rule)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,1,'high',?,?)""",
                    (src, sev, title, details, "new", _hours_ago(hrs), sip, tgt, ttype, mid, mname, impact, rule),
                )
            if con.execute("SELECT COUNT(*) FROM notifications").fetchone()[0] == 0:
                create_notification(
                    con,
                    "high",
                    "Synthetic Demo Baseline Loaded",
                    "Initial synthetic IDS events are present for demonstration. Simulated events are clearly labeled.",
                    "event",
                    None,
                )
        else:
            # Backfill legacy seed rows safely without overwriting user data
            con.execute(
                """UPDATE events SET source_ip='192.168.1.55', target_asset='192.168.1.10',
                   threat_type='Suspicious Execution', mitre_id='T1059.001',
                   mitre_name='Command and Scripting Interpreter: PowerShell', is_simulated=1,
                   detection_rule='R-PS-ENC', risk_score_impact=12
                   WHERE title='Unusual PowerShell process observed' AND source_ip=''"""
            )
            con.execute(
                """UPDATE events SET source_ip='203.0.113.45', target_asset='192.168.1.20',
                   threat_type='Brute Force', mitre_id='T1110', mitre_name='Brute Force',
                   is_simulated=1, detection_rule='R-BRUTE', risk_score_impact=22
                   WHERE title='Repeated failed SSH authentication' AND source_ip=''"""
            )
            con.execute(
                """UPDATE events SET source_ip='192.168.1.35', target_asset='192.168.1.35',
                   threat_type='Defense Evasion / Health', mitre_id='T1562.001',
                   mitre_name='Impair Defenses', is_simulated=1,
                   detection_rule='R-AGENT', risk_score_impact=5
                   WHERE title='Agent connectivity status changed' AND source_ip=''"""
            )

        if con.execute("SELECT COUNT(*) FROM threat_intel").fetchone()[0] == 0:
            ti_samples = [
                ("203.0.113.45", "ip", "malicious", 90, "SSH Brute-Force Scanner", "RU / Lab-Test", "PURPLELAB-TI", "Repeated SSH credential stuffing source"),
                ("203.0.113.99", "ip", "malicious", 95, "C2 Exfiltration Sink", "CN / Lab-Test", "PURPLELAB-TI", "Associated with anomalous outbound TLS beacons"),
                ("198.51.100.77", "ip", "malicious", 92, "PowerShell C2 Staging", "DE / Lab-Test", "PURPLELAB-TI", "Hosts obfuscated PowerShell stage-2 payloads"),
                ("198.51.100.42", "ip", "suspicious", 78, "Web App SQLi Probe", "US / Lab-Test", "PURPLELAB-TI", "Automated SQL injection and scanner traffic"),
                ("198.51.100.88", "ip", "suspicious", 75, "Web Vulnerability Scanner", "NL / Lab-Test", "PURPLELAB-TI", "Probing login forms and APIs"),
                ("c2-beacon.lab.invalid", "domain", "malicious", 96, "Simulated C2 Domain", "External", "PURPLELAB-TI", "Synthetic C2 domain indicator for lab drills"),
                ("evil-dropper.example", "domain", "malicious", 88, "Payload Dropper", "External", "PURPLELAB-TI", "Synthetic dropper domain indicator"),
            ]
            con.executemany(
                "INSERT OR IGNORE INTO threat_intel(indicator,indicator_type,reputation,confidence,threat_family,country,source,notes,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                [(a, b, c, d, e, f, g, h, now()) for a, b, c, d, e, f, g, h in ti_samples],
            )

        if con.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0] == 0:
            vuln_samples = [
                ("CVE-2017-0144", 9.8, "critical", "192.168.1.10", 445, "SMBv1 Remote Code Execution Exposure (EternalBlue)", "Simulated lab finding: SMB service on port 445 requires verification that SMBv1 is disabled and MS17-010 patch is applied.", "Disable SMBv1 and block TCP/445 across untrusted VLANs.", "open"),
                ("CVE-2019-0708", 9.8, "critical", "192.168.1.10", 3389, "RDP Pre-Auth Remote Code Execution (BlueKeep) Check", "Simulated lab finding: RDP exposed without confirmed NLA/MFA enforcement.", "Enable Network Level Authentication (NLA), apply security updates, and restrict RDP behind VPN.", "open"),
                ("CVE-2024-6387", 8.1, "high", "192.168.1.20", 22, "OpenSSH Server Signal Handler Race Condition (regreSSHion)", "Simulated lab finding: OpenSSH endpoint experiencing brute-force probes; verify OpenSSH >= 9.8p1.", "Upgrade OpenSSH package and enforce key-only authentication + fail2ban.", "open"),
                ("CWE-693", 5.3, "medium", "192.168.1.35", 443, "Missing HTTP Hardening Headers (CSP / HSTS)", "Simulated lab finding: Staging web server lacks strict Content-Security-Policy and HSTS headers.", "Deploy HSTS max-age>=31536000 and restrictive CSP header.", "open"),
            ]
            con.executemany(
                "INSERT INTO vulnerabilities(cve_id,cvss_score,severity,asset,port,title,description,remediation,status,detected_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                [(a, b, c, d, e, f, g, h, i, now()) for a, b, c, d, e, f, g, h, i in vuln_samples],
            )

        if con.execute("SELECT COUNT(*) FROM user_activities").fetchone()[0] == 0:
            uba_samples = [
                ("alice.admin", "192.168.1.12", "192.168.1.10", "rdp_login", 10, "success", 5, '["Normal business-hours login from known workstation"]', 1, 18),
                ("bob.dev", "192.168.1.25", "192.168.1.20", "ssh_login", 14, "success", 10, '["Normal SSH key authentication"]', 1, 12),
                ("svc.backup", "203.0.113.45", "192.168.1.20", "ssh_login", 3, "failed", 82, '["Off-hours access (03:00 UTC)", "External malicious IOC IP 203.0.113.45", "Service account interactive login attempt"]', 1, 4),
                ("charlie.ops", "192.168.1.77", "192.168.1.10", "sudo_privilege_escalation", 2, "success", 74, '["Off-hours privilege escalation (02:00 UTC)", "Unusual source workstation 192.168.1.77"]', 1, 2),
            ]
            con.executemany(
                "INSERT INTO user_activities(username,source_ip,target_host,action,hour_utc,status,anomaly_score,anomaly_reasons,is_simulated,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                [(a, b, c, d, e, f, g, h, i, _hours_ago(hrs)) for a, b, c, d, e, f, g, h, i, hrs in uba_samples],
            )

        if con.execute("SELECT COUNT(*) FROM forensic_artifacts").fetchone()[0] == 0:
            for_samples = [
                ("Incident Drill — PowerShell Dropper", "192.168.1.10", "process_memory_meta", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                 "Synthetic forensic snapshot: winword.exe spawned powershell.exe -EncodedCommand attempting connection to 198.51.100.77.",
                 '["198.51.100.77"]', "forensics-auto", 3),
            ]
            con.executemany(
                "INSERT INTO forensic_artifacts(case_title,host,artifact_type,sha256,summary,ioc_matches_json,collected_by,created_at) VALUES(?,?,?,?,?,?,?,?)",
                [(a, b, c, d, e, f, g, _hours_ago(hrs)) for a, b, c, d, e, f, g, hrs in for_samples],
            )


_audit_lock = threading.Lock()
GENESIS = "0" * 64


def _row_hash(prev_hash: str, ts: str, actor: str, action: str, detail: str) -> str:
    return hashlib.sha256(f"{prev_hash}|{ts}|{actor}|{action}|{detail}".encode("utf-8")).hexdigest()


def audit(action: str, detail: str = "", actor: str = "operator") -> None:
    detail = detail[:1000]
    with _audit_lock, db() as con:
        last = con.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        prev = last["hash"] if last else GENESIS
        ts = now()
        con.execute(
            "INSERT INTO audit_log(ts,actor,action,detail,prev_hash,hash) VALUES(?,?,?,?,?,?)",
            (ts, actor, action, detail, prev, _row_hash(prev, ts, actor, action, detail)),
        )


def verify_audit_chain() -> dict[str, Any]:
    prev = GENESIS
    count = 0
    with db() as con:
        for r in con.execute("SELECT * FROM audit_log ORDER BY id ASC"):
            expected = _row_hash(prev, r["ts"], r["actor"], r["action"], r["detail"])
            if r["prev_hash"] != prev or r["hash"] != expected:
                return {"ok": False, "entries": count, "broken_at": r["id"]}
            prev = r["hash"]
            count += 1
    return {"ok": True, "entries": count, "broken_at": None}
