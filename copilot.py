from __future__ import annotations

import json
import os
import re
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any

from .analysis import explain_risk
from .core import audit, create_notification, db, now, verify_audit_chain
from .detection import compute_device_risks, process_security_event
from .soc_modules import apply_response_action

_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _is_arabic(text: str) -> bool:
    return bool(re.search(r"[\u0600-\u06FF]", text or ""))


def _within_hours(ts: str, hours: int) -> bool:
    try:
        dt = datetime.fromisoformat(ts)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) - dt <= timedelta(hours=hours)
    except ValueError:
        return False


def _load_snapshot() -> dict[str, Any]:
    with db() as con:
        events = [dict(r) for r in con.execute("SELECT * FROM events ORDER BY id DESC LIMIT 250").fetchall()]
        incidents = [dict(r) for r in con.execute("SELECT * FROM incidents ORDER BY id DESC LIMIT 100").fetchall()]
        remediations = [dict(r) for r in con.execute("SELECT * FROM remediation_tasks ORDER BY id DESC LIMIT 100").fetchall()]
        scans = [dict(r) for r in con.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 30").fetchall()]
        agents = [dict(r) for r in con.execute("SELECT * FROM endpoint_agents ORDER BY last_seen DESC").fetchall()]
        vulns = [dict(r) for r in con.execute("SELECT * FROM vulnerabilities ORDER BY cvss_score DESC LIMIT 50").fetchall()]
        ti = [dict(r) for r in con.execute("SELECT * FROM threat_intel ORDER BY id DESC LIMIT 50").fetchall()]
        uba = [dict(r) for r in con.execute("SELECT * FROM user_activities ORDER BY anomaly_score DESC LIMIT 30").fetchall()]
        forensics = [dict(r) for r in con.execute("SELECT * FROM forensic_artifacts ORDER BY id DESC LIMIT 20").fetchall()]
        devices = compute_device_risks(con)
    chain = verify_audit_chain()
    return {
        "events": events,
        "incidents": incidents,
        "remediations": remediations,
        "scans": scans,
        "agents": agents,
        "vulns": vulns,
        "ti": ti,
        "uba": uba,
        "forensics": forensics,
        "devices": devices,
        "audit_chain": chain,
    }


def _data_provenance_note(events: list[dict[str, Any]], arabic: bool) -> str:
    sim_count = sum(1 for e in events if e.get("is_simulated") or "synthetic" in (e.get("details") or "").lower() or "simulated" in (e.get("details") or "").lower())
    real_count = len(events) - sim_count
    if arabic:
        return f"مصدر البيانات من SQLite: {len(events)} حدث ({real_count} فعلي / {sim_count} محاكاة Synthetic)."
    return f"Live SQLite data: {len(events)} event(s) ({real_count} real / {sim_count} simulated-synthetic)."


def _proposed_actions_for_state(snap: dict[str, Any], arabic: bool) -> list[dict[str, Any]]:
    actions: list[dict[str, Any]] = []
    # Suggest escalating un-escalated high/critical events
    for ev in snap["events"]:
        if ev.get("status") == "new" and ev.get("severity") in ("critical", "high") and not ev.get("incident_id"):
            actions.append({
                "action": "escalate_event",
                "params": {"event_id": ev["id"]},
                "label": (f"تصعيد الحدث #{ev['id']} إلى Incident" if arabic else f"Escalate Event #{ev['id']} to Incident"),
                "requires_confirmation": True,
                "risk": "low",
            })
            break
    # Suggest containing top open critical/high incident
    open_incs = sorted(
        [i for i in snap["incidents"] if i["status"] in ("open", "investigating")],
        key=lambda x: (_SEV_RANK.get(x["severity"], 0), x["id"]),
        reverse=True,
    )
    if open_incs:
        top = open_incs[0]
        actions.append({
            "action": "contain_incident",
            "params": {"incident_id": top["id"]},
            "label": (f"تأكيد احتواء Incident #{top['id']} ({top['severity']})" if arabic else f"Confirm Containment on Incident #{top['id']} ({top['severity']})"),
            "requires_confirmation": True,
            "risk": "medium",
        })
    # Suggest approving top pending remediation
    pending_rem = [r for r in snap["remediations"] if r["status"] == "pending"]
    if pending_rem:
        rem = pending_rem[0]
        actions.append({
            "action": "approve_remediation",
            "params": {"task_id": rem["id"]},
            "label": (f"اعتماد خطة المعالجة #{rem['id']} ({rem['asset']})" if arabic else f"Approve Remediation #{rem['id']} ({rem['asset']})"),
            "requires_confirmation": True,
            "risk": "medium",
        })
    return actions[:3]


def _try_external_llm(question: str, snap: dict[str, Any], arabic: bool) -> str | None:
    gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
    openai_key = os.getenv("OPENAI_API_KEY", "").strip()
    if not gemini_key and not openai_key:
        return None

    compact = {
        "events_count": len(snap["events"]),
        "top_events": [
            {"id": e["id"], "sev": e["severity"], "title": e["title"], "src": e.get("source_ip"), "dst": e.get("target_asset"), "sim": bool(e.get("is_simulated"))}
            for e in snap["events"][:10]
        ],
        "open_incidents": [{"id": i["id"], "sev": i["severity"], "title": i["title"], "status": i["status"]} for i in snap["incidents"] if i["status"] != "closed"][:8],
        "top_devices": [{"host": d["host"], "name": d["name"], "risk_score": d["risk_score"], "factors": d["factors"]} for d in snap["devices"][:6]],
        "vulns": [{"cve": v["cve_id"], "cvss": v["cvss_score"], "asset": v["asset"], "status": v["status"]} for v in snap["vulns"][:6]],
        "audit_ok": snap["audit_chain"]["ok"],
    }
    sys_prompt = (
        "You are PURPLELAB AI Security Copilot. Answer strictly from the provided JSON database snapshot. "
        "Do not invent findings. Distinguish real vs simulated events clearly. "
        + ("Respond in clear Arabic." if arabic else "Respond in clear English.")
    )
    user_prompt = f"Database Snapshot:\n{json.dumps(compact)}\n\nUser Question: {question}"

    try:
        if gemini_key:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={gemini_key}"
            body = json.dumps({"contents": [{"parts": [{"text": sys_prompt + "\n\n" + user_prompt}]}]}).encode("utf-8")
            req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=8) as r:
                res = json.loads(r.read().decode("utf-8"))
                return res["candidates"][0]["content"]["parts"][0]["text"]
        if openai_key:
            url = "https://api.openai.com/v1/chat/completions"
            body = json.dumps({
                "model": os.getenv("OPENAI_MODEL", "gpt-4o-mini"),
                "messages": [{"role": "system", "content": sys_prompt}, {"role": "user", "content": user_prompt}],
            }).encode("utf-8")
            req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", "Authorization": f"Bearer {openai_key}"}, method="POST")
            with urllib.request.urlopen(req, timeout=8) as r:
                res = json.loads(r.read().decode("utf-8"))
                return res["choices"][0]["message"]["content"]
    except Exception:
        return None
    return None


def answer_copilot_query(message: str, context_type: str = "", context_id: int | None = None) -> dict[str, Any]:
    q = (message or "").strip()
    ql = q.lower()
    arabic = _is_arabic(q)
    snap = _load_snapshot()
    events = snap["events"]
    incidents = snap["incidents"]
    remediations = snap["remediations"]
    devices = snap["devices"]
    scans = snap["scans"]

    provenance = _data_provenance_note(events, arabic)
    proposed = _proposed_actions_for_state(snap, arabic)

    llm_reply = _try_external_llm(q, snap, arabic)
    if llm_reply:
        return {"reply": llm_reply, "intent": "llm_grounded", "provenance": provenance + " • LLM Mode", "proposed_actions": proposed}

    # Check if user references a specific IP or device name
    ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", q)
    id_match = re.search(r"#(\d+)", q)

    # 1. Specific device inspection ("Why is this device at risk?" or IP mentioned)
    if ip_match or any(w in ql for w in ("why is this device", "device at risk", "risky device", "أخطر جهاز", "أخطر الأجهزة", "أجهزة", "risk score", "تقييم المخاطر")):
        target_dev = None
        if ip_match:
            ip = ip_match.group(0)
            target_dev = next((d for d in devices if d["host"] == ip), None)
        if not target_dev and context_type == "device" and devices:
            target_dev = devices[0]
        if not target_dev and devices:
            target_dev = devices[0]

        if not target_dev:
            reply = "لا توجد أجهزة مسجلة حاليًا في قاعدة البيانات." if arabic else "No devices are currently registered in the database."
            return {"reply": reply, "intent": "device_risk", "provenance": provenance, "proposed_actions": []}

        top3 = devices[:3]
        if arabic:
            lines = [
                f"**تقييم مخاطر الجهاز: {target_dev['name']} (`{target_dev['host']}`)**",
                f"- **Risk Score:** `{target_dev['risk_score']}/100` ({target_dev['risk_tier'].upper()})",
                f"- **الأحداث غير المحلولة:** {target_dev['unresolved_events']} | **الحوادث المفتوحة:** {target_dev['open_incidents']} | **منافذ خطرة:** {target_dev['risky_ports'] or 'لا يوجد'}",
                "",
                "**أسباب التقييم:**",
            ]
            for f in target_dev["factors"]:
                lines.append(f"- (+{f['points']} نقطة) {f['label']}")
            if len(top3) > 1:
                lines += ["", "**أكثر 3 أجهزة عرضة للخطر حاليًا:**"]
                for d in top3:
                    lines.append(f"- `{d['host']}` ({d['name']}) — **{d['risk_score']}/100** [{d['risk_tier']}]")
        else:
            lines = [
                f"**Device Risk Assessment: {target_dev['name']} (`{target_dev['host']}`)**",
                f"- **Risk Score:** `{target_dev['risk_score']}/100` ({target_dev['risk_tier'].upper()})",
                f"- **Unresolved Events:** {target_dev['unresolved_events']} | **Open Incidents:** {target_dev['open_incidents']} | **Risky Ports:** {target_dev['risky_ports'] or 'None'}",
                "",
                "**Why this score was assigned:**",
            ]
            for f in target_dev["factors"]:
                lines.append(f"- (+{f['points']} pts) {f['label']}")
            if len(top3) > 1:
                lines += ["", "**Top 3 Highest-Risk Devices:**"]
                for d in top3:
                    lines.append(f"- `{d['host']}` ({d['name']}) — **{d['risk_score']}/100** [{d['risk_tier']}]")
        return {"reply": "\n".join(lines), "intent": "device_risk", "provenance": provenance, "proposed_actions": proposed}

    # 2. 24-hour Security Report
    if any(w in ql for w in ("24", "report", "تقرير", "ملخص اليوم")):
        ev_24 = [e for e in events if _within_hours(e["created_at"], 24)]
        inc_24 = [i for i in incidents if _within_hours(i["created_at"], 24)]
        by_sev = {s: sum(1 for e in ev_24 if e["severity"] == s) for s in ("critical", "high", "medium", "low")}
        top_dev = devices[0] if devices else None
        open_rem = sum(1 for r in remediations if r["status"] in ("pending", "approved"))
        sim_24 = sum(1 for e in ev_24 if e.get("is_simulated"))
        if arabic:
            lines = [
                "**تقرير الأمن السيبراني — آخر 24 ساعة**",
                f"- **إجمالي الأحداث (24 ساعة):** {len(ev_24)} (منها {sim_24} محاكاة)",
                f"- **توزيع الخطورة:** Critical: `{by_sev['critical']}` | High: `{by_sev['high']}` | Medium: `{by_sev['medium']}` | Low: `{by_sev['low']}`",
                f"- **الحوادث الجديدة (24 ساعة):** {len(inc_24)} | **إجمالي الحوادث المفتوحة:** {sum(1 for i in incidents if i['status'] != 'closed')}",
                f"- **مهام المعالجة المفتوحة:** {open_rem}",
                f"- **سلامة سجل التدقيق (Audit Chain):** {'سليم ✔' if snap['audit_chain']['ok'] else 'مكسور ✖'} ({snap['audit_chain']['entries']} سجل)",
            ]
            if top_dev:
                lines.append(f"- **أخطر جهاز:** `{top_dev['host']}` ({top_dev['name']}) بدرجة خطر **{top_dev['risk_score']}/100**")
            if ev_24:
                lines += ["", "**أبرز التهديدات خلال آخر 24 ساعة:**"]
                for e in ev_24[:5]:
                    tag = "[محاكاة]" if e.get("is_simulated") else "[فعلي]"
                    lines.append(f"- #{e['id']} [{e['severity'].upper()}] {e['title']} (`{e.get('source_ip') or '-'}` → `{e.get('target_asset') or '-'}`) {tag}")
        else:
            lines = [
                "**24-Hour Security Operations Report**",
                f"- **Events (Last 24h):** {len(ev_24)} ({sim_24} simulated)",
                f"- **Severity Breakdown:** Critical: `{by_sev['critical']}` | High: `{by_sev['high']}` | Medium: `{by_sev['medium']}` | Low: `{by_sev['low']}`",
                f"- **New Incidents (24h):** {len(inc_24)} | **Total Open Incidents:** {sum(1 for i in incidents if i['status'] != 'closed')}",
                f"- **Open Remediation Tasks:** {open_rem}",
                f"- **Audit Hash Chain:** {'Intact ✔' if snap['audit_chain']['ok'] else 'BROKEN ✖'} ({snap['audit_chain']['entries']} entries)",
            ]
            if top_dev:
                lines.append(f"- **Highest-Risk Device:** `{top_dev['host']}` ({top_dev['name']}) at **{top_dev['risk_score']}/100**")
            if ev_24:
                lines += ["", "**Top Threats in Last 24h:**"]
                for e in ev_24[:5]:
                    tag = "[Simulated]" if e.get("is_simulated") else "[Real]"
                    lines.append(f"- #{e['id']} [{e['severity'].upper()}] {e['title']} (`{e.get('source_ip') or '-'}` → `{e.get('target_asset') or '-'}`) {tag}")
        return {"reply": "\n".join(lines), "intent": "report_24h", "provenance": provenance, "proposed_actions": proposed}

    # 3. Most dangerous / critical incident or how to fix incident
    if any(w in ql for w in ("incident", "أخطر", "حادث", "fix", "remediat", "عالج", "حل", "معالجة")):
        open_incs = sorted(
            [i for i in incidents if i["status"] != "closed"],
            key=lambda x: (_SEV_RANK.get(x["severity"], 0), x["id"]),
            reverse=True,
        )
        target_inc = None
        if id_match:
            iid = int(id_match.group(1))
            target_inc = next((i for i in incidents if i["id"] == iid), None)
        if not target_inc and context_type == "incident" and context_id:
            target_inc = next((i for i in incidents if i["id"] == context_id), None)
        if not target_inc and open_incs:
            target_inc = open_incs[0]

        if not target_inc:
            reply = "لا توجد حوادث مفتوحة حاليًا في النظام." if arabic else "There are currently no open incidents in the database."
            return {"reply": reply, "intent": "incident_analysis", "provenance": provenance, "proposed_actions": proposed}

        playbook = []
        try:
            playbook = json.loads(target_inc.get("recommended_playbook") or "[]")
        except Exception:
            playbook = []
        if not playbook:
            playbook = explain_risk(target_inc["severity"], target_inc["title"], target_inc["description"])["next_steps"]

        if arabic:
            lines = [
                f"**أخطر Incident مفتوح حاليًا: #{target_dev['id'] if False else target_inc['id']} — {target_inc['title']}**",
                f"- **الخطورة:** `{target_inc['severity'].upper()}` | **الحالة:** `{target_inc['status']}`",
                f"- **المصدر:** `{target_inc.get('source_ip') or 'غير محدد'}` → **الهدف:** `{target_inc.get('target_asset') or 'غير محدد'}` | **MITRE:** `{target_inc.get('mitre_id') or '-'}`",
                "",
                "**خطوات المعالجة المقترحة (تتطلب تأكيد المسؤول قبل التنفيذ):**",
            ]
            for idx, step in enumerate(playbook, 1):
                lines.append(f"{idx}. {step}")
        else:
            lines = [
                f"**Highest-Priority Open Incident: #{target_inc['id']} — {target_inc['title']}**",
                f"- **Severity:** `{target_inc['severity'].upper()}` | **Status:** `{target_inc['status']}`",
                f"- **Source IP:** `{target_inc.get('source_ip') or 'N/A'}` → **Target:** `{target_inc.get('target_asset') or 'N/A'}` | **MITRE:** `{target_inc.get('mitre_id') or '-'}`",
                "",
                "**Recommended Remediation Playbook (operator confirmation required):**",
            ]
            for idx, step in enumerate(playbook, 1):
                lines.append(f"{idx}. {step}")

        inc_actions = [
            {
                "action": "contain_incident",
                "params": {"incident_id": target_inc["id"]},
                "label": (f"احتواء Incident #{target_inc['id']}" if arabic else f"Contain Incident #{target_inc['id']}"),
                "requires_confirmation": True,
                "risk": "medium",
            },
            {
                "action": "create_remediation",
                "params": {"incident_id": target_inc["id"]},
                "label": (f"إنشاء مهمة Remediation لـ #{target_inc['id']}" if arabic else f"Create Remediation Task for #{target_inc['id']}"),
                "requires_confirmation": True,
                "risk": "low",
            },
        ]
        return {"reply": "\n".join(lines), "intent": "incident_analysis", "provenance": provenance, "proposed_actions": inc_actions}

    # 4. Vulnerabilities / CVE / External Scans
    if any(w in ql for w in ("vulnerab", "ثغر", "scan", "فحص", "cve", "cvss", "header", "tls")):
        vulns = snap["vulns"]
        findings_summary: list[tuple[str, dict[str, Any]]] = []
        for s in scans[:10]:
            try:
                flist = json.loads(s.get("findings_json") or "[]")
            except Exception:
                flist = []
            for f in flist:
                if f.get("severity") in ("critical", "high", "medium"):
                    findings_summary.append((s["target"], f))
        risky_devs = [d for d in devices if d["risky_ports"]]
        if arabic:
            lines = ["**ملخص الثغرات (CVE / CVSS) والمخاطر المكتشفة:**"]
            if vulns:
                lines.append(f"- ثغرات CVE/CWE المسجلة ({len(vulns)}):")
                for v in vulns[:5]:
                    lines.append(f"  - **`{v['cve_id']}` (CVSS {v['cvss_score']})** [{v['severity'].upper()}] على `{v['asset']}`: {v['title']}")
            if findings_summary:
                lines.append(f"- نتائج فحوصات الويب (External Scans): {len(findings_summary)} ملاحظة:")
                for tgt, f in findings_summary[:4]:
                    lines.append(f"  - [{f['severity'].upper()}] `{tgt}`: {f['title']} — {f['recommendation']}")
            if risky_devs:
                lines.append(f"- أجهزة بمنافذ شبكية خطرة مفتوحة: {len(risky_devs)}:")
                for d in risky_devs[:5]:
                    lines.append(f"  - `{d['host']}` ({d['name']}): منافذ {d['risky_ports']}")
        else:
            lines = ["**Critical Vulnerabilities (CVE / CVSS) & Exposure Summary:**"]
            if vulns:
                lines.append(f"- Tracked CVE/CWE Findings ({len(vulns)}):")
                for v in vulns[:5]:
                    lines.append(f"  - **`{v['cve_id']}` (CVSS {v['cvss_score']})** [{v['severity'].upper()}] on `{v['asset']}`: {v['title']}")
            if findings_summary:
                lines.append(f"- External Posture Scan Findings ({len(findings_summary)}):")
                for tgt, f in findings_summary[:4]:
                    lines.append(f"  - [{f['severity'].upper()}] `{tgt}`: {f['title']} — {f['recommendation']}")
            if risky_devs:
                lines.append(f"- Internal Hosts with Risky Open Ports ({len(risky_devs)}):")
                for d in risky_devs[:5]:
                    lines.append(f"  - `{d['host']}` ({d['name']}): ports {d['risky_ports']}")
        return {"reply": "\n".join(lines), "intent": "vulnerabilities", "provenance": provenance, "proposed_actions": proposed}

    # 4b. User Behavior Analytics, Threat Intel & Digital Forensics
    if any(w in ql for w in ("uba", "behavior", "سلوك", "forensic", "أدلة", "intel", "ioc", "threat intel")):
        uba_risky = [u for u in snap["uba"] if u["anomaly_score"] >= 50]
        ti_items = snap["ti"][:5]
        for_items = snap["forensics"][:4]
        if arabic:
            lines = [
                "**تحليل سلوك المستخدمين (UBA) والاستخبارات والأدلة الرقمية:**",
                f"- **أنشطة مستخدمين شاذة (UBA >= 50):** {len(uba_risky)}",
            ]
            for u in uba_risky[:3]:
                lines.append(f"  - `{u['username']}` من `{u['source_ip']}` ({u['action']}) — درجة الشذوذ **{u['anomaly_score']}/100**")
            lines.append(f"- **مؤشرات Threat Intel المسجلة:** {len(snap['ti'])}")
            for t in ti_items[:3]:
                lines.append(f"  - `{t['indicator']}` [{t['reputation']}] — {t['threat_family']} ({t['country']})")
            lines.append(f"- **أدلة Digital Forensics المحفوظة:** {len(snap['forensics'])}")
            for fa in for_items[:2]:
                lines.append(f"  - #{fa['id']} `{fa['host']}` ({fa['artifact_type']}) SHA-256: `{fa['sha256'][:16]}...`")
        else:
            lines = [
                "**UBA, Threat Intelligence & Digital Forensics Summary:**",
                f"- **Anomalous User Activities (Score >= 50):** {len(uba_risky)}",
            ]
            for u in uba_risky[:3]:
                lines.append(f"  - `{u['username']}` from `{u['source_ip']}` ({u['action']}) — Anomaly **{u['anomaly_score']}/100**")
            lines.append(f"- **Threat Intel IOCs Tracked:** {len(snap['ti'])}")
            for t in ti_items[:3]:
                lines.append(f"  - `{t['indicator']}` [{t['reputation']}] — {t['threat_family']} ({t['country']})")
            lines.append(f"- **Forensic Artifacts Collected:** {len(snap['forensics'])}")
            for fa in for_items[:2]:
                lines.append(f"  - #{fa['id']} `{fa['host']}` ({fa['artifact_type']}) SHA-256: `{fa['sha256'][:16]}...`")
        return {"reply": "\n".join(lines), "intent": "ti_uba_forensics", "provenance": provenance, "proposed_actions": proposed}

    # 5. Active attacks / Analyze security events (default smart analysis)
    active_events = [e for e in events if e["status"] != "resolved"]
    crit_high = [e for e in active_events if e["severity"] in ("critical", "high")]
    mitre_counts: dict[str, int] = {}
    for e in active_events:
        if e.get("mitre_id"):
            key = f"{e['mitre_id']} ({e.get('mitre_name') or e.get('threat_type')})"
            mitre_counts[key] = mitre_counts.get(key, 0) + 1
    top_mitre = sorted(mitre_counts.items(), key=lambda x: -x[1])[:4]

    if arabic:
        has_attacks = len(crit_high) > 0
        lines = [
            f"**تحليل الحالة الأمنية والأحداث ({'يوجد تهديدات نشطة ⚠' if has_attacks else 'الوضع مستقر نسبيًا'})**",
            f"- **الأحداث النشطة (غير المحلولة):** {len(active_events)} (منها **{len(crit_high)}** Critical/High)",
            f"- **الحوادث المفتوحة:** {sum(1 for i in incidents if i['status'] != 'closed')}",
        ]
        if crit_high:
            lines += ["", "**أخطر الأحداث النشطة حاليًا:**"]
            for e in crit_high[:4]:
                sim = "[محاكاة]" if e.get("is_simulated") else "[فعلي]"
                lines.append(f"- **#{e['id']} [{e['severity'].upper()}]** {e['title']} | المصدر: `{e.get('source_ip') or '-'}` → الهدف: `{e.get('target_asset') or '-'}` {sim}")
        if top_mitre:
            lines += ["", "**أبرز تقنيات MITRE ATT&CK المرصودة:**"]
            for m, c in top_mitre:
                lines.append(f"- `{m}`: {c} حدث")
        lines += ["", f"_ملاحظة: {provenance}_"]
    else:
        has_attacks = len(crit_high) > 0
        lines = [
            f"**Security Events & Threat Analysis ({'Active High/Critical Threats Detected ⚠' if has_attacks else 'No Active High/Critical Threats'})**",
            f"- **Active Unresolved Events:** {len(active_events)} (**{len(crit_high)}** Critical/High)",
            f"- **Open Incidents:** {sum(1 for i in incidents if i['status'] != 'closed')}",
        ]
        if crit_high:
            lines += ["", "**Most Urgent Active Events:**"]
            for e in crit_high[:4]:
                sim = "[Simulated]" if e.get("is_simulated") else "[Real]"
                lines.append(f"- **#{e['id']} [{e['severity'].upper()}]** {e['title']} | Src: `{e.get('source_ip') or '-'}` → Target: `{e.get('target_asset') or '-'}` {sim}")
        if top_mitre:
            lines += ["", "**Top Detected MITRE ATT&CK Techniques:**"]
            for m, c in top_mitre:
                lines.append(f"- `{m}`: {c} event(s)")
        lines += ["", f"_{provenance}_"]

    return {"reply": "\n".join(lines), "intent": "threat_analysis", "provenance": provenance, "proposed_actions": proposed}


def execute_copilot_action(action: str, params: dict[str, Any], actor: str = "admin-copilot") -> dict[str, Any]:
    """Execute an explicitly confirmed defensive action and record it in the audit chain."""
    ts = now()
    if action == "escalate_event":
        event_id = int(params.get("event_id", 0))
        with db() as con:
            ev = con.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
            if not ev:
                raise ValueError("Event not found.")
            if ev["incident_id"]:
                return {"message": f"Event #{event_id} is already linked to Incident #{ev['incident_id']}.", "incident_id": ev["incident_id"]}
            sev = ev["severity"] if ev["severity"] in ("critical", "high", "medium", "low") else "low"
            analysis = explain_risk(ev["severity"], ev["title"], ev["details"])
            desc = f"Escalated via AI Copilot from event #{event_id} ({ev['source']}).\n\n{ev['details']}"
            cur = con.execute(
                """INSERT INTO incidents(title,severity,description,status,created_at,source_ip,target_asset,mitre_id,recommended_playbook,updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (ev["title"], sev, desc[:4000], "open", ts, ev["source_ip"], ev["target_asset"], ev["mitre_id"], json.dumps(analysis["next_steps"]), ts),
            )
            inc_id = int(cur.lastrowid)
            con.execute("UPDATE events SET incident_id=?, status='triaged' WHERE id=?", (inc_id, event_id))
        audit("copilot.escalate", f"event #{event_id} -> incident #{inc_id}", actor=actor)
        return {"message": f"Confirmed: Event #{event_id} escalated to Incident #{inc_id}.", "incident_id": inc_id}

    if action == "contain_incident":
        inc_id = int(params.get("incident_id", 0))
        with db() as con:
            cur = con.execute("UPDATE incidents SET status='contained', updated_at=? WHERE id=?", (ts, inc_id))
            if cur.rowcount == 0:
                raise ValueError("Incident not found.")
            create_notification(con, "info", f"Incident #{inc_id} Contained", "Containment confirmed by operator via AI Copilot.", "incident", inc_id)
        audit("copilot.contain", f"incident #{inc_id} marked contained", actor=actor)
        return {"message": f"Confirmed: Incident #{inc_id} status updated to 'contained'."}

    if action == "approve_remediation":
        task_id = int(params.get("task_id", 0))
        with db() as con:
            cur = con.execute("UPDATE remediation_tasks SET status='approved', updated_at=? WHERE id=?", (ts, task_id))
            if cur.rowcount == 0:
                raise ValueError("Remediation task not found.")
        audit("copilot.approve_remediation", f"task #{task_id} approved", actor=actor)
        return {"message": f"Confirmed: Remediation task #{task_id} approved for execution."}

    if action == "create_remediation":
        inc_id = int(params.get("incident_id", 0))
        with db() as con:
            inc = con.execute("SELECT * FROM incidents WHERE id=?", (inc_id,)).fetchone()
            if not inc:
                raise ValueError("Incident not found.")
            playbook = json.loads(inc["recommended_playbook"] or "[]")
            rec = " | ".join(playbook[:3]) if playbook else "Investigate root cause and harden affected host."
            asset = inc["target_asset"] or inc["source_ip"] or "lab-host"
            cur = con.execute(
                """INSERT INTO remediation_tasks(title,asset,recommendation,status,created_at,updated_at,incident_id,priority,action_type)
                   VALUES(?,?,?,?,?,?,?,?,?)""",
                (f"Remediate Incident #{inc_id}: {inc['title'][:80]}", asset, rec, "pending", ts, ts, inc_id, inc["severity"], "manual"),
            )
            tid = int(cur.lastrowid)
        audit("copilot.create_remediation", f"task #{tid} created for incident #{inc_id}", actor=actor)
        return {"message": f"Confirmed: Remediation task #{tid} created for Incident #{inc_id}.", "task_id": tid}

    if action in ("block_ip", "isolate_host"):
        indicator = str(params.get("indicator") or "").strip()
        reason = str(params.get("reason") or "Approved via AI Copilot")
        inc_id = params.get("incident_id")
        return apply_response_action(action, indicator, reason, incident_id=inc_id, actor=actor)

    raise ValueError(f"Unsupported copilot action: {action}")
