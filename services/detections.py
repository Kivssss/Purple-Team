import json
import os
from collections import Counter

_CATALOG_PATH = os.path.join(os.path.dirname(__file__), "attack_catalog.json")
with open(_CATALOG_PATH, "r", encoding="utf-8") as _f:
    CATALOG = json.load(_f)

_MATEKK_PATH = os.path.join(os.path.dirname(__file__), "matekk_coverage.json")
_MATEKK = json.load(open(_MATEKK_PATH, "r", encoding="utf-8")) if os.path.exists(_MATEKK_PATH) else {}
for _tech in CATALOG["techniques"]:
    _meta = _MATEKK.get(_tech["id"])
    if _meta:
        _tech["matekk_rules"] = _meta["rules"]
        _tech["matekk_sources"] = _meta["sources"]
        if _meta.get("fully_covered"):
            _tech["matekk_fully_covered"] = True

TACTICS = [(t["id"], t["name"]) for t in CATALOG["tactics"]]

EVENT_TECHNIQUE_MAP = {
    "portal_landing": "T1595",
    "directory_recon": "T1589.002",
    "user_directory_enum": "T1087.002",
    "auth_failed": "T1110",
    "token_issued": "T1078",
    "login_attempt": "T1078",
    "admin_forbidden": "T1078.003",
    "admin_access": "T1078.003",
    "api_key_created": "T1098.001",
    "audit_tamper_attempt": "T1070",
    "records_queried": "T1213",
    "lateral_pivot_hit": "T1021",
    "lateral_pivot": "T1021",
    "internal_export": "T1041",
    "egress_intercepted": "T1071.001",
    "outbound_webhook": "T1071.001",
    "account_lockout": "T1531",
    "runtime_shell_spawn": "T1059.004",
    "runtime_python_exec": "T1059.006",
    "runtime_discovery_cmd": "T1057",
    "runtime_net_tool": "T1105",
    "runtime_tmp_created": "T1105",
    "runtime_tmp_deleted": "T1070.004",
    "runtime_cron_modified": "T1053.003",
    "runtime_cred_file_access": "T1003.008",
    "runtime_watcher_started": "T1057",
}


def load_events(log_path: str, limit: int = 500) -> list[dict]:
    if not log_path or not os.path.exists(log_path):
        return []
    with open(log_path, "r", encoding="utf-8") as f:
        lines = f.readlines()[-limit:]
    events = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return events


def evaluate_alerts(log_path: str) -> list[dict]:
    """Evaluate lightweight detection rules over JSONL telemetry events."""
    events = load_events(log_path, limit=5000)
    alerts: list[dict] = []

    failed_by_user = Counter(
        e.get("username", "unknown") for e in events if e.get("event") == "auth_failed"
    )
    for user, count in failed_by_user.items():
        if count >= 3:
            alerts.append(
                {
                    "rule": "Brute Force Auth Failures",
                    "severity": "high",
                    "tactic": "TA0006",
                    "count": count,
                    "detail": f"{count} failed logins for {user}",
                }
            )

    forbidden = [e for e in events if e.get("event") in ("admin_forbidden", "admin_unauthenticated")]
    if forbidden:
        alerts.append(
            {
                "rule": "Unauthorized Admin Access Attempt",
                "severity": "medium",
                "tactic": "TA0004",
                "count": len(forbidden),
                "detail": f"last user: {forbidden[-1].get('user', 'anonymous')}",
            }
        )

    exports = [e for e in events if e.get("event") == "internal_export"]
    if exports:
        alerts.append(
            {
                "rule": "Internal Data Export",
                "severity": "medium",
                "tactic": "TA0010",
                "count": len(exports),
                "detail": f"last user: {exports[-1].get('user', 'unknown')}",
            }
        )

    egress = [e for e in events if e.get("event") == "egress_intercepted"]
    if egress:
        alerts.append(
            {
                "rule": "Outbound Egress Intercepted",
                "severity": "high",
                "tactic": "TA0011",
                "count": len(egress),
                "detail": f"last target: {egress[-1].get('target', 'unknown')}",
            }
        )

    for event_name, rule_name, severity, tactic in (
        ("api_key_created", "API Key Persistence Created", "medium", "TA0003"),
        ("audit_tamper_attempt", "Audit Log Tamper Attempt", "high", "TA0005"),
        ("account_lockout", "Account Lockout Impact", "high", "TA0040"),
        ("runtime_shell_spawn", "Runtime Shell Spawn", "high", "TA0002"),
        ("runtime_discovery_cmd", "Runtime Discovery Command", "medium", "TA0007"),
        ("runtime_net_tool", "Runtime Network Tool", "high", "TA0011"),
        ("runtime_tmp_deleted", "Runtime File Deletion", "medium", "TA0005"),
        ("runtime_cron_modified", "Runtime Cron Persistence", "high", "TA0003"),
        ("runtime_cred_file_access", "Runtime Credential File Access", "high", "TA0006"),
        ("lateral_pivot", "Lateral Movement Pivot", "high", "TA0008"),
    ):
        matched = [e for e in events if e.get("event") == event_name]
        if matched:
            last = matched[-1]
            actor = last.get("user") or last.get("username") or last.get("comm") or last.get("file") or "unknown"
            alerts.append(
                {
                    "rule": rule_name,
                    "severity": severity,
                    "tactic": tactic,
                    "count": len(matched),
                    "detail": f"last actor: {actor}",
                }
            )

    sigma_hits = [e for e in events if e.get("event") == "sigma_match"]
    by_rule: dict[str, list[dict]] = {}
    for e in sigma_hits:
        by_rule.setdefault(str(e.get("rule", "Sigma Match")), []).append(e)
    for rname, items in by_rule.items():
        last = items[-1]
        alerts.append(
            {
                "rule": rname,
                "severity": str(last.get("severity", "medium")),
                "tactic": str(last.get("tactic", "TA0002")),
                "count": len(items),
                "detail": f"technique {last.get('technique', '')} (ingested)",
            }
        )

    return alerts


def build_coverage(log_path: str) -> list[dict]:
    counts = Counter(e.get("tactic", "") for e in load_events(log_path, limit=5000))
    return [
        {"id": tid, "name": name, "count": counts.get(tid, 0), "covered": counts.get(tid, 0) > 0}
        for tid, name in TACTICS
    ]


def build_technique_counts(log_path: str) -> dict[str, int]:
    counts: Counter[str] = Counter()
    for e in load_events(log_path, limit=5000):
        tech = e.get("technique") or EVENT_TECHNIQUE_MAP.get(e.get("event", ""), "")
        if tech:
            counts[tech] += 1
    return dict(counts)


def build_report(log_path: str) -> dict:
    events = load_events(log_path, limit=5000)
    alerts = evaluate_alerts(log_path)
    coverage = build_coverage(log_path)
    covered = [c["id"] for c in coverage if c["covered"]]
    lines = [
        "# ATT&CK Exercise Report",
        f"- Total events: {len(events)}",
        f"- Covered tactics ({len(covered)}/{len(TACTICS)}): {', '.join(covered) or 'none'}",
        f"- Triggered alerts ({len(alerts)}):",
        *[f"  - [{a['severity']}] {a['rule']} ({a['tactic']}): {a['detail']}" for a in alerts],
    ]
    return {
        "total_events": len(events),
        "covered_tactics": covered,
        "alerts": alerts,
        "markdown": "\n".join(lines),
    }


def build_navigator_layer(log_path: str) -> dict:
    """Export live technique hits and CyberCore rule metadata as ATT&CK Navigator v4.5 JSON."""
    counts = build_technique_counts(log_path)
    items = []
    for t in CATALOG["techniques"]:
        tid = t["id"]
        hit = counts.get(tid, 0)
        fully = bool(t.get("matekk_fully_covered"))
        if not hit and not fully:
            continue
        items.append(
            {
                "techniqueID": tid,
                "score": hit if hit else 1,
                "color": "#22c55e" if hit else "#eab308",
                "comment": f"live_hits={hit}; cybercore_fully_covered={fully}",
                "enabled": True,
            }
        )
    return {
        "name": "attck-lab-live-coverage",
        "versions": {"attack": "20", "navigator": "4.9.1", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Live attck-lab detections (green) and CyberCore fully_covered rules (yellow).",
        "techniques": items,
    }
