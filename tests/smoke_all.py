import base64
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from services import detections, sigma_matcher

BASE = os.environ.get("ATTCK_BASE_URL", "http://127.0.0.1:8080")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "admin-lab-password")


def req(path: str, method: str = "GET", body: dict | None = None, token: str | None = None, headers: dict | None = None):
    h = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        h["Content-Type"] = "application/json"
    if token:
        h["Authorization"] = f"Bearer {token}"
    r = urllib.request.Request(f"{BASE}{path}", data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(r, timeout=15) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (raw if "text/html" in resp.headers.get("Content-Type", "") else json.loads(raw))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def _synth_regex(pat: str) -> str:
    if "Users" in pat and "Documents" in pat:
        return "C:\\Users\\user\\Documents\\"
    if "{2,}" in pat and "\\." in pat:
        return "example.com"
    if "chmod" in pat and "+s" in pat:
        return "chmod +s /tmp/x"
    s = re.sub(r"\(\?[imsx:-]+\)", "", pat)
    s = s.replace("\\b", "").replace("^", "").replace("$", "")
    for _ in range(4):
        s = re.sub(r"\((?:\?:)?([^()|]+)\|[^()]+\)", r"\1", s)
    s = s.replace("\\s+", " ").replace("\\s*", " ").replace("\\s", " ")
    s = s.replace("\\d+", "123").replace("\\d", "1").replace("\\w+", "abc").replace("\\w", "a")
    s = s.replace("[^\\\\]+", "user").replace("[^/]+", "user").replace("[^\\s]+", "arg")
    s = s.replace(".*", "x").replace(".+", "x").replace("\\.", ".").replace("\\\\", "\\").replace("\\/", "/")
    s = re.sub(r"\\([^a-zA-Z0-9])", r"\1", s)
    s = re.sub(r"\[([A-Za-z])[^\]]*\][+*?]?", r"\1", s)
    s = re.sub(r"\[[^\]]+\][+*?]?", "a", s)
    s = re.sub(r"[+*?{}()]", "", s)
    return s.strip() or "test"


def _collect_sel_roles(sel: object, roles_by_field: dict[str, dict[str, str]]) -> None:
    if isinstance(sel, list):
        for item in sel:
            if isinstance(item, dict):
                _collect_sel_roles(item, roles_by_field)
                return
        if sel:
            roles_by_field.setdefault("log", {})["contains"] = str(sel[0])
        return
    if not isinstance(sel, dict):
        return
    for k, v in sel.items():
        parts = str(k).split("|")
        field = parts[0]
        mods = [m.lower() for m in parts[1:]]
        vals = v if isinstance(v, list) else [v]
        bucket = roles_by_field.setdefault(field, {})
        if "re" in mods:
            cand = _synth_regex(str(vals[0]))
            bucket["exact"] = cand if re.search(str(vals[0]), cand, re.I) else str(vals[0])
        elif "cidr" in mods:
            bucket["exact"] = str(vals[0]).split("/")[0]
        elif "base64" in mods or "base64offset" in mods:
            val = base64.b64encode(str(vals[0]).encode("utf-8")).decode("ascii")
            bucket["contains"] = f"{bucket['contains']} {val}" if "contains" in bucket else val
        elif "all" in mods:
            val = " ".join(str(x) for x in vals)
            bucket["contains"] = f"{bucket['contains']} {val}" if "contains" in bucket else val
        elif "startswith" in mods:
            bucket["start"] = str(vals[0])
        elif "endswith" in mods:
            bucket["end"] = str(vals[0])
        elif "contains" in mods:
            val = str(vals[0])
            bucket["contains"] = f"{bucket['contains']} {val}" if "contains" in bucket else val
        else:
            bucket["exact"] = str(vals[0])


def _assemble_ev(roles_by_field: dict[str, dict[str, str]]) -> dict:
    ev = {}
    for field, roles in roles_by_field.items():
        if "exact" in roles and len(roles) == 1:
            ev[field] = roles["exact"]
        else:
            mid = " ".join(x for x in (roles.get("contains", ""), roles.get("exact", "")) if x)
            end = roles.get("end", "")
            sep = "x" if (mid and end and end.startswith(("\\", ".")) and not mid.endswith(end)) else ""
            ev[field] = f"{roles.get('start', '')}{mid}{sep}{end}"
    return ev


def _build_samples() -> list[dict]:
    in_cat = {t["id"] for t in detections.CATALOG["techniques"]}
    rules_path = os.path.join(os.path.dirname(__file__), "..", "services", "cybercore_rules.json")
    rules = json.load(open(rules_path, encoding="utf-8"))
    by_tech: dict[str, list[dict]] = {}
    for r in rules:
        if r["technique"] in in_cat:
            by_tech.setdefault(r["technique"], []).append(r)

    samples = []
    for tid, rlist in sorted(by_tech.items()):
        chosen = None
        for r in rlist:
            cond = r.get("condition", "")
            pos = cond.split(" and not ", 1)[0].strip() if " and not " in cond else cond
            roles_by_field: dict[str, dict[str, str]] = {}
            for sname, sel in r["selections"].items():
                if sname.startswith("filter"):
                    continue
                if sname in pos or "1 of" in pos or "all of" in pos or not cond:
                    _collect_sel_roles(sel, roles_by_field)
                    if "1 of" in pos:
                        break
            ev = _assemble_ev(roles_by_field)
            if ev and any(h["technique"] == tid for h in sigma_matcher.match_event(ev, limit=100)):
                chosen = ev
                break
        if chosen:
            chosen["src_ip"] = "198.51.100.77"
            samples.append(chosen)
    return samples


def main() -> None:
    st, html = req("/", headers={"Accept": "text/html"})
    assert st == 200 and "tickClock" in html
    assert req("/directory")[0] == 200
    assert req("/admin")[0] == 401

    for _ in range(6):
        req("/login", "POST", {"username": "probe", "password": "wrong"})

    st, admin = req("/login", "POST", {"username": "admin", "password": ADMIN_PASS})
    assert st == 200
    tok = admin["access_token"]

    if "--reset" in sys.argv:
        assert req("/reset", "POST", token=tok)[0] == 200

    assert req("/api/export", token=tok)[0] == 200
    assert req("/api/pivot", "POST", token=tok)[0] == 200
    assert req("/api/webhook", "POST", {"url": "http://example.invalid/smoke"}, token=tok)[0] == 200
    assert req("/api/keys", "POST", token=tok)[0] == 201
    assert req("/api/audit/clear", "POST", token=tok)[0] == 403
    assert req("/api/unlock", "POST", {"username": "probe"}, token=tok)[0] == 200

    try:
        subprocess.run(
            ["docker", "compose", "exec", "-T", "web", "sh", "-c", "cat /etc/passwd >/dev/null; sleep 0.15"],
            check=False,
            capture_output=True,
            timeout=10,
        )
    except OSError:
        pass

    samples = _build_samples()
    matched = 0
    for i in range(0, len(samples), 50):
        matched += req("/api/ingest", "POST", {"events": samples[i : i + 50]}, token=tok)[1]["matched"]

    rep = req("/report", token=tok)[1]
    alerts = req("/alerts", token=tok)[1]["alerts"]
    nav = req("/navigator-layer", token=tok)[1]
    cat = req("/catalog", token=tok)[1]
    in_cat = {t["id"] for t in cat["techniques"]}
    with urllib.request.urlopen(f"{BASE}/stream?token={tok}", timeout=5) as s:
        ev1 = s.readline().decode("utf-8").strip()
        _ = s.readline()
        _ = s.readline()
        req("/api/keys", "POST", token=tok, headers={"X-Forwarded-For": "203.0.113.55"})
        ev2 = s.readline().decode("utf-8").strip()
        d2 = json.loads(s.readline().decode("utf-8")[6:])
        assert ev1 == "event: snapshot" and ev2 == "event: update"

    v20_hits = len(set(d2["technique_counts"]) & in_cat)
    print(
        f"SMOKE_ALL_OK samples={len(samples)} matched={matched} "
        f"alerts={len(alerts)} tactics={len(rep['covered_tactics'])}/15 "
        f"hit_techs={v20_hits}/706 nav={len(nav['techniques'])}"
    )


if __name__ == "__main__":
    main()
