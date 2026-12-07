from contextlib import closing
import json
import os
import secrets
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

from services.detections import CATALOG, build_coverage, build_navigator_layer, build_report, build_technique_counts, evaluate_alerts, load_events
from services.http_util import JsonHandler
from services.idp import verify_token
from services.sigma_matcher import match_event
from services.telemetry import log_event
from services.ui import DASHBOARD_HTML


def _keys_db_path() -> str:
    explicit = os.environ.get("KEYS_DB", "")
    if explicit:
        return explicit
    log_file = os.environ.get("LOG_FILE", "")
    if log_file:
        return os.path.join(os.path.dirname(log_file), "keys.db")
    return ""


def _save_api_key(key_id: str, owner: str) -> None:
    db_path = _keys_db_path()
    if not db_path:
        return
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    with closing(sqlite3.connect(db_path)) as conn:
        with conn:
            conn.execute("CREATE TABLE IF NOT EXISTS api_keys (key_id TEXT PRIMARY KEY, owner TEXT)")
            conn.execute("INSERT OR REPLACE INTO api_keys (key_id, owner) VALUES (?, ?)", (key_id, owner))


def _post_json(url: str, payload: dict, proxy_url: str | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    opener = (
        urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
        if proxy_url
        else urllib.request.build_opener()
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, {"error": raw}
    except urllib.error.URLError as exc:
        return 502, {"error": str(exc.reason)}


def _get_json(url: str) -> tuple[int, dict]:
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, {"error": exc.reason}
    except urllib.error.URLError as exc:
        return 502, {"error": str(exc.reason)}


class WebHandler(JsonHandler):
    def _auth_claims(self, allow_query: bool = False) -> dict | None:
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            return verify_token(auth[7:].strip())
        if allow_query and "?" in self.path:
            qs = urllib.parse.parse_qs(self.path.split("?", 1)[1])
            tok = qs.get("token", [""])[0]
            if tok:
                return verify_token(tok)
        return None

    def _handle_stream(self) -> None:
        claims = self._auth_claims(allow_query=True)
        if not claims or claims.get("role") != "admin":
            self.send_json(403, {"error": "forbidden"})
            return
        log_path = os.environ.get("LOG_FILE", "")
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.end_headers()

        def push(event_name: str, data: object) -> None:
            payload = f"event: {event_name}\ndata: {json.dumps(data)}\n\n".encode("utf-8")
            self.wfile.write(payload)
            self.wfile.flush()

        try:
            pos = os.path.getsize(log_path) if log_path and os.path.exists(log_path) else 0
            push(
                "snapshot",
                {
                    "alerts": evaluate_alerts(log_path),
                    "events": load_events(log_path, limit=40),
                    "coverage": build_coverage(log_path),
                    "technique_counts": build_technique_counts(log_path),
                },
            )
            ticks = 0
            while True:
                time.sleep(0.1)
                ticks += 1
                if log_path and os.path.exists(log_path):
                    size = os.path.getsize(log_path)
                    if size < pos:
                        pos = 0
                        push("snapshot", {"alerts": [], "events": [], "coverage": build_coverage(log_path), "technique_counts": {}})
                    elif size > pos:
                        with open(log_path, "r", encoding="utf-8") as f:
                            f.seek(pos)
                            chunk = f.read()
                            pos = f.tell()
                        new_events = [json.loads(line) for line in chunk.splitlines() if line.strip()]
                        if new_events:
                            push(
                                "update",
                                {
                                    "alerts": evaluate_alerts(log_path),
                                    "new_events": new_events,
                                    "coverage": build_coverage(log_path),
                                    "technique_counts": build_technique_counts(log_path),
                                },
                            )
                if ticks % 150 == 0:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/stream":
            self._handle_stream()
            return
        if path == "/":
            log_event("web", "TA0043", "portal_landing", path="/", target="/", src_ip=self.client_ip(), severity="low")
            if "text/html" in self.headers.get("Accept", ""):
                self.send_html(200, DASHBOARD_HTML)
                return
            self.send_json(
                200,
                {
                    "service": "attck-lab-portal",
                    "endpoints": ["/directory", "/login", "/admin", "/api/export", "/api/webhook", "/telemetry", "/alerts", "/coverage", "/report", "/stream"],
                },
            )
            return

        if self.path == "/directory":
            log_event("web", "TA0043", "directory_recon", path="/directory", target="/directory", src_ip=self.client_ip(), severity="low")
            idp_url = os.environ.get("IDP_URL", "http://127.0.0.1:8081")
            status, data = _get_json(f"{idp_url}/users")
            self.send_json(status, data)
            return

        if self.path == "/admin":
            claims = self._auth_claims()
            if not claims:
                log_event("web", "TA0001", "admin_unauthenticated", target="/admin", src_ip=self.client_ip(), severity="medium")
                self.send_json(401, {"error": "unauthorized"})
                return
            if claims.get("role") != "admin":
                log_event("web", "TA0004", "admin_forbidden", user=claims.get("sub"), role=claims.get("role"), target="/admin", src_ip=self.client_ip(), severity="medium")
                self.send_json(403, {"error": "forbidden"})
                return
            log_event("web", "TA0004", "admin_access", user=claims.get("sub"), target="/admin", src_ip=self.client_ip(), severity="low")
            self.send_json(200, {"panel": "admin", "user": claims.get("sub"), "status": "ok"})
            return

        if self.path == "/api/export":
            claims = self._auth_claims()
            if not claims:
                log_event("web", "TA0009", "export_unauthenticated", target="/api/export", src_ip=self.client_ip(), severity="medium")
                self.send_json(401, {"error": "unauthorized"})
                return
            internal_url = os.environ.get("INTERNAL_API_URL", "http://127.0.0.1:8082")
            status, data = _get_json(f"{internal_url}/records")
            log_event("web", "TA0010", "internal_export", user=claims.get("sub"), status=status, target="/api/export", src_ip=self.client_ip(), severity="medium")
            self.send_json(status, data)
            return

        if self.path == "/telemetry":
            claims = self._auth_claims()
            if not claims or claims.get("role") != "admin":
                self.send_json(403, {"error": "forbidden"})
                return
            log_path = os.environ.get("LOG_FILE", "")
            self.send_json(200, {"events": load_events(log_path, limit=50)})
            return

        if self.path == "/alerts":
            claims = self._auth_claims()
            if not claims or claims.get("role") != "admin":
                self.send_json(403, {"error": "forbidden"})
                return
            log_path = os.environ.get("LOG_FILE", "")
            self.send_json(200, {"alerts": evaluate_alerts(log_path)})
            return

        if path == "/coverage":
            claims = self._auth_claims()
            if not claims or claims.get("role") != "admin":
                self.send_json(403, {"error": "forbidden"})
                return
            self.send_json(200, {"tactics": build_coverage(os.environ.get("LOG_FILE", ""))})
            return

        if path == "/catalog":
            claims = self._auth_claims()
            if not claims or claims.get("role") != "admin":
                self.send_json(403, {"error": "forbidden"})
                return
            self.send_json(200, CATALOG)
            return

        if path == "/report":
            claims = self._auth_claims()
            if not claims or claims.get("role") != "admin":
                self.send_json(403, {"error": "forbidden"})
                return
            self.send_json(200, build_report(os.environ.get("LOG_FILE", "")))
            return

        if path == "/navigator-layer":
            claims = self._auth_claims()
            if not claims or claims.get("role") != "admin":
                self.send_json(403, {"error": "forbidden"})
                return
            self.send_json(200, build_navigator_layer(os.environ.get("LOG_FILE", "")))
            return

        self.send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        if self.path == "/login":
            body = self.read_json()
            idp_url = os.environ.get("IDP_URL", "http://127.0.0.1:8081")
            status, data = _post_json(f"{idp_url}/token", body)
            sev = "high" if status == 429 else ("medium" if status >= 400 else "low")
            log_event("web", "TA0001", "login_attempt", username=body.get("username", ""), status=status, target=body.get("username", "/login"), src_ip=self.client_ip(), severity=sev)
            self.send_json(status, data)
            return

        if self.path == "/api/webhook":
            claims = self._auth_claims()
            if not claims:
                self.send_json(401, {"error": "unauthorized"})
                return
            body = self.read_json()
            target_url = str(body.get("url", ""))
            if not target_url.startswith(("http://", "https://")):
                self.send_json(400, {"error": "invalid_url"})
                return
            proxy_url = os.environ.get("EGRESS_PROXY_URL", "http://127.0.0.1:8888")
            status, data = _post_json(target_url, {"source": "attck-lab", "user": claims.get("sub")}, proxy_url=proxy_url)
            log_event("web", "TA0011", "outbound_webhook", user=claims.get("sub"), target=target_url, status=status, src_ip=self.client_ip(), severity="high")
            self.send_json(status, data)
            return

        if self.path == "/api/keys":
            claims = self._auth_claims()
            if not claims:
                self.send_json(401, {"error": "unauthorized"})
                return
            key_id = f"lab_{secrets.token_hex(8)}"
            owner = str(claims.get("sub", "unknown"))
            _save_api_key(key_id, owner)
            log_event("web", "TA0003", "api_key_created", user=claims.get("sub"), key_id=key_id, target=f"key:{key_id}", src_ip=self.client_ip(), severity="medium")
            self.send_json(201, {"key_id": key_id, "owner": owner})
            return

        if self.path == "/api/unlock":
            claims = self._auth_claims()
            if not claims or claims.get("role") != "admin":
                self.send_json(403, {"error": "forbidden"})
                return
            idp_url = os.environ.get("IDP_URL", "http://127.0.0.1:8081")
            status, data = _post_json(f"{idp_url}/unlock", self.read_json())
            self.send_json(status, data)
            return

        if self.path == "/api/pivot":
            claims = self._auth_claims()
            if not claims:
                self.send_json(401, {"error": "unauthorized"})
                return
            internal_url = os.environ.get("INTERNAL_API_URL", "http://127.0.0.1:8082")
            status, data = _get_json(f"{internal_url}/probe")
            log_event("web", "TA0008", "lateral_pivot", user=claims.get("sub"), target="internal-api:8082/probe", src_ip=self.client_ip(), severity="high")
            self.send_json(status, data)
            return

        if self.path == "/api/audit/clear":
            claims = self._auth_claims()
            actor = claims.get("sub") if claims else "anonymous"
            log_event("web", "TA0005", "audit_tamper_attempt", user=actor, target="/logs/events.jsonl", src_ip=self.client_ip(), severity="high")
            self.send_json(403, {"error": "audit_log_immutable"})
            return

        if self.path == "/api/ingest":
            claims = self._auth_claims()
            ingest_key = os.environ.get("INGEST_KEY", "")
            hdr_key = self.headers.get("X-Ingest-Key", "")
            if not claims and not (ingest_key and hdr_key == ingest_key):
                self.send_json(401, {"error": "unauthorized"})
                return
            body = self.read_json()
            items = body.get("events") if isinstance(body.get("events"), list) else [body]
            matched = []
            src_ip = self.client_ip()
            for item in items[:50]:
                if not isinstance(item, dict):
                    continue
                target = str(item.get("Hostname") or item.get("TargetImage") or item.get("Image") or item.get("CommandLine") or "ingest")[:80]
                item_ip = str(item.get("src_ip") or item.get("SourceIp") or src_ip)
                for hit in match_event(item):
                    rec = log_event(
                        "sigma-ingest",
                        hit["tactic"],
                        "sigma_match",
                        technique=hit["technique"],
                        rule=hit["rule"],
                        severity=hit["severity"],
                        target=target,
                        src_ip=item_ip,
                    )
                    matched.append(rec)
            self.send_json(200, {"ingested": len(items[:50]), "matched": len(matched), "hits": matched})
            return

        if self.path == "/reset":
            claims = self._auth_claims()
            if not claims or claims.get("role") != "admin":
                self.send_json(403, {"error": "forbidden"})
                return
            log_path = os.environ.get("LOG_FILE", "")
            if log_path and os.path.exists(log_path):
                with open(log_path, "w", encoding="utf-8"):
                    pass
            self.send_json(200, {"reset": True})
            return

        self.send_json(404, {"error": "not_found"})


def create_server(host: str = "0.0.0.0", port: int = 8080) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), WebHandler)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    create_server(port=port).serve_forever()
