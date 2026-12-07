import base64
import hashlib
import hmac
import json
import os
import time
from http.server import ThreadingHTTPServer

from services.http_util import JsonHandler
from services.telemetry import log_event

# Lab-only mock identity (never use static passwords in production)
USERS = {
    "admin": {"password": "admin-lab-password", "role": "admin", "dept": "IT"},
}
_FAILED_COUNTS: dict[str, tuple[int, float]] = {}
LOCKOUT_THRESHOLD = 5
LOCKOUT_TTL = int(os.environ.get("LOCKOUT_TTL", "60"))


def _secret() -> bytes:
    return os.environ.get("JWT_SECRET", "dev-lab-secret-change-me").encode("utf-8")


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def sign_token(username: str, role: str, ttl_seconds: int = 3600) -> str:
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
    payload = _b64(
        json.dumps({"sub": username, "role": role, "exp": int(time.time()) + ttl_seconds}).encode("utf-8")
    )
    msg = f"{header}.{payload}".encode("ascii")
    sig = _b64(hmac.new(_secret(), msg, hashlib.sha256).digest())
    return f"{header}.{payload}.{sig}"


def verify_token(token: str) -> dict | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    msg = f"{parts[0]}.{parts[1]}".encode("ascii")
    expected = _b64(hmac.new(_secret(), msg, hashlib.sha256).digest())
    if not hmac.compare_digest(parts[2], expected):
        return None
    try:
        claims = json.loads(_unb64(parts[1]).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(claims, dict) or claims.get("exp", 0) < time.time():
        return None
    return claims


class IdpHandler(JsonHandler):
    def do_GET(self) -> None:
        if self.path == "/health":
            self.send_json(200, {"status": "ok"})
            return
        if self.path == "/users":
            log_event("idp", "TA0007", "user_directory_enum", path=self.path, target="/users", src_ip=self.client_ip(), severity="low")
            public_users = [{"username": u, "role": info["role"], "dept": info["dept"]} for u, info in USERS.items()]
            self.send_json(200, {"users": public_users})
            return
        self.send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        if self.path == "/token":
            body = self.read_json()
            username = str(body.get("username", ""))
            password = str(body.get("password", ""))
            now = time.time()
            fails, locked_until = _FAILED_COUNTS.get(username, (0, 0.0))
            if locked_until and now >= locked_until:
                fails, locked_until = 0, 0.0
                _FAILED_COUNTS.pop(username, None)
            if fails >= LOCKOUT_THRESHOLD:
                log_event("idp", "TA0040", "account_lockout", username=username, target=username, src_ip=self.client_ip(), severity="high")
                self.send_json(429, {"error": "account_locked", "retry_after": max(1, int(locked_until - now))})
                return
            user = USERS.get(username)
            if not user or not hmac.compare_digest(password, user["password"]):
                fails += 1
                lock_ts = (now + LOCKOUT_TTL) if fails >= LOCKOUT_THRESHOLD else 0.0
                _FAILED_COUNTS[username] = (fails, lock_ts)
                log_event("idp", "TA0006", "auth_failed", username=username, target=username, src_ip=self.client_ip(), severity="medium")
                self.send_json(401, {"error": "invalid_credentials"})
                return
            _FAILED_COUNTS.pop(username, None)
            token = sign_token(username, user["role"])
            log_event("idp", "TA0006", "token_issued", username=username, role=user["role"], target=username, src_ip=self.client_ip(), severity="low")
            self.send_json(200, {"access_token": token, "role": user["role"]})
            return

        if self.path == "/unlock":
            body = self.read_json()
            target_user = body.get("username")
            if target_user:
                _FAILED_COUNTS.pop(str(target_user), None)
            else:
                _FAILED_COUNTS.clear()
            log_event("idp", "TA0004", "accounts_unlocked", target=str(target_user or "all"), src_ip=self.client_ip(), severity="low")
            self.send_json(200, {"unlocked": target_user or "all"})
            return

        if self.path == "/verify":
            body = self.read_json()
            claims = verify_token(str(body.get("token", "")))
            if not claims:
                self.send_json(401, {"valid": False})
                return
            self.send_json(200, {"valid": True, "claims": claims})
            return

        self.send_json(404, {"error": "not_found"})


def create_server(host: str = "0.0.0.0", port: int = 8081) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), IdpHandler)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8081"))
    create_server(port=port).serve_forever()
