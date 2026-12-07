from contextlib import closing
import os
import sqlite3
from http.server import ThreadingHTTPServer

from services.http_util import JsonHandler
from services.telemetry import log_event

SEED_RECORDS = [
    ("emp-001", "Alice Rivera", "Engineering", "alice@lab.local"),
    ("emp-002", "Bob Chen", "Finance", "bob@lab.local"),
    ("emp-003", "Carol Patel", "IT", "carol@lab.local"),
]


def _init_db(db_path: str) -> None:
    if db_path != ":memory:":
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
    with closing(sqlite3.connect(db_path)) as conn:
        with conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS records (id TEXT PRIMARY KEY, name TEXT, dept TEXT, email TEXT)"
            )
            count = conn.execute("SELECT COUNT(*) FROM records").fetchone()[0]
            if count == 0:
                conn.executemany("INSERT INTO records VALUES (?, ?, ?, ?)", SEED_RECORDS)


class InternalApiHandler(JsonHandler):
    def do_GET(self) -> None:
        if self.path == "/health":
            self.send_json(200, {"status": "ok"})
            return
        if self.path == "/records":
            db_path = os.environ.get("DB_PATH", "/data/internal.db")
            _init_db(db_path)
            with closing(sqlite3.connect(db_path)) as conn:
                rows = conn.execute("SELECT id, name, dept, email FROM records").fetchall()
            records = [{"id": r[0], "name": r[1], "dept": r[2], "email": r[3]} for r in rows]
            log_event("internal-api", "TA0009", "records_queried", count=len(records), target="/records", src_ip=self.client_ip(), severity="medium")
            self.send_json(200, {"records": records})
            return
        if self.path == "/probe":
            log_event("internal-api", "TA0008", "lateral_pivot_hit", technique="T1021", target="/probe", src_ip=self.client_ip(), severity="high")
            self.send_json(200, {"internal_host": "internal-api:8082", "network": "internal_net", "status": "reachable"})
            return
        self.send_json(404, {"error": "not_found"})


def create_server(host: str = "0.0.0.0", port: int = 8082) -> ThreadingHTTPServer:
    _init_db(os.environ.get("DB_PATH", "/data/internal.db"))
    return ThreadingHTTPServer((host, port), InternalApiHandler)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8082"))
    create_server(port=port).serve_forever()
