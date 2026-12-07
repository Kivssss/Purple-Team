import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from services import egress_proxy, idp, internal_api, runtime_watcher, sigma_matcher, web


class LabIntegrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmpdir = tempfile.TemporaryDirectory()
        os.environ["LOG_FILE"] = os.path.join(cls.tmpdir.name, "events.jsonl")
        os.environ["DB_PATH"] = os.path.join(cls.tmpdir.name, "internal.db")
        os.environ["JWT_SECRET"] = "test-secret"

        cls.servers = []
        cls.idp_srv = idp.create_server("127.0.0.1", 0)
        cls.internal_srv = internal_api.create_server("127.0.0.1", 0)
        cls.egress_srv = egress_proxy.create_server("127.0.0.1", 0)
        cls.web_srv = web.create_server("127.0.0.1", 0)

        for srv in (cls.idp_srv, cls.internal_srv, cls.egress_srv, cls.web_srv):
            cls.servers.append(srv)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()

        os.environ["IDP_URL"] = f"http://127.0.0.1:{cls.idp_srv.server_address[1]}"
        os.environ["INTERNAL_API_URL"] = f"http://127.0.0.1:{cls.internal_srv.server_address[1]}"
        os.environ["EGRESS_PROXY_URL"] = f"http://127.0.0.1:{cls.egress_srv.server_address[1]}"
        cls.base = f"http://127.0.0.1:{cls.web_srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls) -> None:
        for srv in cls.servers:
            srv.shutdown()
            srv.server_close()
        cls.tmpdir.cleanup()

    def _req(self, path: str, method: str = "GET", body: dict | None = None, token: str | None = None) -> tuple[int, dict]:
        headers = {}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(f"{self.base}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_end_to_end_flows_and_telemetry(self) -> None:
        html_req = urllib.request.Request(f"{self.base}/", headers={"Accept": "text/html"})
        with urllib.request.urlopen(html_req, timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            self.assertIn("ATT&amp;CK Purple-Team Console", resp.read().decode("utf-8"))

        status, data = self._req("/directory")
        self.assertEqual(status, 200)
        self.assertEqual(len(data["users"]), 1)
        self.assertEqual(data["users"][0]["username"], "admin")

        status, _ = self._req("/admin")
        self.assertEqual(status, 401)

        for _ in range(5):
            status, _ = self._req("/login", "POST", {"username": "probe", "password": "wrong"})
            self.assertEqual(status, 401)
        status, lock_res = self._req("/login", "POST", {"username": "probe", "password": "wrong"})
        self.assertEqual(status, 429)
        self.assertEqual(lock_res["error"], "account_locked")

        status, admin_login = self._req("/login", "POST", {"username": "admin", "password": "admin-lab-password"})
        self.assertEqual(status, 200)
        admin_token = admin_login["access_token"]

        status, exported = self._req("/api/export", token=admin_token)
        self.assertEqual(status, 200)
        self.assertEqual(len(exported["records"]), 3)

        status, piv = self._req("/api/pivot", "POST", token=admin_token)
        self.assertEqual(status, 200)
        self.assertEqual(piv["network"], "internal_net")

        status, egress = self._req("/api/webhook", "POST", {"url": "http://example.invalid/hook"}, token=admin_token)
        self.assertEqual(status, 200)
        self.assertTrue(egress["egress_logged"])

        status, key_res = self._req("/api/keys", "POST", token=admin_token)
        self.assertEqual(status, 201)
        self.assertTrue(key_res["key_id"].startswith("lab_"))

        status, _ = self._req("/api/audit/clear", "POST", token=admin_token)
        self.assertEqual(status, 403)

        status, admin_panel = self._req("/admin", token=admin_token)
        self.assertEqual(status, 200)
        self.assertEqual(admin_panel["panel"], "admin")

        status, telemetry = self._req("/telemetry", token=admin_token)
        self.assertEqual(status, 200)
        events = {e["event"] for e in telemetry["events"]}
        self.assertIn("egress_intercepted", events)
        self.assertIn("internal_export", events)
        self.assertIn("admin_unauthenticated", events)

        status, alerts_data = self._req("/alerts", token=admin_token)
        self.assertEqual(status, 200)
        rules = {a["rule"] for a in alerts_data["alerts"]}
        self.assertIn("Brute Force Auth Failures", rules)
        self.assertIn("Internal Data Export", rules)
        self.assertIn("Outbound Egress Intercepted", rules)
        self.assertIn("API Key Persistence Created", rules)
        self.assertIn("Audit Log Tamper Attempt", rules)
        self.assertIn("Account Lockout Impact", rules)

        status, cov = self._req("/coverage", token=admin_token)
        self.assertEqual(status, 200)
        self.assertEqual(len(cov["tactics"]), 15)

        status, cat = self._req("/catalog", token=admin_token)
        self.assertEqual(status, 200)
        self.assertEqual(len(cat["tactics"]), 15)
        self.assertEqual(len(cat["techniques"]), 706)
        self.assertTrue(any(t.get("matekk_rules", 0) > 0 for t in cat["techniques"]))
        self.assertTrue(any(t.get("matekk_fully_covered") for t in cat["techniques"]))

        status, ing = self._req(
            "/api/ingest",
            "POST",
            {"EventID": "4688", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -EncodedCommand SQBFAFgA"},
            token=admin_token,
        )
        self.assertEqual(status, 200)
        self.assertGreaterEqual(ing["matched"], 1)
        self.assertEqual(ing["hits"][0]["technique"], "T1059.001")

        self.assertEqual(runtime_watcher.classify_process("sh", "sh -c whoami")[1], "T1059.004")
        self.assertEqual(runtime_watcher.classify_process("whoami", "whoami")[1], "T1057")
        self.assertEqual(runtime_watcher.classify_process("cat", "cat /etc/shadow")[1], "T1003.008")
        self.assertEqual(runtime_watcher.classify_process("crontab", "crontab -l")[1], "T1053.003")

        cron_dir = os.path.join(self.tmpdir.name, "cron.d")
        os.makedirs(cron_dir, exist_ok=True)
        _, _, seen_etc, _ = runtime_watcher.poll_once({}, set(), proc_root="nonexistent", tmp_root="nonexistent", seen_etc={}, cron_paths=(cron_dir,), cred_paths=())
        with open(os.path.join(cron_dir, "job"), "w", encoding="utf-8") as f:
            f.write("* * * * * root id\n")
        _, _, _, evs = runtime_watcher.poll_once({}, set(), proc_root="nonexistent", tmp_root="nonexistent", seen_etc=seen_etc, cron_paths=(cron_dir,), cred_paths=())
        self.assertTrue(any(e["event"] == "runtime_cron_modified" and e["technique"] == "T1053.003" for e in evs))

        status, rep = self._req("/report", token=admin_token)
        self.assertEqual(status, 200)
        self.assertIn("ATT&CK Exercise Report", rep["markdown"])

        status, nav = self._req("/navigator-layer", token=admin_token)
        self.assertEqual(status, 200)
        self.assertEqual(nav["domain"], "enterprise-attack")
        self.assertGreater(len(nav["techniques"]), 300)

        status, unl = self._req("/api/unlock", "POST", {"username": "probe"}, token=admin_token)
        self.assertEqual(status, 200)
        self.assertEqual(unl["unlocked"], "probe")
        status, probe_res = self._req("/login", "POST", {"username": "probe", "password": "wrong"})
        self.assertEqual(status, 401)

        self.assertTrue(sigma_matcher._eval_condition("(a or b) and not c", {"a": True, "b": False, "c": False}))
        self.assertFalse(sigma_matcher._eval_condition("(a or b) and not c", {"a": True, "b": False, "c": True}))
        self.assertTrue(sigma_matcher._match_value("10.0.5.12", "10.0.0.0/16", ["cidr"]))

        status, reset_res = self._req("/reset", "POST", token=admin_token)
        self.assertEqual(status, 200)
        self.assertTrue(reset_res["reset"])

        status, empty_tel = self._req("/telemetry", token=admin_token)
        self.assertEqual(status, 200)
        self.assertEqual(empty_tel["events"], [])

        stream_req = urllib.request.Request(f"{self.base}/stream?token={admin_token}")
        with urllib.request.urlopen(stream_req, timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            first_ev = resp.readline().decode("utf-8")
            first_data = resp.readline().decode("utf-8")
            _ = resp.readline()
            self.assertIn("event: snapshot", first_ev)
            self.assertIn('"alerts": []', first_data)

            self._req("/api/keys", "POST", token=admin_token)
            upd_ev = resp.readline().decode("utf-8")
            upd_data = resp.readline().decode("utf-8")
            self.assertIn("event: update", upd_ev)
            self.assertIn("API Key Persistence Created", upd_data)
