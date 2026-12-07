import os
from http.server import ThreadingHTTPServer

from services.http_util import JsonHandler
from services.telemetry import log_event


class EgressProxyHandler(JsonHandler):
    """Sinkhole HTTP proxy that logs outbound requests without forwarding off-host."""

    def _record_egress(self, method: str) -> None:
        _ = self.read_json()
        log_event("egress-proxy", "TA0011", "egress_intercepted", method=method, target=self.path, src_ip=self.client_ip(), severity="high")
        self.send_json(200, {"egress_logged": True, "method": method, "target": self.path})

    def do_GET(self) -> None:
        self._record_egress("GET")

    def do_POST(self) -> None:
        self._record_egress("POST")


def create_server(host: str = "0.0.0.0", port: int = 8888) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), EgressProxyHandler)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8888"))
    create_server(port=port).serve_forever()
