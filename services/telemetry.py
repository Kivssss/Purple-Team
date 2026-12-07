import json
import os
import threading
from datetime import datetime, timezone

_LOCK = threading.Lock()


def log_event(service: str, tactic: str, event: str, **fields) -> dict:
    """Append a structured JSONL telemetry event to LOG_FILE and stdout."""
    record = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "service": service,
        "tactic": tactic,
        "event": event,
        **fields,
    }
    line = json.dumps(record, separators=(",", ":"))
    log_path = os.environ.get("LOG_FILE", "")
    with _LOCK:
        print(line, flush=True)
        if log_path:
            os.makedirs(os.path.dirname(log_path), exist_ok=True)
            with open(log_path, "a", encoding="utf-8") as f:
                f.write(line + "\n")
    return record
