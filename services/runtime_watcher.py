import os
import time

from services.telemetry import log_event

SHELL_BINS = {"sh", "bash", "ash", "dash", "zsh"}
DISCOVERY_BINS = {"ps", "top", "whoami", "id", "uname", "env", "ss", "netstat", "ls", "find", "cat"}
NET_BINS = {"curl", "wget", "nc", "ncat", "socat"}
CRON_PATHS = ("/etc/crontab", "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly")
CRED_PATHS = ("/etc/passwd", "/etc/shadow", "/etc/group")

# Maps binary name -> (tactic, technique, event_name)
BIN_RULES = {
    **{b: ("TA0002", "T1059.004", "runtime_shell_spawn") for b in SHELL_BINS},
    **{b: ("TA0007", "T1057", "runtime_discovery_cmd") for b in DISCOVERY_BINS},
    **{b: ("TA0011", "T1105", "runtime_net_tool") for b in NET_BINS},
}


def _read_proc_snapshot(proc_root: str = "/proc") -> dict[str, tuple[str, str]]:
    """Return {pid: (comm, cmdline)} for all numeric PIDs under proc_root."""
    snap: dict[str, tuple[str, str]] = {}
    if not os.path.isdir(proc_root):
        return snap
    for entry in os.listdir(proc_root):
        if not entry.isdigit():
            continue
        base = os.path.join(proc_root, entry)
        try:
            with open(os.path.join(base, "comm"), "r", encoding="utf-8", errors="replace") as f:
                comm = f.read().strip()
            with open(os.path.join(base, "cmdline"), "r", encoding="utf-8", errors="replace") as f:
                cmdline = f.read().replace("\x00", " ").strip()
            snap[entry] = (comm, cmdline)
        except OSError:
            continue
    return snap


def _read_watch_mtimes(paths: tuple[str, ...]) -> dict[str, float]:
    mtimes: dict[str, float] = {}
    for p in paths:
        if os.path.isfile(p):
            try:
                mtimes[p] = os.stat(p).st_mtime
            except OSError:
                continue
        elif os.path.isdir(p):
            try:
                for entry in os.listdir(p):
                    full = os.path.join(p, entry)
                    if os.path.isfile(full):
                        mtimes[full] = os.stat(full).st_mtime
            except OSError:
                continue
    return mtimes


def classify_process(comm: str, cmdline: str) -> tuple[str, str, str] | None:
    name = os.path.basename(comm).strip()
    if any(cp in cmdline for cp in ("/etc/shadow", "/etc/passwd")):
        return ("TA0006", "T1003.008", "runtime_cred_file_access")
    if name in {"crontab", "cron", "crond"} or "/etc/cron" in cmdline:
        return ("TA0003", "T1053.003", "runtime_cron_modified")
    if name in BIN_RULES:
        return BIN_RULES[name]
    if name.startswith("python") and (" -c " in cmdline or "http.server" in cmdline):
        return ("TA0002", "T1059.006", "runtime_python_exec")
    return None


def poll_once(
    seen_pids: dict[str, tuple[str, str]],
    seen_tmp: set[str],
    proc_root: str = "/proc",
    tmp_root: str = "/tmp",
    seen_etc: dict[str, float] | None = None,
    cron_paths: tuple[str, ...] = CRON_PATHS,
    cred_paths: tuple[str, ...] = CRED_PATHS,
) -> tuple[dict[str, tuple[str, str]], set[str], dict[str, float], list[dict]]:
    events: list[dict] = []
    current_procs = _read_proc_snapshot(proc_root)
    for pid, (comm, cmdline) in current_procs.items():
        if pid in seen_pids:
            continue
        match = classify_process(comm, cmdline)
        if match:
            tactic, technique, event_name = match
            events.append(
                log_event(
                    "runtime-watcher",
                    tactic,
                    event_name,
                    technique=technique,
                    pid=pid,
                    comm=comm,
                    cmdline=cmdline[:160],
                    target=cmdline[:80] or comm,
                    src_ip="container:web",
                    severity="high" if tactic in ("TA0002", "TA0006", "TA0011", "TA0003") else "medium",
                )
            )

    current_tmp = set(os.listdir(tmp_root)) if os.path.isdir(tmp_root) else set()
    for fname in sorted(current_tmp - seen_tmp):
        events.append(log_event("runtime-watcher", "TA0002", "runtime_tmp_created", technique="T1105", file=fname, target=f"/tmp/{fname}", src_ip="container:web", severity="medium"))
    for fname in sorted(seen_tmp - current_tmp):
        events.append(log_event("runtime-watcher", "TA0005", "runtime_tmp_deleted", technique="T1070.004", file=fname, target=f"/tmp/{fname}", src_ip="container:web", severity="medium"))

    current_etc = _read_watch_mtimes(cron_paths + cred_paths)
    if seen_etc is not None:
        cred_set = set(cred_paths)
        for path, mtime in sorted(current_etc.items()):
            if seen_etc.get(path) != mtime:
                if path in cred_set:
                    events.append(log_event("runtime-watcher", "TA0006", "runtime_cred_file_access", technique="T1003.008", file=path, target=path, src_ip="container:web", severity="high"))
                else:
                    events.append(log_event("runtime-watcher", "TA0003", "runtime_cron_modified", technique="T1053.003", file=path, target=path, src_ip="container:web", severity="high"))

    return current_procs, current_tmp, current_etc, events


def watch_loop(interval: float = 0.05) -> None:
    proc_root = os.environ.get("PROC_ROOT", "/proc")
    tmp_root = os.environ.get("TMP_ROOT", "/tmp")
    seen_pids = _read_proc_snapshot(proc_root)
    seen_tmp = set(os.listdir(tmp_root)) if os.path.isdir(tmp_root) else set()
    seen_etc = _read_watch_mtimes(CRON_PATHS + CRED_PATHS)
    log_event("runtime-watcher", "TA0007", "runtime_watcher_started", technique="T1057")
    while True:
        time.sleep(interval)
        seen_pids, seen_tmp, seen_etc, _ = poll_once(seen_pids, seen_tmp, proc_root, tmp_root, seen_etc)


if __name__ == "__main__":
    watch_loop()
