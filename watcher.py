import argparse
import atexit
import ctypes
from ctypes import wintypes
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import threading
import time

try:
    from sni_spoof.utils.network_tools import get_default_interface_ipv4
except ImportError:
    def get_default_interface_ipv4(addr="8.8.8.8") -> str:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect((addr, 53))
        except OSError:
            return ""
        else:
            return s.getsockname()[0]
        finally:
            s.close()

LOCAL_HOSTS = {"127.0.0.1", "0.0.0.0", "localhost"}
DEFAULT_LISTEN_PORT = 40443
TEST_WINDOW_SEC = 25.0
IFACE_CHECK_INTERVAL_SEC = 2.0
MUTEX_NAME = "Local\\PattN_SNI_Spoofing_Watcher"

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_PATTN_DIR = BASE_DIR.parents[1]
SNI_CONFIG_PATH = BASE_DIR / "config.json"
LOG_PATH = BASE_DIR / "sni-spoofing.log"
BASE_PYTHON = Path(sys.base_prefix) / "python.exe"
VENV_SITE_PACKAGES = BASE_DIR / "venv" / "Lib" / "site-packages"
MAIN_PY = BASE_DIR / "sni_spoof" / "main.py"

TH32CS_SNAPPROCESS = 0x00000002
INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
ERROR_ALREADY_EXISTS = 183
SYNCHRONIZE = 0x00100000
WAIT_TIMEOUT = 0x00000102


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.POINTER(wintypes.ULONG)),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_kernel32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
_kernel32.CreateMutexW.restype = wintypes.HANDLE
_kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
_kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
_kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
_kernel32.Process32FirstW.restype = wintypes.BOOL
_kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
_kernel32.Process32NextW.restype = wintypes.BOOL
_kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_kernel32.OpenProcess.restype = wintypes.HANDLE
_kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
_kernel32.WaitForSingleObject.restype = wintypes.DWORD
_kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
_kernel32.CloseHandle.restype = wintypes.BOOL


def setup_logging() -> logging.Logger:
    logger = logging.getLogger("sni_watcher")
    if logger.handlers:
        return logger
    logger.setLevel(logging.INFO)
    handler = RotatingFileHandler(
        LOG_PATH, maxBytes=1_048_576, backupCount=2, encoding="utf-8"
    )
    handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
    logger.addHandler(handler)
    return logger


def acquire_single_instance_mutex():
    handle = _kernel32.CreateMutexW(None, False, MUTEX_NAME)
    if not handle:
        return None
    if ctypes.get_last_error() == ERROR_ALREADY_EXISTS:
        _kernel32.CloseHandle(handle)
        return False
    return handle


def _find_process_pid(exe_name: str) -> int | None:
    snapshot = _kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snapshot == INVALID_HANDLE_VALUE:
        return None
    target = exe_name.lower()
    entry = PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
    try:
        if not _kernel32.Process32FirstW(snapshot, ctypes.byref(entry)):
            return None
        while True:
            if entry.szExeFile.lower() == target:
                return int(entry.th32ProcessID)
            if not _kernel32.Process32NextW(snapshot, ctypes.byref(entry)):
                return None
    finally:
        _kernel32.CloseHandle(snapshot)


class ProcessTracker:
    """Tracks whether a named process is running using a cached SYNCHRONIZE handle."""

    def __init__(self, exe_name: str = "PattN.exe", miss_cooldown_sec: float = 1.5):
        self.exe_name = exe_name
        self._miss_cooldown_sec = miss_cooldown_sec
        self._last_miss_mono: float = 0.0
        self._handle = None
        self._pid: int | None = None

    def is_running(self) -> bool:
        if self._handle:
            if _kernel32.WaitForSingleObject(self._handle, 0) == WAIT_TIMEOUT:
                return True
            self.close()

        now_mono = time.monotonic()
        if self._last_miss_mono and (now_mono - self._last_miss_mono) < self._miss_cooldown_sec:
            return False

        pid = _find_process_pid(self.exe_name)
        if pid is None:
            self._last_miss_mono = now_mono
            return False

        self._last_miss_mono = 0.0
        handle = _kernel32.OpenProcess(SYNCHRONIZE, False, pid)
        if handle:
            if _kernel32.WaitForSingleObject(handle, 0) == WAIT_TIMEOUT:
                self._handle = handle
                self._pid = pid
                return True
            _kernel32.CloseHandle(handle)
            # Handle may have exited right during OpenProcess; re-scan once for a replacement instance.
            if _find_process_pid(self.exe_name) is not None:
                return True
            self._last_miss_mono = time.monotonic()
            return False
        return True

    def close(self) -> None:
        self._last_miss_mono = 0.0
        if self._handle:
            _kernel32.CloseHandle(self._handle)
            self._handle = None
            self._pid = None


def is_process_running(exe_name: str = "PattN.exe") -> bool:
    return _find_process_pid(exe_name) is not None


def _to_int_port(value) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _walk_outbound(node, listen_port: int) -> bool:
    if isinstance(node, dict):
        host = node.get("address") if "address" in node else node.get("server")
        port = node.get("port") if "port" in node else node.get("server_port")
        if (
            isinstance(host, str)
            and host.strip().lower() in LOCAL_HOSTS
            and _to_int_port(port) == listen_port
        ):
            return True
        return any(_walk_outbound(v, listen_port) for v in node.values())
    if isinstance(node, list):
        return any(_walk_outbound(item, listen_port) for item in node)
    return False


def has_local_outbound(data: object, listen_port: int) -> bool:
    if not isinstance(data, dict):
        return False
    outbounds = data.get("outbounds")
    if not isinstance(outbounds, list):
        return False
    return _walk_outbound(outbounds, listen_port)


def config_needs_sni(path: Path, listen_port: int, cache: dict[str, tuple[int, int, int, bool]]) -> bool:
    key = str(path)
    prev = cache.get(key)
    try:
        st = os.stat(path)
    except FileNotFoundError:
        cache.pop(key, None)
        return False
    except OSError:
        return prev[3] if prev and prev[2] == listen_port else False

    if prev and prev[0] == st.st_mtime_ns and prev[1] == st.st_size and prev[2] == listen_port:
        return prev[3]

    try:
        with open(path, "r", encoding="utf-8-sig") as f:
            data = json.load(f)
    except (PermissionError, OSError, json.JSONDecodeError):
        return prev[3] if prev and prev[2] == listen_port else False

    matched = has_local_outbound(data, listen_port)
    cache[key] = (st.st_mtime_ns, st.st_size, listen_port, matched)
    return matched


def should_run(
    bin_configs_dir: Path,
    listen_port: int,
    start_time_ns: int,
    now_ts: float,
    cache: dict[str, tuple],
    test_window_sec: float = TEST_WINDOW_SEC,
) -> tuple[bool, str]:
    for active_name in ("config.json", "configPre.json"):
        if config_needs_sni(bin_configs_dir / active_name, listen_port, cache):
            return True, active_name

    try:
        dir_mtime_ns = os.stat(bin_configs_dir).st_mtime_ns
    except OSError:
        return False, ""

    now_ns = int(now_ts * 1_000_000_000)
    prev_dir = cache.get("__dir_scan__")
    if (
        prev_dir
        and prev_dir[0] == dir_mtime_ns
        and prev_dir[1] == listen_port
        and dir_mtime_ns < (now_ns - 50_000_000)
    ):
        match_path, match_name, match_mtime = prev_dir[2], prev_dir[3], prev_dir[4]
        if match_path is None:
            return False, ""
        if (now_ts - match_mtime) <= test_window_sec and config_needs_sni(
            Path(match_path), listen_port, cache
        ):
            return True, match_name
        cache["__dir_scan__"] = (dir_mtime_ns, listen_port, None, "", 0.0)
        return False, ""

    seen_test_keys: set[str] = set()
    match_info: tuple[str, str, float] | None = None
    try:
        with os.scandir(bin_configs_dir) as entries:
            for entry in entries:
                if not (entry.name.startswith("configTest") and entry.name.endswith(".json")):
                    continue
                try:
                    st = entry.stat()
                except OSError:
                    continue
                if st.st_mtime_ns < start_time_ns:
                    continue
                if (now_ts - st.st_mtime) > test_window_sec:
                    continue
                entry_path = Path(entry.path)
                seen_test_keys.add(str(entry_path))
                if config_needs_sni(entry_path, listen_port, cache):
                    match_info = (str(entry_path), entry.name, st.st_mtime)
                    break
    except OSError:
        pass

    if match_info is not None:
        cache["__dir_scan__"] = (
            dir_mtime_ns,
            listen_port,
            match_info[0],
            match_info[1],
            match_info[2],
        )
        return True, match_info[1]

    cache["__dir_scan__"] = (dir_mtime_ns, listen_port, None, "", 0.0)
    active_keys = {str(bin_configs_dir / "config.json"), str(bin_configs_dir / "configPre.json")}
    for cached_key in list(cache.keys()):
        if (
            cached_key != "__dir_scan__"
            and cached_key not in active_keys
            and cached_key not in seen_test_keys
        ):
            cache.pop(cached_key, None)

    return False, ""


def read_config_meta(config_path: Path) -> tuple[int, str, tuple[int, int] | None]:
    try:
        st = os.stat(config_path)
        sig = (st.st_mtime_ns, st.st_size)
    except OSError:
        return DEFAULT_LISTEN_PORT, "", None
    try:
        with open(config_path, "r", encoding="utf-8-sig") as f:
            data = json.load(f)
        port = _to_int_port(data.get("LISTEN_PORT")) or DEFAULT_LISTEN_PORT
        connect_ip = str(data.get("CONNECT_IP", "")).strip()
        return port, connect_ip, sig
    except (OSError, json.JSONDecodeError):
        return DEFAULT_LISTEN_PORT, "", sig


def should_restart_for_interface_change(running_iface: str, current_iface: str) -> bool:
    return bool(current_iface and running_iface and current_iface != running_iface)


def _pipe_output(proc: subprocess.Popen, logger: logging.Logger) -> None:
    if proc.stdout is None:
        return
    try:
        for raw in proc.stdout:
            line = raw.rstrip()
            if line:
                logger.info("[engine] %s", line)
    except OSError:
        pass


def start_engine(logger: logging.Logger) -> subprocess.Popen:
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONPATH"] = (
        str(VENV_SITE_PACKAGES)
        + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    )
    proc = subprocess.Popen(
        [str(BASE_PYTHON), "-u", str(MAIN_PY), "--config", str(SNI_CONFIG_PATH)],
        cwd=str(BASE_DIR),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        creationflags=creation_flags,
    )
    threading.Thread(target=_pipe_output, args=(proc, logger), daemon=True).start()
    return proc


def stop_engine(proc: subprocess.Popen | None, logger: logging.Logger, reason: str) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        logger.info("Stopping SNI-Spoofing (%s)", reason)
        proc.terminate()
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            logger.warning("SNI-Spoofing did not exit in time; tree-killing pid=%s", proc.pid)
            creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                creationflags=creation_flags,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            proc.wait(timeout=2.0)


def parse_clients_arg(client_args: list[str] | None, pattn_dir: str) -> list[tuple[str, Path]]:
    clients: list[tuple[str, Path]] = []
    if client_args:
        for item in client_args:
            if "=" not in item:
                raise ValueError(f"Invalid --client '{item}', expected ExeName=DirPath")
            exe_name, dir_path = item.split("=", 1)
            exe_name = exe_name.strip()
            dir_path = dir_path.strip()
            if not exe_name or not dir_path:
                raise ValueError(f"Invalid --client '{item}', expected ExeName=DirPath")
            clients.append((exe_name, Path(dir_path).resolve()))
    else:
        clients.append(("PattN.exe", Path(pattn_dir).resolve()))
    return clients


def main() -> int:
    parser = argparse.ArgumentParser(description="On-demand headless SNI-Spoofing watcher for PattN/v2rayN")
    parser.add_argument("--pattn-dir", default=str(DEFAULT_PATTN_DIR))
    parser.add_argument("--client", action="append", help="ExeName=DirPath (repeatable)")
    args = parser.parse_args()

    clients = [
        (exe_name, client_dir / "binConfigs", ProcessTracker(exe_name), {})
        for exe_name, client_dir in parse_clients_arg(args.client, args.pattn_dir)
    ]

    logger = setup_logging()
    mutex = acquire_single_instance_mutex()
    if mutex is False:
        logger.info("Another watcher instance is already running; exiting.")
        return 0

    stop_requested = threading.Event()

    def _on_signal(_signum, _frame):
        stop_requested.set()

    for sig_name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            signal.signal(sig, _on_signal)

    start_time_ns = time.time_ns()
    proc: subprocess.Popen | None = None
    running_cfg_sig: tuple[int, int] | None = None
    running_iface = ""
    last_iface_check = 0.0
    last_crash_at = 0.0

    def _cleanup():
        stop_engine(proc, logger, "watcher exit")
        for _exe, _dir, tracker, _cache in clients:
            tracker.close()
        if mutex:
            _kernel32.CloseHandle(mutex)

    atexit.register(_cleanup)
    monitored = ", ".join(f"{exe} -> {bdir}" for exe, bdir, _t, _c in clients)
    logger.info("Watcher started (monitoring %s)", monitored)

    while not stop_requested.is_set():
        listen_port, connect_ip, cfg_sig = read_config_meta(SNI_CONFIG_PATH)

        if proc is not None and proc.poll() is not None:
            logger.warning("SNI-Spoofing exited unexpectedly with code %s", proc.returncode)
            proc = None
            running_cfg_sig = None
            running_iface = ""
            last_crash_at = time.monotonic()

        any_client_up = False
        needed = False
        trigger_reason = ""
        now_ts = time.time()
        for exe_name, bin_configs_dir, tracker, client_cache in clients:
            if tracker.is_running():
                any_client_up = True
                if not needed:
                    hit, reason = should_run(
                        bin_configs_dir, listen_port, start_time_ns, now_ts, client_cache
                    )
                    if hit:
                        needed = True
                        trigger_reason = f"{exe_name}:{reason}"

        if needed:
            if proc is not None and cfg_sig != running_cfg_sig:
                logger.info("Config changed; restarting SNI-Spoofing")
                stop_engine(proc, logger, "config reload")
                proc = None
                running_cfg_sig = None
                running_iface = ""

            now_mono = time.monotonic()
            if proc is not None and (now_mono - last_iface_check) >= IFACE_CHECK_INTERVAL_SEC:
                last_iface_check = now_mono
                current_iface = get_default_interface_ipv4(connect_ip) if connect_ip else ""
                if should_restart_for_interface_change(running_iface, current_iface):
                    logger.info(
                        "Outbound interface changed (%s -> %s); restarting SNI-Spoofing",
                        running_iface,
                        current_iface,
                    )
                    stop_engine(proc, logger, "interface change")
                    proc = None
                    running_cfg_sig = None
                    running_iface = ""

            if proc is None and (time.monotonic() - last_crash_at) >= 2.0:
                try:
                    proc = start_engine(logger)
                    running_cfg_sig = cfg_sig
                    running_iface = get_default_interface_ipv4(connect_ip) if connect_ip else ""
                    last_iface_check = time.monotonic()
                    logger.info(
                        "Started SNI-Spoofing pid=%s (trigger=%s, port=%s, iface=%s)",
                        proc.pid,
                        trigger_reason,
                        listen_port,
                        running_iface or "unknown",
                    )
                except OSError as exc:
                    logger.error("Failed to start SNI-Spoofing: %s", exc)
                    last_crash_at = time.monotonic()
        else:
            if proc is not None:
                reason = "clients closed" if not any_client_up else "active config changed"
                stop_engine(proc, logger, reason)
                proc = None
                running_cfg_sig = None
                running_iface = ""

        stop_requested.wait(0.25 if any_client_up else 1.5)

    stop_engine(proc, logger, "shutdown")
    proc = None
    for _exe, _dir, tracker, _cache in clients:
        tracker.close()
    logger.info("Watcher stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
