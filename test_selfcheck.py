import asyncio
import gc
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time

from sni_spoof.main import find_tls_sni_split_offset, load_config, relay_pair
from sni_spoof.utils.network_tools import get_physical_interface_ipv4_and_index
import watcher


def test_outbound_matchers() -> None:
    assert watcher.has_local_outbound(
        {"outbounds": [{"tag": "proxy", "protocol": "vless", "settings": {"address": "127.0.0.1", "port": 40443}}]},
        40443,
    )
    assert watcher.has_local_outbound(
        {"outbounds": [{"tag": "proxy", "settings": {"address": "0.0.0.0", "port": "40443"}}]},
        40443,
    )
    assert watcher.has_local_outbound(
        {"outbounds": [{"tag": "proxy", "settings": {"vnext": [{"address": "127.0.0.1", "port": 40443}]}}]},
        40443,
    )
    assert watcher.has_local_outbound(
        {"outbounds": [{"tag": "proxy", "settings": {"servers": [{"address": "localhost", "port": 40443}]}}]},
        40443,
    )
    assert watcher.has_local_outbound(
        {"outbounds": [{"type": "vless", "server": "127.0.0.1", "server_port": 40443}]},
        40443,
    )
    assert not watcher.has_local_outbound(
        {"outbounds": [{"tag": "proxy", "settings": {"address": "188.114.98.0", "port": 443}}]},
        40443,
    )
    assert not watcher.has_local_outbound(
        {"outbounds": [{"tag": "proxy", "settings": {"address": "127.0.0.1", "port": 10808}}]},
        40443,
    )
    assert not watcher.has_local_outbound(
        {
            "inbounds": [{"listen": "127.0.0.1", "port": 40443}],
            "outbounds": [{"tag": "proxy", "settings": {"address": "188.114.98.0", "port": 443}}],
        },
        40443,
    )


def test_should_run_and_test_window() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        bin_configs = Path(tmp)
        cache: dict[str, tuple[int, int, int, bool]] = {}

        (bin_configs / "config.json").write_text(
            json.dumps({"outbounds": [{"settings": {"address": "188.114.98.0", "port": 443}}]}),
            encoding="utf-8",
        )

        stale_test = bin_configs / "configTest_old.json"
        stale_test.write_text(
            json.dumps({"outbounds": [{"settings": {"address": "127.0.0.1", "port": 40443}}]}),
            encoding="utf-8",
        )
        old_ts = time.time() - 10.0
        os.utime(stale_test, (old_ts, old_ts))

        start_time_ns = time.time_ns()
        needed, reason = watcher.should_run(bin_configs, 40443, start_time_ns, time.time(), cache)
        assert not needed, f"Expected stale configTest to be ignored, got {reason}"

        fresh_test = bin_configs / "configTest_new.json"
        fresh_test.write_text(
            json.dumps({"outbounds": [{"settings": {"address": "127.0.0.1", "port": 40443}}]}),
            encoding="utf-8",
        )
        fresh_mtime = fresh_test.stat().st_mtime
        needed, reason = watcher.should_run(bin_configs, 40443, start_time_ns, fresh_mtime + 1.0, cache)
        assert needed and reason == "configTest_new.json"
        assert "__dir_scan__" in cache

        needed, reason = watcher.should_run(bin_configs, 40443, start_time_ns, fresh_mtime + 2.0, cache)
        assert needed and reason == "configTest_new.json"

        needed, _ = watcher.should_run(bin_configs, 40443, start_time_ns, fresh_mtime + 26.0, cache)
        assert not needed

        fresh_test.unlink()
        time.sleep(0.06)
        newer_test = bin_configs / "configTest_newer.json"
        newer_test.write_text(
            json.dumps({"outbounds": [{"settings": {"address": "127.0.0.1", "port": 40443}}]}),
            encoding="utf-8",
        )
        newer_mtime = newer_test.stat().st_mtime
        needed, reason = watcher.should_run(bin_configs, 40443, start_time_ns, newer_mtime + 1.0, cache)
        assert needed and reason == "configTest_newer.json"


async def _run_relay_loop_check() -> None:
    loop = asyncio.get_running_loop()
    assert isinstance(loop, asyncio.ProactorEventLoop)
    loop_errors: list[dict] = []

    def handler(_loop, context):
        loop_errors.append(context)

    loop.set_exception_handler(handler)

    async def exercise_connection(abrupt_rst: bool) -> None:
        listener1 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener1.bind(("127.0.0.1", 0))
        listener1.listen(1)
        port1 = listener1.getsockname()[1]

        listener2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener2.bind(("127.0.0.1", 0))
        listener2.listen(1)
        port2 = listener2.getsockname()[1]

        client = socket.create_connection(("127.0.0.1", port1))
        relay_in, _ = listener1.accept()
        listener1.close()

        relay_out = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        relay_out.connect(("127.0.0.1", port2))
        server, _ = listener2.accept()
        listener2.close()

        for s in (client, relay_in, relay_out, server):
            s.setblocking(False)

        relay_task = asyncio.create_task(relay_pair(relay_in, relay_out))
        await asyncio.sleep(0.02)

        await loop.sock_sendall(client, b"hello-out")
        got_server = await loop.sock_recv(server, 1024)
        assert got_server == b"hello-out"

        await loop.sock_sendall(server, b"hello-in")
        got_client = await loop.sock_recv(client, 1024)
        assert got_client == b"hello-in"

        if abrupt_rst:
            client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        client.close()

        await asyncio.wait_for(relay_task, timeout=2.0)
        server.close()

    for _ in range(10):
        await exercise_connection(abrupt_rst=False)
        await exercise_connection(abrupt_rst=True)

    await asyncio.sleep(0.05)
    gc.collect()
    assert not loop_errors, f"Unexpected ProactorEventLoop errors: {loop_errors}"


def test_relay_proactor_no_winerror6() -> None:
    asyncio.run(_run_relay_loop_check())


def test_tls_sni_split_offset() -> None:
    sni = b"farsnewsir.pages.dev"
    ctx = ssl.create_default_context()
    in_bio = ssl.MemoryBIO()
    out_bio = ssl.MemoryBIO()
    ssl_obj = ctx.wrap_bio(in_bio, out_bio, server_hostname=sni.decode())
    try:
        ssl_obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    real_ch = out_bio.read()
    cut = find_tls_sni_split_offset(real_ch)
    assert cut is not None and 0 < cut < len(real_ch)
    assert sni not in real_ch[:cut] and sni not in real_ch[cut:]

    dummy_ext = struct.pack("!HH", 0x0033, 1500) + (b"\xaa" * 1500)
    sni_entry = b"\x00" + struct.pack("!H", len(sni)) + sni
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    sni_ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    extensions = dummy_ext + sni_ext
    body = (
        b"\x03\x03" + (b"\x11" * 32)
        + b"\x00"
        + struct.pack("!HH", 2, 0x1301)
        + b"\x01\x00"
        + struct.pack("!H", len(extensions)) + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    big_ch = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
    assert len(big_ch) > 1500
    big_cut = find_tls_sni_split_offset(big_ch)
    assert big_cut is not None and 0 < big_cut < len(big_ch)
    assert sni not in big_ch[:big_cut] and sni not in big_ch[big_cut:]

    assert find_tls_sni_split_offset(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n") is None


def test_load_config_validation() -> None:
    base_cfg = {
        "LISTEN_HOST": "127.0.0.1",
        "LISTEN_PORT": 40443,
        "CONNECT_IP": "188.114.98.0",
        "CONNECT_PORT": 443,
        "FAKE_SNI": "python.org",
    }
    with tempfile.TemporaryDirectory() as tmp:
        cfg_file = Path(tmp) / "config.json"

        cfg_file.write_text(json.dumps(base_cfg), encoding="utf-8")
        loaded = load_config(str(cfg_file))
        assert loaded.listen_host == "127.0.0.1"
        assert loaded.listen_port == 40443
        assert loaded.connect_ip == "188.114.98.0"
        assert loaded.connect_port == 443
        assert loaded.fake_sni == b"python.org"

        bad_cases = [
            {"CONNECT_IP": "1.2.3.4 or true"},
            {"LISTEN_HOST": "not-an-ip"},
            {"LISTEN_PORT": 0},
            {"LISTEN_PORT": 70000},
            {"CONNECT_PORT": True},
            {"FAKE_SNI": ""},
            {"FAKE_SNI": "a" * 201},
        ]
        for patch in bad_cases:
            bad = dict(base_cfg)
            bad.update(patch)
            cfg_file.write_text(json.dumps(bad), encoding="utf-8")
            try:
                load_config(str(cfg_file))
                raise AssertionError(f"Expected ValueError for {patch}")
            except ValueError:
                pass


def test_process_tracker() -> None:
    exe_name = Path(sys.executable).name
    tracker = watcher.ProcessTracker(exe_name)
    try:
        assert tracker.is_running() is True
        assert tracker._handle is not None
        assert tracker.is_running() is True
    finally:
        tracker.close()
    assert tracker._handle is None

    missing = watcher.ProcessTracker("__nonexistent_sni_test_process__.exe", miss_cooldown_sec=5.0)
    assert missing.is_running() is False
    first_miss = missing._last_miss_mono
    assert first_miss > 0.0
    assert missing.is_running() is False
    assert missing._last_miss_mono == first_miss


def test_interface_change_detection() -> None:
    assert watcher.should_restart_for_interface_change("10.88.0.108", "192.168.0.2") is True
    assert watcher.should_restart_for_interface_change("192.168.0.2", "192.168.0.2") is False
    assert watcher.should_restart_for_interface_change("192.168.0.2", "") is False
    assert watcher.should_restart_for_interface_change("", "192.168.0.2") is False


def test_base_python_imports_pydivert() -> None:
    venv_sp = Path(__file__).resolve().parent / "venv" / "Lib" / "site-packages"
    if not venv_sp.is_dir():
        return
    base_py = Path(sys.base_prefix) / "python.exe"
    env = os.environ.copy()
    env["PYTHONPATH"] = str(venv_sp)
    res = subprocess.run(
        [str(base_py), "-c", "import pydivert; print(pydivert.__version__)"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, f"Base python failed importing pydivert: {res.stderr}"


def test_physical_interface_skips_tun() -> None:
    ip, if_idx = get_physical_interface_ipv4_and_index("188.114.98.0")
    assert ip and not ip.startswith(("172.18.0.", "172.19.0.", "198.18.")), f"Unexpected TUN IP: {ip}"
    assert if_idx > 0, f"Expected positive interface index, got {if_idx}"


def test_parse_clients_arg() -> None:
    parsed = watcher.parse_clients_arg(
        [
            r"PattN.exe=C:\Program Files\PattN-windows-64",
            r"v2rayN.exe=C:\Program Files\v2rayN-windows-64",
        ],
        r"C:\Program Files\PattN-windows-64",
    )
    assert len(parsed) == 2
    assert parsed[0][0] == "PattN.exe" and parsed[0][1].name == "PattN-windows-64"
    assert parsed[1][0] == "v2rayN.exe" and parsed[1][1].name == "v2rayN-windows-64"


if __name__ == "__main__":
    test_outbound_matchers()
    test_should_run_and_test_window()
    test_relay_proactor_no_winerror6()
    test_tls_sni_split_offset()
    test_load_config_validation()
    test_process_tracker()
    test_interface_change_detection()
    test_base_python_imports_pydivert()
    test_physical_interface_skips_tun()
    test_parse_clients_arg()
    print("ALL SELF-CHECKS PASSED")
