import argparse
import asyncio
from dataclasses import dataclass
import ipaddress
import json
import logging
import os
import signal
import socket
import threading

try:
    from .utils.network_tools import get_physical_interface_ipv4_and_index
    from .utils.packet_templates import ClientHelloMaker
    from .fake_tcp import FakeInjectiveConnection, FakeTcpInjector
except ImportError:
    from utils.network_tools import get_physical_interface_ipv4_and_index
    from utils.packet_templates import ClientHelloMaker
    from fake_tcp import FakeInjectiveConnection, FakeTcpInjector


DATA_MODE = "tls"
BYPASS_METHOD = "wrong_seq"


@dataclass(frozen=True)
class SpoofConfig:
    listen_host: str
    listen_port: int
    connect_ip: str
    connect_port: int
    fake_sni: bytes
    interface_ipv4: str
    interface_index: int = 0


def resolve_default_config_path() -> str:
    script_dir = os.path.dirname(os.path.abspath(__file__))
    local_cfg = os.path.join(script_dir, "config.json")
    if os.path.isfile(local_cfg):
        return local_cfg
    return os.path.join(os.path.dirname(script_dir), "config.json")


def _validate_port(raw, field_name: str) -> int:
    if isinstance(raw, (bool, float)) or raw is None:
        raise ValueError(f"Invalid {field_name}: {raw!r}")
    port = int(raw)
    if not 1 <= port <= 65535:
        raise ValueError(f"{field_name} out of range 1..65535: {port}")
    return port


def load_config(config_path: str) -> SpoofConfig:
    with open(config_path, "r", encoding="utf-8-sig") as f:
        cfg = json.load(f)
    if not isinstance(cfg, dict):
        raise ValueError("config.json must be a JSON object")

    listen_host = str(ipaddress.IPv4Address(str(cfg["LISTEN_HOST"]).strip()))
    connect_ip = str(ipaddress.IPv4Address(str(cfg["CONNECT_IP"]).strip()))
    listen_port = _validate_port(cfg["LISTEN_PORT"], "LISTEN_PORT")
    connect_port = _validate_port(cfg["CONNECT_PORT"], "CONNECT_PORT")

    raw_sni = cfg["FAKE_SNI"]
    if not isinstance(raw_sni, str):
        raise ValueError("FAKE_SNI must be a string")
    fake_sni_str = raw_sni.strip()
    if not fake_sni_str:
        raise ValueError("FAKE_SNI cannot be empty")
    try:
        fake_sni = fake_sni_str.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("FAKE_SNI must be ASCII") from exc
    if len(fake_sni) > 200:
        raise ValueError("FAKE_SNI must be <= 200 bytes")

    interface_ipv4, interface_index = get_physical_interface_ipv4_and_index(connect_ip)
    return SpoofConfig(
        listen_host=listen_host,
        listen_port=listen_port,
        connect_ip=connect_ip,
        connect_port=connect_port,
        fake_sni=fake_sni,
        interface_ipv4=interface_ipv4,
        interface_index=interface_index,
    )


def _configure_keepalive(sock: socket.socket) -> None:
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    for opt, val in (("TCP_KEEPIDLE", 11), ("TCP_KEEPINTVL", 2), ("TCP_KEEPCNT", 3)):
        opt_const = getattr(socket, opt, None)
        if opt_const is not None:
            sock.setsockopt(socket.IPPROTO_TCP, opt_const, val)


def _close_socket(sock: socket.socket | None) -> None:
    if sock is None:
        return
    try:
        sock.close()
    except OSError:
        pass


def find_tls_sni_split_offset(data: bytes) -> int | None:
    """Return byte offset splitting the TLS ClientHello SNI hostname in two, or None."""
    if len(data) < 44 or data[0] != 0x16 or data[1] != 0x03 or data[5] != 0x01:
        return None
    pos = 43  # 5B record header + 4B handshake header + 2B client version + 32B random
    if pos >= len(data):
        return None
    pos += 1 + data[pos]  # session_id
    if pos + 2 > len(data):
        return None
    pos += 2 + int.from_bytes(data[pos:pos + 2], "big")  # cipher_suites
    if pos >= len(data):
        return None
    pos += 1 + data[pos]  # compression_methods
    if pos + 2 > len(data):
        return None
    ext_total = int.from_bytes(data[pos:pos + 2], "big")
    pos += 2
    ext_end = min(len(data), pos + ext_total)
    while pos + 4 <= ext_end:
        ext_type = int.from_bytes(data[pos:pos + 2], "big")
        ext_len = int.from_bytes(data[pos + 2:pos + 4], "big")
        pos += 4
        if ext_type == 0x0000 and pos + 5 <= ext_end and ext_len >= 5:
            name_len = int.from_bytes(data[pos + 3:pos + 5], "big")
            name_start = pos + 5
            if name_len >= 2 and name_start + name_len <= len(data):
                return name_start + (name_len // 2)
        pos += ext_len
    return None


async def relay_one_way(sock_1: socket.socket, sock_2: socket.socket,
                        first_prefix_data: bytes = b"",
                        split_first_tls: bool = False) -> None:
    loop = asyncio.get_running_loop()
    first_chunk = True
    try:
        while True:
            data = await loop.sock_recv(sock_1, 65575)
            if not data:
                return
            if first_prefix_data:
                data = first_prefix_data + data
                first_prefix_data = b""
            if first_chunk:
                first_chunk = False
                if split_first_tls:
                    cut = find_tls_sni_split_offset(data)
                    if cut is not None and 0 < cut < len(data):
                        try:
                            sock_2.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                        except OSError:
                            pass
                        sent1 = await loop.sock_sendall(sock_2, data[:cut])
                        if sent1 is not None and sent1 != cut:
                            return
                        await asyncio.sleep(0.015)
                        sent2 = await loop.sock_sendall(sock_2, data[cut:])
                        if sent2 is not None and sent2 != (len(data) - cut):
                            return
                        continue
            sent_len = await loop.sock_sendall(sock_2, data)
            if sent_len is not None and sent_len != len(data):
                return
    except (OSError, asyncio.CancelledError):
        return


async def relay_pair(incoming_sock: socket.socket, outgoing_sock: socket.socket) -> None:
    t1 = asyncio.create_task(relay_one_way(outgoing_sock, incoming_sock))
    t2 = asyncio.create_task(relay_one_way(incoming_sock, outgoing_sock, split_first_tls=True))
    try:
        _, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        if pending:
            # Wait for pending overlapped WSARecv tasks to finish cancelling before closing handles.
            await asyncio.gather(*pending, return_exceptions=True)
    finally:
        _close_socket(outgoing_sock)
        _close_socket(incoming_sock)


async def handle(incoming_sock: socket.socket, incoming_remote_addr,
                 cfg: SpoofConfig,
                 fake_injective_connections: dict[tuple, FakeInjectiveConnection]) -> None:
    outgoing_sock: socket.socket | None = None
    fake_injective_conn: FakeInjectiveConnection | None = None
    relayed = False
    try:
        loop = asyncio.get_running_loop()
        if DATA_MODE != "tls":
            logging.error("Unsupported DATA_MODE: %s", DATA_MODE)
            return

        fake_data = ClientHelloMaker.get_client_hello_with(
            os.urandom(32), os.urandom(32), cfg.fake_sni, os.urandom(32)
        )

        outgoing_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        outgoing_sock.setblocking(False)
        if cfg.interface_index > 0:
            # IP_UNICAST_IF (31) forces traffic out the physical NIC, bypassing lower-metric TUN routes (e.g. singbox_tun).
            outgoing_sock.setsockopt(socket.IPPROTO_IP, 31, socket.htonl(cfg.interface_index))
        outgoing_sock.bind((cfg.interface_ipv4, 0))
        _configure_keepalive(outgoing_sock)

        src_port = outgoing_sock.getsockname()[1]
        fake_injective_conn = FakeInjectiveConnection(
            outgoing_sock,
            cfg.interface_ipv4,
            cfg.connect_ip,
            src_port,
            cfg.connect_port,
            fake_data,
            BYPASS_METHOD,
            incoming_sock,
        )
        fake_injective_connections[fake_injective_conn.id] = fake_injective_conn

        try:
            await loop.sock_connect(outgoing_sock, (cfg.connect_ip, cfg.connect_port))
        except OSError:
            return

        if BYPASS_METHOD != "wrong_seq":
            logging.error("Unknown bypass method: %s", BYPASS_METHOD)
            return

        try:
            await asyncio.wait_for(fake_injective_conn.t2a_event.wait(), 2)
        except (asyncio.TimeoutError, asyncio.CancelledError, OSError):
            return

        if fake_injective_conn.t2a_msg != "fake_data_ack_recv":
            return

        fake_injective_conn.monitor = False
        fake_injective_connections.pop(fake_injective_conn.id, None)

        relayed = True
        await relay_pair(incoming_sock, outgoing_sock)
    except asyncio.CancelledError:
        raise
    except Exception:
        logging.exception("Error handling connection from %s", incoming_remote_addr)
    finally:
        if fake_injective_conn is not None:
            fake_injective_conn.monitor = False
            fake_injective_connections.pop(fake_injective_conn.id, None)
        if not relayed:
            _close_socket(outgoing_sock)
            _close_socket(incoming_sock)


async def serve(cfg: SpoofConfig,
                fake_injective_connections: dict[tuple, FakeInjectiveConnection],
                stop_event: threading.Event) -> None:
    loop = asyncio.get_running_loop()
    mother_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    mother_sock.setblocking(False)
    mother_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    mother_sock.bind((cfg.listen_host, cfg.listen_port))
    _configure_keepalive(mother_sock)
    mother_sock.listen()

    active_tasks: set[asyncio.Task] = set()

    async def watch_stop() -> None:
        while not stop_event.is_set():
            await asyncio.sleep(0.2)

    stop_task = asyncio.create_task(watch_stop())
    try:
        while not stop_event.is_set():
            accept_task = asyncio.create_task(loop.sock_accept(mother_sock))
            done, _ = await asyncio.wait(
                {accept_task, stop_task}, return_when=asyncio.FIRST_COMPLETED
            )
            if stop_task in done:
                accept_task.cancel()
                await asyncio.gather(accept_task, return_exceptions=True)
                break
            incoming_sock, addr = accept_task.result()
            incoming_sock.setblocking(False)
            _configure_keepalive(incoming_sock)
            task = asyncio.create_task(
                handle(incoming_sock, addr, cfg, fake_injective_connections)
            )
            active_tasks.add(task)
            task.add_done_callback(active_tasks.discard)
    finally:
        stop_task.cancel()
        await asyncio.gather(stop_task, return_exceptions=True)
        for task in list(active_tasks):
            task.cancel()
        if active_tasks:
            await asyncio.gather(*active_tasks, return_exceptions=True)
        _close_socket(mother_sock)


def run_server(config_path: str) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )
    try:
        cfg = load_config(config_path)
    except Exception as exc:
        logging.error("Invalid config %s: %s", config_path, exc)
        return 1
    if not cfg.interface_ipv4:
        logging.error("Could not resolve local outbound IPv4 interface for %s", cfg.connect_ip)
        return 1

    w_filter = (
        f"tcp and ((ip.SrcAddr == {cfg.interface_ipv4} and ip.DstAddr == {cfg.connect_ip}) "
        f"or (ip.SrcAddr == {cfg.connect_ip} and ip.DstAddr == {cfg.interface_ipv4}))"
    )
    fake_injective_connections: dict[tuple, FakeInjectiveConnection] = {}
    fake_tcp_injector = FakeTcpInjector(w_filter, fake_injective_connections)
    stop_event = threading.Event()

    def _on_signal(_signum, _frame):
        stop_event.set()
        fake_tcp_injector.close()

    for sig_name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            signal.signal(sig, _on_signal)

    injector_thread = threading.Thread(target=fake_tcp_injector.run, daemon=True)
    injector_thread.start()
    logging.info(
        "SNI-Spoofing listening on %s:%s -> %s:%s (iface=%s idx=%s, fake_sni=%s)",
        cfg.listen_host,
        cfg.listen_port,
        cfg.connect_ip,
        cfg.connect_port,
        cfg.interface_ipv4,
        cfg.interface_index,
        cfg.fake_sni.decode(errors="replace"),
    )
    try:
        asyncio.run(serve(cfg, fake_injective_connections, stop_event))
    finally:
        stop_event.set()
        fake_tcp_injector.close()
        injector_thread.join(timeout=1.0)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="SNI-Spoofing forwarder")
    parser.add_argument("--config", default=resolve_default_config_path())
    args = parser.parse_args()
    return run_server(args.config)


if __name__ == "__main__":
    raise SystemExit(main())
