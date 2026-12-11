import ctypes
from ctypes import wintypes
import os
import socket
import struct


_VIRTUAL_TUN_PREFIXES = (
    "172.18.0.",
    "172.19.0.",
    "198.18.",
    "198.19.",
    "169.254.",
    "127.",
)


def _is_virtual_tun_ip(ip: str) -> bool:
    return not ip or ip == "0.0.0.0" or ip.startswith(_VIRTUAL_TUN_PREFIXES)


def _udp_route_ipv4(addr: str = "8.8.8.8") -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((addr, 53))
    except OSError:
        return ""
    else:
        return s.getsockname()[0]
    finally:
        s.close()


if os.name == "nt":
    class _MIB_IPADDRROW(ctypes.Structure):
        _fields_ = [
            ("dwAddr", wintypes.DWORD),
            ("dwIndex", wintypes.DWORD),
            ("dwMask", wintypes.DWORD),
            ("dwBCastAddr", wintypes.DWORD),
            ("dwReasmSize", wintypes.DWORD),
            ("unused1", wintypes.USHORT),
            ("wType", wintypes.USHORT),
        ]


    class _MIB_IPFORWARDROW(ctypes.Structure):
        _fields_ = [
            ("dwForwardDest", wintypes.DWORD),
            ("dwForwardMask", wintypes.DWORD),
            ("dwForwardPolicy", wintypes.DWORD),
            ("dwForwardNextHop", wintypes.DWORD),
            ("dwForwardIfIndex", wintypes.DWORD),
            ("dwForwardType", wintypes.DWORD),
            ("dwForwardProto", wintypes.DWORD),
            ("dwForwardAge", wintypes.DWORD),
            ("dwForwardNextHopAS", wintypes.DWORD),
            ("dwForwardMetric1", wintypes.DWORD),
            ("dwForwardMetric2", wintypes.DWORD),
            ("dwForwardMetric3", wintypes.DWORD),
            ("dwForwardMetric4", wintypes.DWORD),
            ("dwForwardMetric5", wintypes.DWORD),
        ]


    _iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
    _iphlpapi.GetIpAddrTable.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG), wintypes.BOOL]
    _iphlpapi.GetIpAddrTable.restype = wintypes.DWORD
    _iphlpapi.GetIpForwardTable.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG), wintypes.BOOL]
    _iphlpapi.GetIpForwardTable.restype = wintypes.DWORD


    def _read_ip_addr_table() -> tuple[dict[int, list[str]], dict[str, int]]:
        idx_to_ips: dict[int, list[str]] = {}
        ip_to_idx: dict[str, int] = {}
        size = wintypes.ULONG(0)
        _iphlpapi.GetIpAddrTable(None, ctypes.byref(size), False)
        if size.value < 4:
            return idx_to_ips, ip_to_idx
        buf = (ctypes.c_ubyte * size.value)()
        if _iphlpapi.GetIpAddrTable(buf, ctypes.byref(size), False) != 0:
            return idx_to_ips, ip_to_idx
        count = wintypes.DWORD.from_buffer(buf).value
        row_size = ctypes.sizeof(_MIB_IPADDRROW)
        base_addr = ctypes.addressof(buf) + 4
        for i in range(count):
            if 4 + (i + 1) * row_size > size.value:
                break
            row = _MIB_IPADDRROW.from_address(base_addr + i * row_size)
            if row.wType & 0x0008:  # MIB_IPADDR_DISCONNECTED
                continue
            ip = socket.inet_ntoa(struct.pack("<I", row.dwAddr))
            idx = int(row.dwIndex)
            idx_to_ips.setdefault(idx, []).append(ip)
            ip_to_idx.setdefault(ip, idx)
        return idx_to_ips, ip_to_idx


    def _read_default_routes() -> list[tuple[int, int]]:
        routes: list[tuple[int, int]] = []
        size = wintypes.ULONG(0)
        _iphlpapi.GetIpForwardTable(None, ctypes.byref(size), False)
        if size.value < 4:
            return routes
        buf = (ctypes.c_ubyte * size.value)()
        if _iphlpapi.GetIpForwardTable(buf, ctypes.byref(size), False) != 0:
            return routes
        count = wintypes.DWORD.from_buffer(buf).value
        row_size = ctypes.sizeof(_MIB_IPFORWARDROW)
        base_addr = ctypes.addressof(buf) + 4
        for i in range(count):
            if 4 + (i + 1) * row_size > size.value:
                break
            row = _MIB_IPFORWARDROW.from_address(base_addr + i * row_size)
            if row.dwForwardDest == 0 and row.dwForwardMask == 0:
                routes.append((int(row.dwForwardMetric1), int(row.dwForwardIfIndex)))
        routes.sort(key=lambda item: item[0])
        return routes


def get_physical_interface_ipv4_and_index(addr: str = "8.8.8.8") -> tuple[str, int]:
    udp_ip = _udp_route_ipv4(addr)
    if os.name != "nt":
        return udp_ip, 0

    try:
        idx_to_ips, ip_to_idx = _read_ip_addr_table()
        if udp_ip and not _is_virtual_tun_ip(udp_ip):
            return udp_ip, ip_to_idx.get(udp_ip, 0)

        for _metric, if_index in _read_default_routes():
            for ip in idx_to_ips.get(if_index, []):
                if not _is_virtual_tun_ip(ip):
                    return ip, if_index
    except OSError:
        pass
    return udp_ip, 0


def get_default_interface_ipv4(addr: str = "8.8.8.8") -> str:
    return get_physical_interface_ipv4_and_index(addr)[0]


def get_default_interface_ipv6(addr: str = "2001:4860:4860::8888") -> str:
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    try:
        s.connect((addr, 53))
    except OSError:
        return ""
    else:
        return s.getsockname()[0]
    finally:
        s.close()
