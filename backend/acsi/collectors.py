from __future__ import annotations

import os
import platform
import shutil
import subprocess
import time
from datetime import datetime, timezone


def read_cpu_ticks() -> tuple[int, int]:
    with open("/proc/stat", "r", encoding="utf-8") as handle:
        values = list(map(int, handle.readline().split()[1:]))
    idle = values[3] + (values[4] if len(values) > 4 else 0)
    return sum(values), idle


def get_cpu_usage(interval: float = 0.5) -> float:
    total1, idle1 = read_cpu_ticks()
    time.sleep(interval)
    total2, idle2 = read_cpu_ticks()
    total_delta = total2 - total1
    idle_delta = idle2 - idle1
    if total_delta <= 0:
        return 0.0
    return round(100 * (1 - idle_delta / total_delta), 2)


def get_memory() -> dict:
    values = {}
    with open("/proc/meminfo", "r", encoding="utf-8") as handle:
        for line in handle:
            key, value = line.split(":", 1)
            values[key] = int(value.strip().split()[0])

    total = values["MemTotal"]
    available = values.get("MemAvailable", values.get("MemFree", 0))
    swap_total = values.get("SwapTotal", 0)
    swap_free = values.get("SwapFree", 0)
    used = max(0, total - available)
    swap_used = max(0, swap_total - swap_free)
    return {
        "total_mb": round(total / 1024, 2),
        "used_mb": round(used / 1024, 2),
        "available_mb": round(available / 1024, 2),
        "usage_percent": round(used / total * 100, 2) if total else 0.0,
        "swap_total_mb": round(swap_total / 1024, 2),
        "swap_used_mb": round(swap_used / 1024, 2),
        "swap_usage_percent": round(swap_used / swap_total * 100, 2) if swap_total else 0.0,
    }


def get_disk() -> dict:
    disk = shutil.disk_usage("/")
    return {
        "total_gb": round(disk.total / (1024 ** 3), 2),
        "used_gb": round(disk.used / (1024 ** 3), 2),
        "free_gb": round(disk.free / (1024 ** 3), 2),
        "usage_percent": round(disk.used / disk.total * 100, 2) if disk.total else 0.0,
    }


def get_process_count() -> int:
    return sum(name.isdigit() for name in os.listdir("/proc") if name.isdigit())


def get_uptime_seconds() -> float:
    with open("/proc/uptime", "r", encoding="utf-8") as handle:
        return float(handle.readline().split()[0])


def collect_network(limit: int = 50) -> dict:
    """Collect listening ports and established network connections using ss."""

    def run_ss(*arguments: str) -> list[str]:
        try:
            result = subprocess.run(
                ["ss", *arguments], capture_output=True, text=True,
                timeout=5, check=False,
            )
            return result.stdout.splitlines()
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return []

    def parse_endpoint(value: str) -> tuple[str, str]:
        value = value.rsplit("%", 1)[0]
        if value.startswith("["):
            close = value.rfind("]")
            if close >= 0:
                host = value[1:close]
                port = value[close + 2:] if value[close + 1:close + 2] == ":" else ""
                return host, port
        if ":" in value:
            host, port = value.rsplit(":", 1)
            return host.strip("[]"), port
        return value, ""

    def parse_connections(lines: list[str], protocol: str) -> list[dict]:
        connections = []
        for line in lines:
            fields = line.split()
            if len(fields) < 5:
                continue
            state = fields[0]
            local = fields[3] if len(fields) > 3 else ""
            peer = fields[4] if len(fields) > 4 else ""
            local_host, local_port = parse_endpoint(local)
            peer_host, peer_port = parse_endpoint(peer)
            process = ""
            if "users:(" in line:
                process = line.split("users:(", 1)[1].split(")", 1)[0]
            connections.append({
                "protocol": protocol,
                "state": state,
                "local_address": local_host,
                "local_port": local_port,
                "remote_address": peer_host,
                "remote_port": peer_port,
                "process": process,
            })
        return connections

    tcp_listening = parse_connections(run_ss("-H", "-ltnp"), "tcp")
    udp_listening = parse_connections(run_ss("-H", "-lunp"), "udp")
    open_ports = sorted({
        (item["protocol"], item["local_port"])
        for item in tcp_listening + udp_listening
        if item["local_port"]
    })

    established_tcp = parse_connections(run_ss("-H", "-tnp"), "tcp")
    established_tcp = [item for item in established_tcp if item["state"] == "ESTAB"]
    listening_ports = {item["local_port"] for item in tcp_listening if item["local_port"]}

    incoming = []
    outgoing = []
    for item in established_tcp:
        direction = "incoming" if item["local_port"] in listening_ports else "outgoing"
        (incoming if direction == "incoming" else outgoing).append({**item, "direction": direction})

    return {
        "open_ports": [
            {"protocol": protocol, "port": port, "address": "*"}
            for protocol, port in open_ports
        ],
        "incoming": incoming[:limit],
        "outgoing": outgoing[:limit],
        "established_count": len(established_tcp),
    }


def collect_system_info(cpu_interval: float = 0.5) -> dict:
    uptime = get_uptime_seconds()
    return {
        "hostname": platform.node(),
        "operating_system": platform.system(),
        "os_release": platform.freedesktop_os_release().get("PRETTY_NAME", platform.release()),
        "kernel": platform.release(),
        "architecture": platform.machine(),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "cpu": {"usage_percent": get_cpu_usage(cpu_interval), "logical_cores": os.cpu_count()},
        "memory": get_memory(),
        "disk": get_disk(),
        "processes": {"running_count": get_process_count()},
        "network": collect_network(),
        "uptime_seconds": round(uptime, 2),
    }


def collect_process_inventory(limit: int = 20) -> list[dict]:
    processes = []
    page_size = os.sysconf("SC_PAGE_SIZE")
    try:
        boot_ticks = os.sysconf("SC_CLK_TCK")
    except (AttributeError, ValueError, OSError):
        boot_ticks = 100

    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/stat", "r", encoding="utf-8") as handle:
                stat = handle.read()
            fields = stat[stat.rfind(")") + 2:].split()
            state = fields[0]
            utime, stime = int(fields[11]), int(fields[12])
            rss_pages = int(fields[21])
            ticks = utime + stime
            with open(f"/proc/{pid}/comm", "r", encoding="utf-8") as handle:
                name = handle.read().strip()
            processes.append({
                "pid": int(pid), "name": name, "state": state,
                "cpu_ticks": ticks, "memory_mb": round(rss_pages * page_size / (1024 ** 2), 2),
            })
        except (FileNotFoundError, PermissionError, ProcessLookupError, IndexError, ValueError, OSError):
            continue

    return sorted(processes, key=lambda item: (item["memory_mb"], item["cpu_ticks"]), reverse=True)[:limit]
