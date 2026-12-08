from __future__ import annotations

import json

from rich import box
from rich.columns import Columns
from rich.console import Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text


def format_uptime(seconds: float) -> str:
    seconds = int(seconds)
    days, remainder = divmod(seconds, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes, _ = divmod(remainder, 60)
    return f"{days}d {hours}h {minutes}m"


def usage_style(percent: float) -> str:
    if percent >= 90:
        return "bold red"
    if percent >= 75:
        return "bold yellow"
    return "bold green"


def render_rich(report: dict) -> Group:
    system = report["system"]
    memory = system["memory"]
    disk = system["disk"]
    network = system.get("network", {})
    logs = report["logs"]
    anomalies = report["anomalies"]
    investigation = report["investigation"]

    header = Table.grid(expand=True)
    header.add_column(ratio=1)
    header.add_column(justify="right")
    header.add_row(
        Text("ACSI", style="bold cyan"),
        Text(system["timestamp"], style="dim"),
    )

    identity = Table.grid(padding=(0, 2))
    identity.add_column(style="cyan", no_wrap=True)
    identity.add_column()
    identity.add_row("Host", system["hostname"])
    identity.add_row("System", system["os_release"])
    identity.add_row("Kernel", system["kernel"])
    identity.add_row("Uptime", format_uptime(system["uptime_seconds"]))

    health = Table.grid(expand=True, padding=(0, 1))
    health.add_column()
    health.add_column(justify="right")
    health.add_row("CPU", Text(f"{system['cpu']['usage_percent']:.1f}% · {system['cpu']['logical_cores']} cores", style=usage_style(system["cpu"]["usage_percent"])))
    health.add_row("Memory", Text(f"{memory['used_mb']:.0f}/{memory['total_mb']:.0f} MB · {memory['usage_percent']:.1f}%", style=usage_style(memory["usage_percent"])))
    health.add_row("Swap", Text(f"{memory['swap_used_mb']:.0f}/{memory['swap_total_mb']:.0f} MB · {memory['swap_usage_percent']:.1f}%", style=usage_style(memory["swap_usage_percent"])))
    health.add_row("Disk", Text(f"{disk['used_gb']:.1f}/{disk['total_gb']:.1f} GB · {disk['usage_percent']:.1f}%", style=usage_style(disk["usage_percent"])))
    health.add_row("Processes", str(system["processes"]["running_count"]))

    ports = Table(box=box.SIMPLE_HEAD, expand=True)
    ports.add_column("Protocol", style="cyan", no_wrap=True)
    ports.add_column("Port", style="bold", no_wrap=True)
    for item in network.get("open_ports", [])[:20]:
        ports.add_row(item["protocol"].upper(), item["port"])
    if not network.get("open_ports"):
        ports.add_row("—", "No listening ports detected")

    log_table = Table(box=box.SIMPLE_HEAD, expand=True)
    log_table.add_column("Metric", style="cyan")
    log_table.add_column("Value", justify="right", style="bold")
    log_table.add_row("Auth events", str(logs["auth_events_scanned"]))
    log_table.add_row("Failed logins", str(logs["failed_logins"]))
    log_table.add_row("Service errors", str(len(logs["service_errors"])))

    network_table = Table(box=box.SIMPLE_HEAD, expand=True)
    network_table.add_column("Direction", style="cyan", no_wrap=True)
    network_table.add_column("Remote")
    network_table.add_column("Remote port", justify="right")
    network_table.add_column("Local", no_wrap=True)
    for item in (network.get("incoming", []) + network.get("outgoing", []))[:16]:
        network_table.add_row(
            Text(item["direction"].upper(), style="green" if item["direction"] == "outgoing" else "yellow"),
            item["remote_address"] or "—",
            item["remote_port"] or "—",
            f"{item['local_address']}:{item['local_port']}" if item["local_port"] else "—",
        )
    if not network.get("incoming") and not network.get("outgoing"):
        network_table.add_row("—", "No established TCP connections", "—", "—")

    anomaly_table = Table(box=box.SIMPLE_HEAD, expand=True)
    anomaly_table.add_column("Severity", width=9)
    anomaly_table.add_column("Finding")
    anomaly_table.add_column("Evidence")
    if anomalies:
        for item in anomalies[:12]:
            severity = item["severity"].upper()
            style = "bold red" if severity == "HIGH" else "bold yellow"
            anomaly_table.add_row(Text(severity, style=style), item["title"], item["evidence"][:100])
    else:
        anomaly_table.add_row("—", "No threshold breaches", "All configured checks are within limits")

    investigation_text = Text(investigation["summary"])
    if investigation.get("investigation_steps"):
        investigation_text.append("\n\nRecommended steps:\n", style="bold cyan")
        for step in investigation["investigation_steps"]:
            investigation_text.append(f"• {step}\n")

    return Group(
        Panel(header, box=box.HEAVY, border_style="cyan", padding=(0, 1)),
        Columns([
            Panel(identity, title="System", border_style="blue", expand=True),
            Panel(health, title="Health", border_style="green", expand=True),
        ], equal=True),
        Columns([
            Panel(log_table, title="Log Intelligence", border_style="magenta", expand=True),
            Panel(ports, title="Open Listening Ports", border_style="cyan", expand=True),
        ], equal=True),
        Panel(network_table, title=f"TCP Connections · Established: {network.get('established_count', 0)}", border_style="cyan"),
        Panel(anomaly_table, title="Anomalies & Security Findings", border_style="yellow"),
        Panel(investigation_text, title=f"AI Investigation · {investigation['mode'].upper()}", border_style="green"),
    )


def render_report(report: dict) -> str:
    system = report["system"]
    memory = system["memory"]
    disk = system["disk"]
    logs = report["logs"]
    anomalies = report["anomalies"]
    lines = [
        "ACSI INTELLIGENCE REPORT",
        f"Host: {system['hostname']} | Time: {system['timestamp']}",
        f"OS: {system['os_release']} | Kernel: {system['kernel']}",
        f"CPU: {system['cpu']['usage_percent']}% | Memory: {memory['usage_percent']}% | Disk: {disk['usage_percent']}%",
        f"Processes: {system['processes']['running_count']} | Uptime: {format_uptime(system['uptime_seconds'])}",
        f"Failed logins: {logs['failed_logins']} | Service errors: {len(logs['service_errors'])}",
        f"Anomalies: {len(anomalies)}",
    ]
    return "\n".join(lines)


def render_json(report: dict) -> str:
    return json.dumps(report, indent=2)
