from __future__ import annotations

import argparse
import sys
import time

from rich.console import Console
from rich.live import Live
from rich.table import Table

from .ai import investigate
from .anomalies import detect_anomalies
from .collectors import collect_process_inventory, collect_system_info
from .logs import analyse_logs
from .report import render_json, render_rich


def build_report(cpu_interval: float = 0.5, ai: bool = False, thresholds: dict | None = None) -> dict:
    system = collect_system_info(cpu_interval)
    logs = analyse_logs()
    anomalies = detect_anomalies(system, logs, thresholds)
    investigation = investigate(system, logs, anomalies) if ai else {
        "summary": "AI investigation was not requested.",
        "findings": [], "investigation_steps": [], "mode": "disabled",
    }
    return {"system": system, "logs": logs, "anomalies": anomalies, "investigation": investigation}


def monitor(interval: float, count: int | None, ai: bool, json_output: bool):
    console = Console()
    iteration = 0
    if json_output:
        while count is None or iteration < count:
            report = build_report(cpu_interval=min(0.5, interval), ai=ai)
            console.print_json(render_json(report))
            iteration += 1
            if count is None or iteration < count:
                time.sleep(interval)
        return

    with Live(console=console, refresh_per_second=1, transient=False) as live:
        while count is None or iteration < count:
            report = build_report(cpu_interval=min(0.5, interval), ai=ai)
            live.update(render_rich(report))
            iteration += 1
            if count is None or iteration < count:
                time.sleep(interval)


def render_processes() -> None:
    console = Console()
    processes = collect_process_inventory()
    table = Table(title="Process Resource Inventory", show_lines=False)
    table.add_column("PID", style="cyan", justify="right")
    table.add_column("Process", style="bold")
    table.add_column("State", no_wrap=True)
    table.add_column("Memory MB", justify="right")
    table.add_column("CPU ticks", justify="right")
    for process in processes:
        table.add_row(
            str(process["pid"]), process["name"], process["state"],
            str(process["memory_mb"]), str(process["cpu_ticks"]),
        )
    console.print(table)


def render_logs() -> None:
    console = Console()
    logs = analyse_logs()
    table = Table(title="Log Intelligence", show_lines=True)
    table.add_column("User", style="cyan")
    table.add_column("Source")
    table.add_column("Event", overflow="fold")
    for event in logs["failed_login_events"]:
        table.add_row(event["user"], event["source"], event["event"])
    if not logs["failed_login_events"]:
        table.add_row("—", "—", "No failed login events detected")
    console.print(table)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="acsi", description="ACSI Linux security intelligence")
    subparsers = parser.add_subparsers(dest="command")

    report_parser = subparsers.add_parser("report", help="generate one intelligence report")
    report_parser.add_argument("--json", action="store_true", help="emit JSON")
    report_parser.add_argument("--ai", action="store_true", help="run AI investigation")

    monitor_parser = subparsers.add_parser("monitor", help="repeat system and security monitoring")
    monitor_parser.add_argument("--interval", type=float, default=5.0)
    monitor_parser.add_argument("--count", type=int)
    monitor_parser.add_argument("--json", action="store_true")
    monitor_parser.add_argument("--ai", action="store_true")

    subparsers.add_parser("processes", help="show process resource inventory")
    subparsers.add_parser("logs", help="analyse authentication and system logs")

    args = parser.parse_args(argv)
    console = Console()
    if args.command in (None, "report"):
        report = build_report(ai=bool(getattr(args, "ai", False)))
        if getattr(args, "json", False):
            console.print_json(render_json(report))
        else:
            console.print(render_rich(report))
        return 0
    if args.command == "monitor":
        if args.interval < 0.2:
            parser.error("--interval must be at least 0.2 seconds")
        monitor(args.interval, args.count, args.ai, args.json)
        return 0
    if args.command == "processes":
        render_processes()
        return 0
    if args.command == "logs":
        render_logs()
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
