from __future__ import annotations


def detect_anomalies(snapshot: dict, log_report: dict, thresholds: dict | None = None) -> list[dict]:
    thresholds = thresholds or {}
    cpu_limit = thresholds.get("cpu_percent", 90)
    memory_limit = thresholds.get("memory_percent", 90)
    disk_limit = thresholds.get("disk_percent", 90)
    swap_limit = thresholds.get("swap_percent", 50)
    failed_login_limit = thresholds.get("failed_logins", 10)

    anomalies = []

    def add(severity: str, category: str, title: str, evidence: str, confidence: str):
        anomalies.append({"severity": severity, "category": category, "title": title,
                          "evidence": evidence, "confidence": confidence})

    cpu = snapshot["cpu"]["usage_percent"]
    memory = snapshot["memory"]
    disk = snapshot["disk"]

    if cpu >= cpu_limit:
        add("high", "resources", "High CPU usage", f"CPU usage is {cpu}%", "high")
    if memory["usage_percent"] >= memory_limit:
        add("high", "resources", "High memory usage", f"Memory usage is {memory['usage_percent']}%", "high")
    if disk["usage_percent"] >= disk_limit:
        add("high", "resources", "Low disk capacity", f"Disk usage is {disk['usage_percent']}%", "high")
    if memory["swap_usage_percent"] >= swap_limit:
        add("medium", "resources", "Elevated swap usage", f"Swap usage is {memory['swap_usage_percent']}%", "medium")

    failed = log_report["failed_logins"]
    if failed >= failed_login_limit:
        add("high", "authentication", "Repeated failed login activity",
            f"{failed} failed login events were detected", "medium")

    if log_report["failed_sources"]:
        repeated_source = max(log_report["failed_sources"].items(), key=lambda item: item[1])
        if repeated_source[1] >= 5:
            add("high", "authentication", "Repeated failures from one source",
                f"Source {repeated_source[0]} generated {repeated_source[1]} failures", "medium")

    for event in log_report["suspicious_events"]:
        add("medium", "system", "Suspicious system event", event, "medium")

    return anomalies
