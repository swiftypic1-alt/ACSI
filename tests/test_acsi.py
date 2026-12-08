from acsi.anomalies import detect_anomalies


def make_snapshot(cpu=10, memory=20, disk=30, swap=0):
    return {
        "cpu": {"usage_percent": cpu, "logical_cores": 4},
        "memory": {"usage_percent": memory, "swap_usage_percent": swap,
                   "total_mb": 1000, "used_mb": memory * 10,
                   "available_mb": 1000 - memory * 10,
                   "swap_total_mb": 100, "swap_used_mb": swap},
        "disk": {"usage_percent": disk, "total_gb": 100, "used_gb": disk,
                 "free_gb": 100-disk},
        "processes": {"running_count": 100},
        "hostname": "test-host",
        "timestamp": "2026-12-08T00:00:00+00:00",
        "os_release": "Test Linux",
        "kernel": "test-kernel",
        "architecture": "x86_64",
        "uptime_seconds": 3600,
    }


def test_no_anomalies_below_thresholds():
    logs = {"failed_logins": 2, "failed_sources": {}, "suspicious_events": [], "service_errors": []}
    assert detect_anomalies(make_snapshot(), logs) == []


def test_resource_and_authentication_anomalies():
    logs = {"failed_logins": 12, "failed_sources": {"203.0.113.9": 6}, "suspicious_events": [], "service_errors": []}
    findings = detect_anomalies(make_snapshot(cpu=95, memory=95, disk=91, swap=60), logs)
    categories = {item["category"] for item in findings}
    assert "resources" in categories
    assert "authentication" in categories


def test_network_information_is_renderable():
    from io import StringIO
    from rich.console import Console
    from acsi.report import render_rich

    snapshot = make_snapshot()
    snapshot["network"] = {
        "open_ports": [{"protocol": "tcp", "port": "22", "address": "*"}],
        "incoming": [{"direction": "incoming", "remote_address": "192.0.2.10", "remote_port": "54321", "local_address": "0.0.0.0", "local_port": "22"}],
        "outgoing": [],
        "established_count": 1,
    }
    report = {
        "system": snapshot,
        "logs": {"auth_events_scanned": 1, "failed_logins": 0, "service_errors": [], "failed_sources": {}, "suspicious_events": []},
        "anomalies": [],
        "investigation": {"mode": "disabled", "summary": "No AI requested", "investigation_steps": []},
    }
    output = StringIO()
    Console(file=output, force_terminal=False, width=120).print(render_rich(report))
    assert "22" in output.getvalue()


def test_custom_thresholds():
    logs = {"failed_logins": 3, "failed_sources": {}, "suspicious_events": [], "service_errors": []}
    findings = detect_anomalies(make_snapshot(cpu=50), logs, {"cpu_percent": 40})
    assert any(item["title"] == "High CPU usage" for item in findings)


def test_llama_chat_endpoint_normalization():
    from acsi.ai import normalize_chat_endpoint

    assert normalize_chat_endpoint("http://127.0.0.1:8000") == "http://127.0.0.1:8000/v1/chat/completions"
    assert normalize_chat_endpoint("http://127.0.0.1:8000/v1") == "http://127.0.0.1:8000/v1/chat/completions"


def test_ai_json_can_have_markdown_fence():
    from acsi.ai import parse_ai_json

    parsed = parse_ai_json('```json\n{"summary":"Test","findings":[],"investigation_steps":[]}\n```')
    assert parsed["summary"] == "Test"
