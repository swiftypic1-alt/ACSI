from __future__ import annotations

import json
import os
import urllib.request


def offline_investigation(snapshot: dict, logs: dict, anomalies: list[dict]) -> dict:
    if not anomalies:
        summary = "No configured anomaly thresholds were breached. Continue routine monitoring."
    else:
        summary = f"ACSI identified {len(anomalies)} anomaly indicator(s). These require triage and are not automatically confirmed threats."

    steps = [
        "Review the evidence and timestamps for each finding.",
        "Correlate authentication failures with running processes and network connections.",
        "Check whether resource usage is expected for scheduled jobs or active workloads.",
        "Preserve relevant logs before making system changes.",
    ]
    findings = [f"{item['severity'].upper()}: {item['title']} — {item['evidence']}" for item in anomalies]
    return {"summary": summary, "findings": findings, "investigation_steps": steps, "mode": "offline"}


def normalize_chat_endpoint(value: str) -> str:
    value = value.rstrip("/")
    if value.endswith("/chat/completions"):
        return value
    if value.endswith("/v1"):
        return f"{value}/chat/completions"
    return f"{value}/v1/chat/completions"


def parse_ai_json(content: str) -> dict | None:
    text = content.strip()
    if text.startswith("```"):
        text = text.split("\n", 1)[-1]
        if text.rstrip().endswith("```"):
            text = text.rstrip()[:-3].rstrip()
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        start = text.find("{")
        end = text.rfind("}")
        if start >= 0 and end > start:
            try:
                parsed = json.loads(text[start:end + 1])
                return parsed if isinstance(parsed, dict) else None
            except json.JSONDecodeError:
                pass
    return None


def investigate(snapshot: dict, logs: dict, anomalies: list[dict]) -> dict:
    base_url = normalize_chat_endpoint(
        os.getenv("ACSI_AI_URL", "http://127.0.0.1:8000")
    )
    api_key = os.getenv("ACSI_AI_API_KEY")
    model = os.getenv("ACSI_AI_MODEL", "gemma-3-1b-it-Q4_K_M.gguf")

    evidence = {
        "system": {
            "hostname": snapshot.get("hostname"),
            "operating_system": snapshot.get("os_release"),
            "cpu_usage_percent": snapshot["cpu"]["usage_percent"],
            "logical_cores": snapshot["cpu"]["logical_cores"],
            "memory_usage_percent": snapshot["memory"]["usage_percent"],
            "disk_usage_percent": snapshot["disk"]["usage_percent"],
            "swap_usage_percent": snapshot["memory"]["swap_usage_percent"],
            "process_count": snapshot["processes"]["running_count"],
            "open_ports": snapshot.get("network", {}).get("open_ports", [])[:20],
            "established_connections": snapshot.get("network", {}).get("established_count", 0),
        },
        "logs": {
            "authentication_events_scanned": logs["auth_events_scanned"],
            "failed_logins": logs["failed_logins"],
            "failed_users": logs["failed_users"],
            "failed_sources": logs["failed_sources"],
            "service_error_count": len(logs["service_errors"]),
            "suspicious_event_count": len(logs["suspicious_events"]),
        },
        "anomalies": anomalies[:12],
    }
    prompt = (
        "You are ACSI, a Linux security incident-investigation assistant. "
        "Use only the supplied evidence; do not invent ports, users, processes, IP addresses, or events. "
        "First separate benign explanations from possible security concerns and escalate only when evidence supports it. "
        "An anomaly is not a confirmed threat. Prioritize findings by risk and practical impact. "
        "Give concise, actionable investigation steps in a defensive, privacy-safe manner. "
        "Return only a JSON object with keys: summary, findings, investigation_steps. "
        "findings must be a list of short strings containing severity, title, evidence, and confidence.\n"
        + json.dumps(evidence, indent=2)
    )
    payload = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0.1,
        "top_p": 0.9,
        "max_tokens": 700,
    })
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    try:
        request = urllib.request.Request(base_url, data=payload.encode("utf-8"), headers=headers, method="POST")
        with urllib.request.urlopen(request, timeout=120) as response:
            result = json.loads(response.read().decode("utf-8"))
        content = result["choices"][0]["message"]["content"]
        parsed = parse_ai_json(content)
        if parsed:
            parsed["mode"] = "gemma-local"
            return parsed
        return {"summary": content, "findings": [], "investigation_steps": [], "mode": "gemma-local"}
    except Exception as exc:
        fallback = offline_investigation(snapshot, logs, anomalies)
        fallback["error"] = f"Local Gemma AI unavailable: {exc}"
        return fallback
