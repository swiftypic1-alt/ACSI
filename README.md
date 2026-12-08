# ACSI

ACSI turns Linux system data into readable security intelligence.

## Features

- CPU, memory, swap, disk, process, kernel, OS, and uptime collection
- Repeated monitoring with configurable interval
- Authentication, failed-login, system-error, and suspicious-event log analysis
- Rule-based anomaly detection with explicit confidence
- Offline investigation summaries and optional OpenAI-compatible AI providers
- Terminal and JSON reports
- Rich terminal dashboards with live monitoring
- Listening TCP/UDP ports and established TCP connections

## Installation

```bash
python3 -m pip install -e .
```

## Usage

```bash
acsi report
acsi report --json
acsi monitor --interval 5 --count 12
acsi processes
acsi logs
acsi report --ai
```

## AI configuration

ACSI uses the local Gemma llama.cpp server by default:

```text
http://127.0.0.1:8000
model: gemma-3-1b-it-Q4_K_M.gguf
```

Run AI investigation with:

```bash
acsi report --ai
acsi monitor --interval 5 --count 12 --ai
```

The server must expose an OpenAI-compatible `/v1/chat/completions` endpoint. Overrides are optional:

```bash
export ACSI_AI_URL="http://127.0.0.1:8000"
export ACSI_AI_API_KEY="optional"
export ACSI_AI_MODEL="gemma-3-1b-it-Q4_K_M.gguf"
```

If llama.cpp is unavailable, ACSI returns a deterministic offline investigation. An anomaly is an indicator, not a confirmed security threat.
