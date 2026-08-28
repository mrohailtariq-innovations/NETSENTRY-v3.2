# NetSentry v3.3 — Realtime Network Intelligence Platform

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue)](https://www.python.org/)
[![Streamlit](https://img.shields.io/badge/Streamlit-powered-orange)](https://streamlit.io/)

## Project Description

NetSentry v3.3 is a local network intelligence dashboard built with Streamlit. It provides secure user authentication, realtime packet capture, structured event persistence, rolling-window threat detection, correlated incident handling, AI-assisted threat analysis, and formal PDF report generation.

The application is designed for Windows-based deployment and includes an AI provider integration layer to analyze detected alerts using OpenAI-compatible endpoints such as OpenRouter.

## Features

- Secure Streamlit-based network monitoring dashboard
- User registration and login with bcrypt-hashed passwords
- SQLite-backed audit trail for sniffing sessions and authentication
- Targeted packet capture by authorized host/CIDR scope with protocol and interface filtering
- Real-time threat detection for port scans, suspicious ports, ICMP floods, and known attack vectors
- AI-driven threat analysis and offline fallback analysis
- Formal PDF report generation from AI analysis results
- Custom light/dark theme and polished dashboard experience
- Safe IP validation and BPF filter construction
- Session-aware capture stop/start workflow with structured events, incident correlation, live metrics, and report summaries

## Tech Stack

- Python
- Streamlit
- Scapy
- SQLite
- bcrypt
- pandas
- psutil
- reportlab
- requests
- python-dotenv

## Folder Structure

- `ai/` — AI provider adapter and threat analysis integration
- `auth/` — Authentication manager and SQLite database layer
- `backend/` — Packet sniffing engine and capture workflow
- `config/` — Legacy/deprecated configuration files (not required)
- `data/` — Local storage for database, logs, and generated reports
- `detection/` — Threat detection logic and packet analysis rules
- `filters/` — Filter engine utilities for safe packet capture (if used)
- `frontend/` — Streamlit dashboard application entrypoint
- `reporting/` — Text and PDF report generation modules
- `utils/` — Shared utilities for logging, network checks, and validation
- `requirements.txt` — Required Python dependencies
- `run_windows.bat` — Windows launcher script for Streamlit with admin check
- `.env.example` — Environment variable template for AI configuration

## Installation Guide

1. Download the latest release archive from the [GitHub Releases page](https://github.com/mrohailtariq-innovations/NETSENTRY-v3.2/releases/latest), or clone the repository.
2. Create and activate a Python virtual environment:

```bash
python -m venv venv
venv\Scripts\activate
```

3. Install dependencies:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt --prefer-binary
```

4. Copy `.env.example` to `.env`:

```bash
copy .env.example .env
```

5. Update `.env` with a valid AI provider key and endpoint.

## Environment Variables Setup

The `.env` file controls AI integration and app metadata.

Required variables:

- `AI_API_KEY` — API key for the selected AI provider
- `AI_API_URL` — OpenAI-compatible chat completion endpoint
- `AI_MODEL` — Model identifier to use for analysis
- `AI_PROVIDER_NAME` — Provider display name for the dashboard

Optional tuning variables:

- `AI_MAX_TOKENS` — Maximum tokens for AI responses
- `AI_TEMPERATURE` — Creativity level for AI output
- `AI_TIMEOUT` — Request timeout in seconds
- `AI_APP_URL` — App identity used by some providers
- `AI_APP_NAME` — App identity used by some providers

Example values are provided in `.env.example`.

## Usage Instructions

### Windows quick start

Extract the release ZIP, right-click `run_windows.bat`, choose **Run as administrator**, and allow the first-run dependency installation. The launcher creates a local virtual environment and starts the realtime dashboard automatically. You can also run `install_windows.bat` first, then launch the application.

### Linux/macOS quick start

Extract the release ZIP, open a terminal in the folder, make the launcher executable, and start it:

```bash
chmod +x start_netsentry.sh
sudo ./start_netsentry.sh
```

Packet capture requires elevated privileges. Use only on networks and systems you are authorized to monitor.

### Windows

1. Run the launcher as Administrator:

```bat
run_windows.bat
```

2. The Streamlit dashboard will open in your browser.
3. Register a new account or sign in with existing credentials.
4. Choose a network interface and enter an optional authorized IPv4 host or CIDR scope.
5. Choose a protocol filter and press `START`.
6. Review packet capture, alerts, and threat summaries.
7. Generate AI analysis and download a PDF report.

### Manual launch

```bash
python -m streamlit run frontend/app.py --server.headless false
```

## API Information

NetSentry does not expose a public REST API. Instead, it integrates with AI providers through the OpenAI-compatible chat completions endpoint configured in `.env`.

Relevant module:

- `ai/ai_provider.py`

This module builds a secure prompt, sends alerts to the configured AI endpoint, and parses the JSON response into structured threat analysis.

## Authentication Flow

- User registration and login are handled in `auth/auth_manager.py`
- Passwords are hashed using `bcrypt`
- User accounts are stored in SQLite via `auth/database.py`
- Failed login attempts increment a counter and lock accounts after 5 failures
- Login success resets failed attempts and records timestamps
- Streamlit session state handles in-app user sessions

## Database Information

- SQLite database path: `data/db/cybershield.db`
- Tables:
  - `users` — registered accounts and authentication metadata
  - `sessions` — session tokens and expiration tracking
  - `sniff_sessions` — packet capture audit records
  - `network_events` — normalized realtime packet and detection events
  - `incidents` — correlated alerts with severity, status, and occurrence counts

Logs and report files:

- Packet log: `data/logs/network_log.txt`
- Generated text reports: `data/reports/summary_report.txt`
- Generated PDF reports: `data/reports/*.pdf`

## Deployment Instructions

NetSentry is designed as a local Windows-based dashboard. For deployment:

- Ensure Python and required dependencies are installed
- Set environment variables in `.env` or in the host environment
- Run as Administrator when using packet capture
- Use `run_windows.bat` for the simplest Windows startup flow
- For non-Windows systems, run:

```bash
python -m streamlit run frontend/app.py --server.headless false
```

> Note: Packet sniffing requires elevated privileges on the host operating system.

## Security Notes

- Do not commit `.env` or API keys to version control
- `.env.example` is provided as a safe template
- Packet capture requires administrator/root privileges
- Capture scopes are validated as IPv4 hosts or CIDR ranges; private/LAN scopes are supported for authorized defensive monitoring
- BPF filters are built from validated protocol and IP selections only
- All database queries use parameterized SQL to prevent injection
- AI keys are loaded from environment variables only

## Screenshots Section Placeholder

> Add dashboard screenshots here once available.

## Realtime Upgrade in v3.3

NetSentry now includes a structured realtime event pipeline. Scapy capture events are normalized and persisted to SQLite in WAL mode, while detections are correlated into durable incidents with severity, confidence, occurrence counts, and analyst status values (`open`, `acknowledged`, `resolved`, and `suppressed`). The dashboard refreshes non-blockingly every second and exposes recent events, realtime metrics, top source hosts, protocol charts, and incident controls.

Capture now supports an optional authorized IPv4 host or CIDR scope, explicit interface selection, and graceful shutdown through a multiprocessing stop event. Detection state uses bounded rolling windows and cooldowns for suspicious ports, TCP port scans, SYN bursts, and ICMP floods. The original text log and report paths remain available for backward compatibility.

Run the validation suite with:

```bash
python -m compileall -q ai auth backend detection filters frontend realtime reporting utils tests
python -m unittest discover -s tests -v
```

## Future Improvements

- Add multi-user role authorization and admin controls
- Support network interface selection instead of default primary interface
- Add packet capture export formats (PCAP)
- Add historical session analytics and charts
- Support Linux/macOS installer workflows
- Add a dedicated REST API for remote report retrieval

## License

No license file is included in this repository. Please consult the repository owner for licensing details.

## Author

NetSentry v3.2
Developed by M.Rohail 043
