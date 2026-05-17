"""
ai/ai_provider.py
─────────────────────────────────────────────────────────────────────────────
NetSentry — Generic AI Threat Analyzer
Author  : NetSentry v3.2 — M.Rohail 043

PURPOSE:
  Provider-agnostic AI integration layer.  Works with ANY AI provider that
  exposes an OpenAI-compatible /v1/chat/completions endpoint, including:

    • Grok   (xAI)     — https://api.x.ai/v1/chat/completions
    • OpenAI           — https://api.openai.com/v1/chat/completions
    • Groq             — https://api.groq.com/openai/v1/chat/completions
    • Mistral          — https://api.mistral.ai/v1/chat/completions
    • OpenRouter       — https://openrouter.ai/api/v1/chat/completions
    • Ollama (local)   — http://localhost:11434/v1/chat/completions

  To switch providers: update ONLY the values in your .env file.
  Zero code changes required.

CONFIGURATION  (.env file):
  AI_API_KEY       = your-api-key-here
  AI_API_URL       = https://api.x.ai/v1/chat/completions
  AI_MODEL         = grok-3-latest
  AI_PROVIDER_NAME = Grok (xAI)
  AI_MAX_TOKENS    = 800          (optional, default: 800)
  AI_TEMPERATURE   = 0.3          (optional, default: 0.3)
  AI_TIMEOUT       = 20           (optional, default: 20)

SECURITY:
  - All secrets loaded from environment variables via python-dotenv
  - API key NEVER hardcoded anywhere in source code
  - Config file (config/grok_api_key.txt) is fully deprecated
─────────────────────────────────────────────────────────────────────────────
"""

import os
import re
import json
import requests
from datetime import datetime

# ── Load .env file if present (ignored silently in production hosting) ────────
try:
    from dotenv import load_dotenv
    load_dotenv()          # reads .env → sets os.environ; already-set vars win
except ImportError:
    pass                   # python-dotenv not installed: rely on system env vars


# ══════════════════════════════════════════════════════════════════════════════
#  PROVIDER CONFIGURATION  (all values come from environment variables)
# ══════════════════════════════════════════════════════════════════════════════

def _get_config() -> dict:
    """
    Reads all AI provider settings from environment variables at call time.
    Calling at runtime (not module load) means .env changes are always picked up
    and deployment platform overrides always take precedence.

    Returns a dict with all provider settings.

    Default provider: OpenRouter  (https://openrouter.ai)
      - Free API key available at: https://openrouter.ai/keys
      - Free models: google/gemini-2.0-flash-001, meta-llama/llama-3.3-70b-instruct:free
    """
    return {
        "api_key":       os.environ.get("AI_API_KEY", "").strip(),
        "api_url":       os.environ.get("AI_API_URL",
                             "https://openrouter.ai/api/v1/chat/completions").strip(),
        "model":         os.environ.get("AI_MODEL",
                             "google/gemini-2.0-flash-001").strip(),
        "provider_name": os.environ.get("AI_PROVIDER_NAME", "OpenRouter").strip(),
        "max_tokens":    int(os.environ.get("AI_MAX_TOKENS", "1000")),
        "temperature":   float(os.environ.get("AI_TEMPERATURE", "0.3")),
        "timeout":       int(os.environ.get("AI_TIMEOUT", "30")),
        # Optional: OpenRouter app identity (shown in your OpenRouter dashboard)
        "app_url":       os.environ.get("AI_APP_URL", "https://netsentry.local").strip(),
        "app_name":      os.environ.get("AI_APP_NAME", "NetSentry").strip(),
    }


# ══════════════════════════════════════════════════════════════════════════════
#  PUBLIC API — identical signature to the original grok_analyzer.analyze_threat
# ══════════════════════════════════════════════════════════════════════════════

def analyze_threat(alert_text: str) -> dict:
    """
    Sends a security alert to the configured AI provider and returns a
    structured threat analysis.

    This function is provider-agnostic: it works with Grok, OpenAI, Groq,
    Mistral, Ollama, or any OpenAI-compatible endpoint simply by changing
    the .env file.

    Args:
        alert_text : Raw alert string from detector.py
                     e.g. "[!!!] PORT SCAN DETECTED: 192.168.1.1 probed 11 unique ports"

    Returns:
        dict with keys:
            success         : bool
            threat_name     : str
            severity        : "HIGH" | "MEDIUM" | "LOW"
            simple_explain  : str   (plain English, 1-2 sentences)
            what_happened   : str   (detailed paragraph)
            danger_level    : str   (why this is dangerous)
            safety_steps    : list[str]
            technical_note  : str   (for advanced users)
            analyzed_at     : str   (timestamp)
            provider_name   : str   (which AI provider was used)
            raw_alert       : str   (original alert text)
            error           : str   (only if success=False)
    """
    cfg = _get_config()

    # ── No API key → local keyword-based fallback ─────────────────────────────
    if not cfg["api_key"] or cfg["api_key"] in ("your-api-key-here",
                                                  "YOUR_GROK_API_KEY_HERE",
                                                  "YOUR_API_KEY_HERE"):
        return _local_fallback_analysis(alert_text, cfg["provider_name"])

    # ── Build prompt ──────────────────────────────────────────────────────────
    prompt = f"""You are a cybersecurity expert assistant for NetSentry, a network security monitoring tool.

A security alert was detected by our packet sniffer. Analyze it and respond ONLY with a JSON object.

ALERT DETECTED:
{alert_text}

Respond with EXACTLY this JSON structure (no markdown, no extra text):
{{
  "threat_name": "Short name of the threat (e.g. Port Scan, Metasploit Probe)",
  "severity": "HIGH or MEDIUM or LOW",
  "simple_explain": "One sentence explanation a non-technical person can understand",
  "what_happened": "2-3 sentences explaining what exactly happened on the network",
  "danger_level": "1-2 sentences explaining why this is or is not dangerous",
  "safety_steps": [
    "Step 1: specific action to take",
    "Step 2: specific action to take",
    "Step 3: specific action to take",
    "Step 4: specific action to take",
    "Step 5: specific action to take"
  ],
  "technical_note": "One sentence for advanced users about the technical nature of this threat"
}}"""

    headers = {
        "Authorization": f"Bearer {cfg['api_key']}",
        "Content-Type":  "application/json",
        # OpenRouter-specific headers (ignored by other providers, harmless to send)
        # These identify your app in the OpenRouter dashboard and improve free-tier priority
        "HTTP-Referer":  cfg["app_url"],
        "X-Title":       cfg["app_name"],
    }

    payload = {
        "model":       cfg["model"],
        "messages":    [{"role": "user", "content": prompt}],
        "max_tokens":  cfg["max_tokens"],
        "temperature": cfg["temperature"],
    }

    # ── Call the AI provider endpoint ─────────────────────────────────────────
    try:
        response = requests.post(
            cfg["api_url"],
            headers=headers,
            json=payload,
            timeout=cfg["timeout"],
        )
        response.raise_for_status()

        data    = response.json()
        content = data["choices"][0]["message"]["content"].strip()

        # Strip markdown code fences some providers include
        content = re.sub(r"```json|```", "", content).strip()

        parsed = json.loads(content)

        return {
            "success":        True,
            "threat_name":    parsed.get("threat_name",    "Unknown Threat"),
            "severity":       parsed.get("severity",       "MEDIUM").upper(),
            "simple_explain": parsed.get("simple_explain", ""),
            "what_happened":  parsed.get("what_happened",  ""),
            "danger_level":   parsed.get("danger_level",   ""),
            "safety_steps":   parsed.get("safety_steps",   []),
            "technical_note": parsed.get("technical_note", ""),
            "analyzed_at":    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "provider_name":  cfg["provider_name"],
            "raw_alert":      alert_text,
            "error":          "",
        }

    except requests.exceptions.Timeout:
        return _error_result(
            alert_text,
            cfg["provider_name"],
            f"AI provider timeout ({cfg['provider_name']}). Check internet connection.",
        )
    except requests.exceptions.ConnectionError:
        return _error_result(
            alert_text,
            cfg["provider_name"],
            f"Cannot reach AI provider at {cfg['api_url']}. Check AI_API_URL in .env.",
        )
    except requests.exceptions.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "?"
        if status == 401:
            msg = f"Invalid API key for {cfg['provider_name']} (HTTP 401). Check AI_API_KEY in .env."
        elif status == 429:
            msg = f"API quota/rate limit reached for {cfg['provider_name']} (HTTP 429). Try another provider."
        else:
            msg = f"AI provider HTTP error {status}: {exc}"
        return _error_result(alert_text, cfg["provider_name"], msg)
    except (json.JSONDecodeError, KeyError):
        return _error_result(
            alert_text,
            cfg["provider_name"],
            f"Could not parse response from {cfg['provider_name']}. The model may have returned unexpected format.",
        )
    except Exception as exc:
        return _error_result(alert_text, cfg["provider_name"], str(exc))


# ══════════════════════════════════════════════════════════════════════════════
#  INTERNAL HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def _error_result(alert_text: str, provider_name: str, error_msg: str) -> dict:
    """Builds a standardised failure response."""
    return {
        "success":       False,
        "error":         error_msg,
        "provider_name": provider_name,
        "raw_alert":     alert_text,
        "analyzed_at":   datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


def _local_fallback_analysis(alert_text: str, provider_name: str = "Local Engine") -> dict:
    """
    Offline keyword-based analysis — used when no API key is configured.
    Ensures the PDF report still generates even without an AI provider.
    """
    alert_upper = alert_text.upper()
    now         = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    base = {
        "success":       True,
        "analyzed_at":   now,
        "provider_name": f"{provider_name} (Offline Fallback)",
        "raw_alert":     alert_text,
        "error":         "",
    }

    if "PORT SCAN" in alert_upper:
        return {**base,
            "threat_name":    "Port Scan Attack",
            "severity":       "HIGH",
            "simple_explain": "Someone is scanning your network to find open doors (ports) to attack.",
            "what_happened":  (
                "A device probed more than 10 different ports in a short time. This is a classic "
                "reconnaissance technique used by attackers to map out what services are running on "
                "a target system before launching an attack."
            ),
            "danger_level":   (
                "Port scans are serious warning signs. They often precede actual attacks. "
                "The attacker is gathering information about your system."
            ),
            "safety_steps":   [
                "Step 1: Note the source IP address from the alert and block it in your firewall immediately.",
                "Step 2: Check your firewall rules — ensure only necessary ports are open.",
                "Step 3: Enable firewall logging to track further attempts from this IP.",
                "Step 4: Run a vulnerability scanner on your system (e.g. Nmap self-scan).",
                "Step 5: If this is a corporate network, report to your IT security team immediately.",
            ],
            "technical_note": (
                "TCP SYN scan detected — attacker sent SYN packets to multiple ports to identify "
                "open services without completing the three-way handshake."
            ),
        }

    if "4444" in alert_text or "METASPLOIT" in alert_upper:
        return {**base,
            "threat_name":    "Metasploit Framework Probe",
            "severity":       "HIGH",
            "simple_explain": "Someone may be using a hacking tool (Metasploit) to try to connect to your system.",
            "what_happened":  (
                "Port 4444 is the default listening port for Metasploit Framework, a well-known "
                "penetration testing and hacking tool. Traffic to this port suggests someone may be "
                "attempting to establish a reverse shell or command-and-control connection."
            ),
            "danger_level":   (
                "Extremely dangerous if successful. A Metasploit connection could give an attacker "
                "full control over your system."
            ),
            "safety_steps":   [
                "Step 1: Block port 4444 immediately in Windows Firewall.",
                "Step 2: Run a full antivirus and malware scan right now.",
                "Step 3: Check running processes in Task Manager for anything suspicious.",
                "Step 4: Disconnect from the internet temporarily if you suspect compromise.",
                "Step 5: Change all passwords from a different, clean device.",
            ],
            "technical_note": (
                "Metasploit port 4444 traffic detected — possible reverse TCP shell attempt or "
                "Meterpreter payload communication."
            ),
        }

    if "ICMP FLOOD" in alert_upper:
        return {**base,
            "threat_name":    "ICMP Flood (Ping Flood) Attack",
            "severity":       "MEDIUM",
            "simple_explain": "Someone is sending too many ping requests to overwhelm your network.",
            "what_happened":  (
                "A large number of ICMP (ping) packets were received from a single source in a short "
                "time window. This is a Denial of Service technique designed to consume bandwidth "
                "and processing resources."
            ),
            "danger_level":   (
                "Can slow down or crash network services. Sustained floods can make your system unreachable."
            ),
            "safety_steps":   [
                "Step 1: Block ICMP traffic from the offending IP in your firewall.",
                "Step 2: Enable ICMP rate limiting on your router.",
                "Step 3: Contact your ISP if the attack is large-scale.",
                "Step 4: Enable DDoS protection if available on your network.",
                "Step 5: Monitor bandwidth usage for continued attack activity.",
            ],
            "technical_note": (
                "ICMP Echo Request flood detected — classic ping flood DoS pattern exceeding "
                "threshold of 20 packets per 10-second window."
            ),
        }

    # Generic fallback
    return {**base,
        "threat_name":    "Suspicious Network Activity",
        "severity":       "MEDIUM",
        "simple_explain": "Unusual network traffic was detected that may indicate a security threat.",
        "what_happened":  (
            "The CyberShield packet analyzer detected network traffic matching known threat "
            "signatures. The specific pattern triggered a security alert requiring investigation."
        ),
        "danger_level":   (
            "Severity depends on context. Investigate the source IP and nature of the traffic immediately."
        ),
        "safety_steps":   [
            "Step 1: Identify the source IP from the alert and check if it is known/trusted.",
            "Step 2: Block the IP in your firewall if it is unknown.",
            "Step 3: Run antivirus scan on your system.",
            "Step 4: Review recent network activity logs.",
            "Step 5: Keep your system and software updated to prevent exploitation.",
        ],
        "technical_note": (
            "Suspicious packet pattern detected by CyberShield signature engine. "
            "Manual investigation recommended."
        ),
    }
