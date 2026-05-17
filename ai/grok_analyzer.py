"""
ai/grok_analyzer.py
─────────────────────────────────────────────────────────────────────────────
Backward-Compatibility Shim  (NetSentry v3.2)
─────────────────────────────────────────────────────────────────────────────

This file is kept so that any existing code importing from ai.grok_analyzer
continues to work without modification.

The actual AI logic now lives in ai/ai_provider.py, which is fully
provider-agnostic and reads all configuration from environment variables.

TO SWITCH AI PROVIDERS:  edit only your .env file — no code changes needed.
─────────────────────────────────────────────────────────────────────────────
"""

# Re-export everything from the generic provider module.
from ai.ai_provider import analyze_threat, _local_fallback_analysis  # noqa: F401

__all__ = ["analyze_threat"]
