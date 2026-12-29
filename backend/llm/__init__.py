"""Pluggable LLM providers for the AIops technician and troubleshooting agent.

LLM_PROVIDER=ollama (default, free, runs locally) or LLM_PROVIDER=groq. With Ollama, a backup (Ollama cloud, Groq,
DeepSeek, then Gemini) answers while Ollama is unavailable, with private data masked; see backup.py and LLM_FALLBACK.

All providers speak one normalized message format:
  {"role": "system" | "user", "content": str}
  {"role": "assistant", "content": str, "tool_calls": [{"id", "name", "arguments": dict}]}
  {"role": "tool", "tool_call_id": str, "name": str, "content": str}
and `chat()` returns {"content": str, "tool_calls": [{"id", "name", "arguments": dict}]}.
"""

import os

from dotenv import load_dotenv

from .base import LLMDisconnectedError, LLMModelError, LLMTimeoutError, LLMUnavailableError

if os.getenv("PYTHON_DOTENV_DISABLED") != "1":
    load_dotenv()

_provider = None


def provider_name():
    return os.getenv("LLM_PROVIDER", "ollama").strip().lower() or "ollama"


def get_provider():
    global _provider
    name = provider_name()
    if _provider is None or _provider.name != name:
        if name == "groq":
            from .groq_provider import GroqProvider
            _provider = GroqProvider()
        elif name == "ollama":
            from .backup import BackupProvider
            from .ollama_provider import OllamaProvider
            _provider = BackupProvider(OllamaProvider())
        else:
            raise LLMUnavailableError(f"Unknown LLM_PROVIDER '{name}' (use ollama or groq)")
    return _provider


def answering_provider(provider=None):
    """Who answers the next AI call: "ollama", or "ollama_cloud", "groq" or "gemini" (a backup standing in for Ollama)."""
    provider = provider or get_provider()
    answering = getattr(type(provider), "answering", None)
    return answering(provider) if callable(answering) else getattr(provider, "name", "")


def is_cloud(name):
    return name in ("ollama_cloud", "groq", "deepseek", "gemini")


__all__ = ["LLMDisconnectedError", "LLMModelError", "LLMTimeoutError", "LLMUnavailableError", "answering_provider", "get_provider", "is_cloud", "provider_name"]
