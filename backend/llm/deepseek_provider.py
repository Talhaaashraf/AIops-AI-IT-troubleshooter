"""DeepSeek as a stand-in reviewer and a backup brain (OpenAI-compatible API at https://api.deepseek.com).

Two jobs, two models (both editable in Threat Intelligence settings):
- role "review": deepseek-v4-pro checks another AI's answer when Gemini cannot (ai_verifier.py). A different vendor
  and model family from Groq (gpt-oss) and the local Qwen, so the second opinion is independent.
- role "backup": deepseek-flash writes diagnoses and picks checks while the local Ollama and Groq cannot (backup.py).

It uses the key, recorded permission, request budget and "no credits" rest (HTTP 402) of the "deepseek" account in
the key vault (intelligence.py), so it is off until it is turned on there. Messages arrive here already masked
(backup.py, ai_verifier.redact). DeepSeek is hosted in China: only masked data is ever sent.

API rules (api-docs.deepseek.com, checked 2026-12-22): thinking is on by default ({"thinking": {"type": ...}}); with
tools, every later request must carry the reasoning_content back or the API answers 400, so a request with tools
runs without thinking. JSON mode is response_format json_object, needs the word "json" in the prompt and can return
blank content, which is retried once without JSON mode.
"""

import json
import logging
import uuid

from fastapi import HTTPException

from .base import LLMModelError, LLMUnavailableError, clean_content

logger = logging.getLogger(__name__)
PROVIDER = "deepseek"
DEFAULT_TIMEOUT_SECONDS = 120
MIN_THINKING_TOKENS = 4096  # its thinking counts against max_tokens: a short cap would end before the answer


def _to_openai(messages):
    from .groq_provider import GroqProvider
    return GroqProvider._to_openai(messages)


class DeepSeekProvider:
    name = PROVIDER

    def __init__(self, role="backup"):
        self.role = role if role in ("review", "backup") else "backup"

    @property
    def model(self):
        from .. import intelligence
        return intelligence.model_id(PROVIDER, "model" if self.role == "review" else "backup_model")

    def status(self):
        from .. import intelligence
        try:
            allowed = intelligence.allowed(PROVIDER)
        except HTTPException:  # an unreadable key vault means "off", never a failed diagnosis
            allowed = False
        if not allowed:
            return {"available": False, "provider": self.name, "model": None, "state": "off",
                    "message": "DeepSeek is off: add its key and permission in Threat Detection > Threat Intelligence Settings"}
        resting = intelligence.out_of_credits(PROVIDER)
        if resting:
            return {"available": False, "provider": self.name, "model": self.model, "state": "no_credits", "retry_in_seconds": resting,
                    "message": f"DeepSeek has no balance (platform.deepseek.com); tried again in {max(1, resting // 60)} min"}
        return {"available": True, "provider": self.name, "model": self.model, "state": "ready", "message": f"DeepSeek ready ({self.role})"}

    def is_available(self):
        return self.status()["available"]

    def warm_up(self):
        return self.is_available()

    def chat(self, messages, tools=None, json_mode=False, temperature=None, max_tokens=None, timeout=None, think=None, on_delta=None):  # noqa: ARG002 - same signature as Ollama
        model = self.model
        converted = _to_openai(messages)
        body = {"model": model, "messages": converted, "stream": False}
        # Thinking only without tools (see the module docstring); a review always thinks, a backup when asked to.
        thinking = not tools and (self.role == "review" or bool(think))
        body["thinking"] = {"type": "enabled" if thinking else "disabled"}
        if thinking:
            body["reasoning_effort"] = "high" if think else "low"
        else:
            body["temperature"] = 0.2 if temperature is None else temperature
        if max_tokens:
            body["max_tokens"] = max(int(max_tokens), MIN_THINKING_TOKENS) if thinking else int(max_tokens)
        if tools:
            body["tools"] = tools
        elif json_mode:
            body["response_format"] = {"type": "json_object"}
            if not any("json" in str(message.get("content") or "").lower() for message in converted):
                converted.insert(0, {"role": "system", "content": "Answer with one JSON object."})  # JSON mode requires the word
        payload = self._send(body, timeout or DEFAULT_TIMEOUT_SECONDS)
        message = ((payload.get("choices") or [{}])[0] or {}).get("message") or {}
        if json_mode and not tools and not str(message.get("content") or "").strip() and not message.get("tool_calls"):
            # The docs: JSON mode can return blank content. Once more without it; callers parse leniently.
            logger.warning("DeepSeek returned blank JSON content for %s; retrying once without JSON mode", model)
            body.pop("response_format", None)
            if "max_tokens" in body:
                body["max_tokens"] *= 2
            payload = self._send(body, timeout or DEFAULT_TIMEOUT_SECONDS)
            message = ((payload.get("choices") or [{}])[0] or {}).get("message") or {}
        calls = []
        for call in message.get("tool_calls") or []:
            function = call.get("function") or {}
            arguments = function.get("arguments") or {}
            if isinstance(arguments, str):
                try:
                    arguments = json.loads(arguments or "{}")
                except ValueError:
                    arguments = {}
            calls.append({"id": call.get("id") or uuid.uuid4().hex[:12], "name": function.get("name", ""), "arguments": arguments})
        usage = payload.get("usage") or {}
        return {"content": clean_content(message.get("content")), "tool_calls": calls, "thinking": (message.get("reasoning_content") or "").strip(),
                "model": payload.get("model") or model, "thought": thinking,
                "usage": {"prompt_tokens": usage.get("prompt_tokens"), "output_tokens": usage.get("completion_tokens"),
                          "cached_tokens": usage.get("prompt_cache_hit_tokens"), "stopped": ((payload.get("choices") or [{}])[0] or {}).get("finish_reason")},
                "schema": False}

    def _send(self, body, deadline):
        from .. import intelligence
        try:
            return intelligence.request(PROVIDER, "POST", "/chat/completions", json=body, timeout=deadline) or {}
        except HTTPException as error:
            raise self._error(error) from error

    @staticmethod
    def _error(error):
        if error.status_code == 402:
            return LLMUnavailableError("DeepSeek has no balance (platform.deepseek.com)")
        if error.status_code == 429:
            return LLMUnavailableError("DeepSeek's request budget or rate limit is reached for now")
        if error.status_code in (401, 403):
            return LLMModelError("DeepSeek rejected the key: check it in Threat Intelligence settings")
        if error.status_code == 404:
            return LLMModelError("DeepSeek does not know this model id: check the models in its settings")
        if error.status_code == 400:
            return LLMUnavailableError(f"DeepSeek could not answer this request ({error.detail})")
        return LLMUnavailableError(f"DeepSeek unavailable: {error.detail}")
