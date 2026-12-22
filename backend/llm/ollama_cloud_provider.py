"""Ollama cloud as a backup brain: Ollama's large hosted models, same chat API as the local Ollama.

It answers only while the local Ollama model is unavailable (see backup.py) and, as a stand-in reviewer, when the
second opinion is on but Gemini cannot answer (ai_verifier.py). It uses the key, recorded permission, model and request
budget an operator saved for "Ollama cloud" in Threat Intelligence settings, so it is off until it is turned on there.
Messages arrive here already masked (backup.py, ai_verifier.redact).

An account without credits answers HTTP 402. That is not a broken key: the backup is skipped for an hour
(intelligence.NO_CREDITS_REST_SECONDS) and then tried again, so adding credits needs no restart.
"""

import json
import logging
import uuid

from fastapi import HTTPException

from .base import LLMModelError, LLMUnavailableError, clean_content

logger = logging.getLogger(__name__)
PROVIDER = "ollama_cloud"
DEFAULT_TIMEOUT_SECONDS = 180
MIN_REASONING_TOKENS = 2048  # gpt-oss thinks before it answers; its thinking counts against the cap


def _to_ollama(messages):
    from .ollama_provider import OllamaProvider
    return OllamaProvider._to_ollama(messages)


class OllamaCloudProvider:
    name = PROVIDER

    @property
    def model(self):
        from .. import intelligence
        return intelligence.model_id(PROVIDER)

    def status(self):
        from .. import intelligence
        try:
            allowed = intelligence.allowed(PROVIDER)
        except HTTPException:  # an unreadable key vault means "off", never a failed diagnosis
            allowed = False
        if not allowed:
            return {"available": False, "provider": self.name, "model": None, "state": "off",
                    "message": "Ollama cloud is off: add its key and permission in Threat Detection > Threat Intelligence Settings"}
        resting = intelligence.out_of_credits(PROVIDER)
        if resting:
            return {"available": False, "provider": self.name, "model": self.model, "state": "no_credits", "retry_in_seconds": resting,
                    "message": f"Ollama cloud has no credits or plan (ollama.com/plans); tried again in {max(1, resting // 60)} min"}
        return {"available": True, "provider": self.name, "model": self.model, "state": "ready", "message": "Ollama cloud ready"}

    def is_available(self):
        return self.status()["available"]

    def warm_up(self):
        return self.is_available()

    def chat(self, messages, tools=None, json_mode=False, temperature=None, max_tokens=None, timeout=None, think=None, on_delta=None):  # noqa: ARG002 - same signature as Ollama
        from .. import intelligence
        model = self.model
        reasoning = "gpt-oss" in model
        body = {"model": model, "messages": _to_ollama(messages), "stream": False}
        if tools:
            body["tools"] = tools
        elif json_mode:
            body["format"] = json_mode if isinstance(json_mode, dict) else "json"
        if reasoning:
            body["think"] = "medium" if think else "low"  # gpt-oss takes a level, not true/false
        elif think:
            body["think"] = True
        options = {"temperature": 0.2 if temperature is None else temperature}
        if max_tokens:
            options["num_predict"] = max(int(max_tokens), MIN_REASONING_TOKENS) if reasoning else int(max_tokens)
        body["options"] = options
        deadline = timeout or DEFAULT_TIMEOUT_SECONDS
        payload = self._send(body, deadline)
        message = payload.get("message") or {}
        calls = []
        for call in message.get("tool_calls") or []:
            function = call.get("function") or {}
            arguments = function.get("arguments") or {}
            if isinstance(arguments, str):
                try:
                    arguments = json.loads(arguments)
                except ValueError:
                    arguments = {}
            calls.append({"id": call.get("id") or uuid.uuid4().hex[:12], "name": function.get("name", ""), "arguments": arguments})
        usage = {"prompt_tokens": payload.get("prompt_eval_count"), "output_tokens": payload.get("eval_count"), "stopped": payload.get("done_reason")}
        return {"content": clean_content(message.get("content")), "tool_calls": calls, "thinking": (message.get("thinking") or "").strip(),
                "model": model, "thought": bool(think), "usage": usage, "schema": isinstance(body.get("format"), dict)}

    def _send(self, body, deadline):
        from .. import intelligence
        for attempt in range(2):
            try:
                return intelligence.request(PROVIDER, "POST", "/api/chat", json=body, timeout=deadline) or {}
            except HTTPException as error:
                if error.status_code == 400 and attempt == 0 and (isinstance(body.get("format"), dict) or body.get("think") is True):
                    # A model that refuses a JSON schema or thinking: plain JSON mode, no thinking, once.
                    logger.warning("Ollama cloud refused the request (%s); retrying with plain JSON and no thinking", error.detail)
                    if isinstance(body.get("format"), dict):
                        body["format"] = "json"
                    if body.get("think") is True:
                        body.pop("think")
                    continue
                raise self._error(error) from error
        raise LLMUnavailableError("Ollama cloud refused the request")

    @staticmethod
    def _error(error):
        if error.status_code == 402:
            return LLMUnavailableError("Ollama cloud has no credits or plan (ollama.com/plans)")
        if error.status_code == 429:
            return LLMUnavailableError("Ollama cloud's request budget or rate limit is reached for now")
        if error.status_code in (401, 403):
            return LLMModelError("Ollama cloud rejected the key: check it in Threat Intelligence settings")
        if error.status_code == 404:
            return LLMModelError("Ollama cloud does not know this model id: check the model in its settings")
        if error.status_code == 400:
            return LLMUnavailableError(f"Ollama cloud could not answer this request ({error.detail})")
        return LLMUnavailableError(f"Ollama cloud unavailable: {error.detail}")
