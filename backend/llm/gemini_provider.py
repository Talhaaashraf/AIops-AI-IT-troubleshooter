"""Gemini as a backup brain: it answers only while the local Ollama model is unavailable (see backup.py).

It uses the key, recorded permission and request budget an operator saved for Gemini in Threat Intelligence
settings, the same ones the second opinion uses, so it is off until Gemini is turned on there. Messages arrive
here already masked (backup.py). Speaks the normalized message format of the other providers, tool calls included.
"""

import logging
import uuid

from fastapi import HTTPException

from .base import LLMModelError, LLMUnavailableError, clean_content

logger = logging.getLogger(__name__)
MIN_OUTPUT_TOKENS = 4096  # Gemini's own reasoning counts against the limit; a small one cuts the answer short


def _function_declarations(tools):
    declarations = []
    for schema in tools or []:
        function = schema.get("function") or {}
        if function.get("name"):
            declarations.append({"name": function["name"], "description": function.get("description") or "",
                                 "parametersJsonSchema": function.get("parameters") or {"type": "object", "properties": {}}})
    return declarations


def _contents(messages):
    """(system text, Gemini contents). Tool results that follow one model turn travel together in one user turn."""
    system, contents, names = [], [], {}
    for message in messages:
        role = message.get("role")
        if role == "system":
            system.append(message.get("content") or "")
        elif role == "assistant":
            parts = [{"text": message["content"]}] if message.get("content") else []
            for call in message.get("tool_calls") or []:
                names[call.get("id")] = call.get("name")
                part = {"functionCall": {"name": call.get("name"), "args": call.get("arguments") or {}}}
                if call.get("thought_signature"):
                    part["thoughtSignature"] = call["thought_signature"]
                parts.append(part)
            contents.append({"role": "model", "parts": parts or [{"text": ""}]})
        elif role == "tool":
            name = message.get("name") or names.get(message.get("tool_call_id")) or "check"
            part = {"functionResponse": {"name": name, "response": {"content": message.get("content") or ""}}}
            if contents and contents[-1]["role"] == "user" and all("functionResponse" in item for item in contents[-1]["parts"]):
                contents[-1]["parts"].append(part)
            else:
                contents.append({"role": "user", "parts": [part]})
        else:
            contents.append({"role": "user", "parts": [{"text": message.get("content") or ""}]})
    return "\n\n".join(filter(None, system)), contents


class GeminiProvider:
    name = "gemini"

    @property
    def model(self):
        from .. import ai_verifier
        return ai_verifier._model()

    def status(self):
        from .. import ai_verifier
        enabled = ai_verifier.enabled()
        return {"available": enabled, "provider": self.name, "model": self.model if enabled else None, "state": "ready" if enabled else "off",
                "message": "Gemini ready" if enabled else "Gemini is off: turn it on in Threat Detection > Threat Intelligence Settings"}

    def is_available(self):
        return self.status()["available"]

    def warm_up(self):
        return self.is_available()

    def chat(self, messages, tools=None, json_mode=False, temperature=None, max_tokens=None, timeout=None, think=None, on_delta=None):  # noqa: ARG002 - same signature as Ollama
        from .. import intelligence
        system, contents = _contents(messages)
        config = {"temperature": 0.2 if temperature is None else temperature, "maxOutputTokens": max(int(max_tokens or 0), MIN_OUTPUT_TOKENS)}
        body = {"contents": contents, "generationConfig": config}
        if system:
            body["systemInstruction"] = {"parts": [{"text": system}]}
        declarations = _function_declarations(tools)
        if declarations:
            body["tools"] = [{"functionDeclarations": declarations}]
        elif json_mode:
            config["responseMimeType"] = "application/json"
        model = self.model
        try:
            raw = intelligence.request(self.name, "POST", f"/models/{model}:generateContent", json=body)
        except HTTPException as error:
            if error.status_code == 429:
                raise LLMUnavailableError("Gemini's request budget is used up for now (Threat Intelligence settings)") from error
            if error.status_code in (401, 403, 404):
                raise LLMModelError(f"Gemini refused the request: {error.detail}") from error
            raise LLMUnavailableError(f"Gemini unavailable: {error.detail}") from error
        try:
            parts = raw["candidates"][0]["content"]["parts"]
        except (KeyError, IndexError, TypeError):
            raise LLMUnavailableError("Gemini returned no answer (it may have been blocked by its safety filter)") from None
        text, calls = [], []
        for part in parts if isinstance(parts, list) else []:
            if not isinstance(part, dict):
                continue
            if part.get("text") and not part.get("thought"):
                text.append(part["text"])
            call = part.get("functionCall")
            if isinstance(call, dict) and call.get("name"):
                item = {"id": f"call_{uuid.uuid4().hex[:12]}", "name": call["name"], "arguments": call.get("args") or {}}
                if part.get("thoughtSignature"):
                    item["thought_signature"] = part["thoughtSignature"]  # Gemini needs it back with the tool results
                calls.append(item)
        usage = raw.get("usageMetadata") or {}
        return {"content": clean_content("".join(text)), "tool_calls": calls, "thinking": "", "model": model, "thought": False,
                "usage": {"prompt_tokens": usage.get("promptTokenCount"), "output_tokens": usage.get("candidatesTokenCount")}, "schema": False}
