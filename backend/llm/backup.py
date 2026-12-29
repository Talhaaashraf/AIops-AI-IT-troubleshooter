"""Backup brain: when the local Ollama model is unavailable, Ollama cloud, then Groq, then DeepSeek, then Gemini answers.

Order and on/off: LLM_FALLBACK (default "ollama_cloud,groq,deepseek,gemini"; "off" turns it off). A backup is used only
when it is set up: Groq needs GROQ_API_KEY(S); Ollama cloud, DeepSeek and Gemini need their key and recorded permission
in Threat Intelligence settings (and their request budget applies). An account without credits (HTTP 402) is skipped
for an hour at a time. Ollama always comes first; a slow Ollama (timeout) is not replaced, only a missing one.

Before anything leaves the server, device names, users, IP and MAC addresses and e-mail addresses are masked. Every
backup answer is saved with the masked messages (learning/cloud_answers.py) so the local model can be trained on them
later. A backup answer is advice like any other: nothing runs on a device without a person's approval.
"""

import logging
import os
import socket
import threading
import time

from .base import LLMDisconnectedError, LLMTimeoutError, LLMUnavailableError

logger = logging.getLogger(__name__)
BACKUPS = ("ollama_cloud", "groq", "deepseek", "gemini")
NAMES = {"ollama": "Local Ollama", "ollama_cloud": "Ollama cloud", "groq": "Groq", "deepseek": "DeepSeek", "gemini": "Gemini"}
_last = {}  # who answered the last AI call: {"provider", "model", "backup_for", "at"} (labels only, no content)
_last_lock = threading.Lock()


def remember_answer(provider, model, backup_for=None):
    with _last_lock:
        _last.clear()
        _last.update(provider=provider, model=model, backup_for=backup_for, at=time.time())


def last_answer():
    with _last_lock:
        return dict(_last) or None


def make_backup(name, role="backup"):
    """A fresh provider object for a backup name (also used for stand-in reviewers; DeepSeek reviews with its own
    model, so a reviewer asks for role="review")."""
    if name == "deepseek":
        from .deepseek_provider import DeepSeekProvider
        return DeepSeekProvider(role=role)
    if name == "groq":
        from .groq_provider import GroqProvider
        return GroqProvider()
    if name == "ollama_cloud":
        from .ollama_cloud_provider import OllamaCloudProvider
        return OllamaCloudProvider()
    if name == "gemini":
        from .gemini_provider import GeminiProvider
        return GeminiProvider()
    raise ValueError(f"Unknown backup AI '{name}'")


def backup_order():
    value = os.getenv("LLM_FALLBACK", ",".join(BACKUPS)).strip().lower()
    if value in ("", "off", "none", "false", "0", "no"):
        return []
    order = []
    for name in value.split(","):
        name = name.strip()
        if name in BACKUPS and name not in order:
            order.append(name)
    return order


def _private_names():
    """Device names and nicknames AIops knows, plus this server's own name: masked before a cloud call."""
    names = {socket.gethostname()}
    try:
        from .. import device_store
        for device in device_store.list_devices():
            names.update(filter(None, (device.get("hostname"), device.get("nickname"))))
    except Exception:
        logger.debug("Could not list device names for masking", exc_info=True)
    return names


def _masked(messages):
    from ..ai_verifier import redact
    names = _private_names()
    return [{**message, "content": redact(message["content"], names)} if isinstance(message.get("content"), str) else dict(message)
            for message in messages]


class BackupProvider:
    """Wraps the Ollama provider. Model switching, rebuilding and status details still reach Ollama itself."""

    def __init__(self, primary):
        self.primary = primary
        self.name = primary.name
        self._backups = {}

    def __getattr__(self, item):
        if item == "primary":  # not set yet (e.g. while copying): never recurse
            raise AttributeError(item)
        return getattr(self.primary, item)

    def _backup(self, name):
        if name not in self._backups:
            self._backups[name] = make_backup(name)
        return self._backups[name]

    def backup(self, name):
        """The shared provider object of one backup (its rate-limit state included), or None if unknown."""
        return self._backup(name) if name in BACKUPS else None

    def backups(self):
        return [self._backup(name) for name in backup_order()]

    def active_backup(self):
        for backup in self.backups():
            try:
                if backup.is_available():
                    return backup
            except Exception:
                logger.debug("Backup AI %s status failed", backup.name, exc_info=True)
        return None

    def answering(self):
        """Who answers the next call: "ollama", or the backup that stands in for it."""
        if self.primary.is_available():
            return self.primary.name
        backup = self.active_backup()
        return backup.name if backup else self.primary.name

    @property
    def model(self):
        if self.primary.is_available():
            return self.primary.model
        backup = self.active_backup()
        return backup.model if backup else self.primary.model

    def status(self):
        status = self.primary.status()
        if status.get("available"):
            return status
        backup = self.active_backup()
        if not backup:
            return status
        return {**backup.status(), "available": True, "provider": backup.name, "backup_for": self.primary.name, "primary_message": status.get("message"),
                "message": f"Ollama is unavailable, so {NAMES.get(backup.name, backup.name)} answers as a backup (device names, users, IP and e-mail addresses "
                           "are masked). Its answers are saved to train the local model."}

    def is_available(self):
        return bool(self.status().get("available"))

    def warm_up(self):
        if self.primary.is_available():
            return self.primary.warm_up()
        return self.active_backup() is not None

    def chat(self, messages, **kwargs):
        if self.primary.is_available():
            try:
                reply = self.primary.chat(messages, **kwargs)
                remember_answer(self.primary.name, reply.get("model"))
                return reply
            except (LLMTimeoutError, LLMDisconnectedError):
                raise  # Ollama is there, only slow or restarting: the caller retries or answers from the rules
            except LLMUnavailableError as error:
                logger.warning("Ollama failed (%s); trying the backup AI", error)
        return self._backup_chat(messages, **kwargs)

    def _backup_chat(self, messages, **kwargs):
        kwargs.pop("on_delta", None)  # backups answer in one piece
        sent, errors = None, []
        for backup in self.backups():
            if not backup.is_available():
                continue
            sent = sent if sent is not None else _masked(messages)
            try:
                reply = backup.chat(sent, **kwargs)
            except LLMUnavailableError as error:
                logger.warning("Backup AI %s failed: %s", backup.name, error)
                errors.append(f"{backup.name}: {error}")
                continue
            reply = {**reply, "provider": backup.name, "backup_for": self.primary.name}
            remember_answer(backup.name, reply.get("model"), self.primary.name)
            try:
                from ..learning import cloud_answers
                cloud_answers.save(backup.name, reply.get("model"), "tool_pick" if kwargs.get("tools") else "answer", sent, reply)
            except Exception:
                logger.warning("Could not save the backup AI answer for training", exc_info=True)
            return reply
        if errors:
            raise LLMUnavailableError("Ollama is unavailable and the backup AI failed: " + "; ".join(errors))
        raise LLMUnavailableError(self.primary.status().get("message") or "Ollama is unavailable and no backup AI is set up")
