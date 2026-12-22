"""Local models offered in the dashboard's model switcher, the saved choice, and background downloads.

Besides the built-in catalog, an operator can add a GGUF model from the Hugging Face Hub by its Ollama name,
hf.co/<owner>/<repo>[:<quantization>]. The server first checks the repository on the Hub (public, not gated, has a
.gguf file of that quantization) with the Hugging Face token from Threat Intelligence settings when one is set,
then Ollama downloads it like any other model. Added models are remembered (setting "custom_models").
"""

import json
import logging
import os
import re
import sqlite3
import threading

import httpx

from ..settings_store import get_setting, set_setting

logger = logging.getLogger(__name__)
SETTING_KEY = "ollama_model"
CUSTOM_KEY = "custom_models"
HF_MODEL = re.compile(r"hf\.co/([A-Za-z0-9][A-Za-z0-9_.\-]{0,95})/([A-Za-z0-9][A-Za-z0-9_.\-]{0,95})(?::([A-Za-z0-9_.\-]{1,40}))?")
MAX_CUSTOM_MODELS = 10

# Sizes are Ollama's Q4_K_M downloads; RAM is what the model needs free to load and run with an 8K context.
CATALOG = [
    {
        "name": "qwen3:4b", "label": "Qwen3 4B", "size_gb": 2.5, "ram_gb": 4, "license": "Apache 2.0", "commercial": True,
        "speed": "about 2 min per answer on a laptop CPU",
        "note": "Best fit for laptops: the current Qwen generation with tool calling, in half the 8B's memory.",
    },
    {
        "name": "qwen3:8b", "label": "Qwen3 8B", "size_gb": 5.2, "ram_gb": 7, "license": "Apache 2.0", "commercial": True,
        "speed": "about 3-5 min per answer on a laptop CPU",
        "note": "Most accurate diagnoses. Needs about 6 GB of free RAM or it will fail to load.",
    },
    {
        "name": "qwen2.5:3b", "label": "Qwen2.5 3B", "size_gb": 1.9, "ram_gb": 3, "license": "Qwen Research", "commercial": False,
        "speed": "about 1-1.5 min per answer on a laptop CPU",
        "note": "Previous default: fastest and smallest. Research license: no commercial use.",
    },
]
CATALOG_NAMES = {item["name"] for item in CATALOG}

_pulls = {}
_pulls_lock = threading.Lock()


def selected_model():
    """The model picked in the dashboard, else OLLAMA_MODEL from .env."""
    try:
        saved = get_setting(SETTING_KEY)
    except sqlite3.Error:
        saved = None
    return (saved or os.getenv("OLLAMA_MODEL", "qwen3:4b")).strip()


def save_selected_model(name):
    set_setting(SETTING_KEY, name)


def custom_models():
    """Models added from the Hugging Face Hub, as catalog entries."""
    try:
        saved = json.loads(get_setting(CUSTOM_KEY) or "[]")
    except (sqlite3.Error, ValueError):
        return []
    return [item for item in saved if isinstance(item, dict) and HF_MODEL.fullmatch(str(item.get("name") or ""))][:MAX_CUSTOM_MODELS]


def all_models():
    return CATALOG + custom_models()


def known_model(name):
    return next((item for item in all_models() if item["name"].casefold() == str(name or "").casefold()), None)


def remember_custom(entry):
    models = [item for item in custom_models() if item["name"].casefold() != entry["name"].casefold()]
    set_setting(CUSTOM_KEY, json.dumps(([entry] + models)[:MAX_CUSTOM_MODELS]))


def _hub_get(path):
    """GET a Hugging Face Hub API path: with the saved token (and its budget) when Hugging Face is turned on in
    settings, otherwise anonymously (public repositories only)."""
    from .. import intelligence
    from fastapi import HTTPException
    try:
        if intelligence.allowed("huggingface"):
            return intelligence.request("huggingface", "GET", path)
    except HTTPException as error:
        if error.status_code == 404:
            raise LookupError("No such repository on the Hugging Face Hub") from None
        raise ValueError(f"Hugging Face Hub: {error.detail}") from None
    try:
        response = httpx.get(f"https://huggingface.co{path}", timeout=20, follow_redirects=False)
    except httpx.HTTPError as error:
        raise ValueError(f"Hugging Face Hub unreachable: {type(error).__name__}") from None
    if response.status_code in (401, 404):
        raise LookupError("No such public repository on the Hugging Face Hub")
    if response.status_code != 200:
        raise ValueError(f"Hugging Face Hub answered {response.status_code}")
    return response.json()


def check_hf_model(name):
    """A catalog entry for hf.co/<owner>/<repo>[:<quant>] after checking the repository on the Hub. Raises ValueError
    (or LookupError) with a plain reason when it cannot be used."""
    match = HF_MODEL.fullmatch(str(name or "").strip())
    if not match:
        raise ValueError("Use the Ollama name of a Hugging Face model: hf.co/<owner>/<repo> or hf.co/<owner>/<repo>:<quantization>")
    owner, repo, quant = match.groups()
    info = _hub_get(f"/api/models/{owner}/{repo}?blobs=true") or {}
    if info.get("private") or info.get("gated"):
        raise ValueError("This repository is private or gated; Ollama can only download public, ungated GGUF repositories")
    ggufs = [item for item in info.get("siblings") or [] if str(item.get("rfilename", "")).lower().endswith(".gguf")
             and "mmproj" not in str(item.get("rfilename", "")).lower()]
    if not ggufs:
        raise ValueError("This repository has no .gguf file; Ollama needs a GGUF model")
    if quant:
        ggufs = [item for item in ggufs if quant.lower() in item["rfilename"].lower()]
        if not ggufs:
            raise ValueError(f"No .gguf file with '{quant}' in its name in this repository")
    else:
        # Ollama picks Q4_K_M when there is one; size the entry the same way.
        preferred = [item for item in ggufs if "q4_k_m" in item["rfilename"].lower()]
        ggufs = preferred or ggufs
    size = min(int(item.get("size") or 0) for item in ggufs)
    license_tag = next((tag.split(":", 1)[1] for tag in info.get("tags") or [] if str(tag).startswith("license:")), None)
    license_name = (info.get("cardData") or {}).get("license") or license_tag or "unknown"
    size_gb = round(size / 1e9, 1) if size else None
    return {"name": f"hf.co/{owner}/{repo}" + (f":{quant}" if quant else ""), "label": f"{repo} (Hugging Face)", "size_gb": size_gb,
            "ram_gb": round(size_gb * 1.3 + 1, 1) if size_gb else None, "license": str(license_name)[:60],
            # Plain permissive licences only; anything else (custom model licences included) needs a person to read it.
            "commercial": True if str(license_name).lower() in ("apache-2.0", "mit", "bsd-2-clause", "bsd-3-clause") else None,
            "speed": "depends on its size", "custom": True,
            "note": "Added from the Hugging Face Hub. Check its licence and test it with the evaluation before relying on it."}


def pull_progress():
    with _pulls_lock:
        return {name: dict(progress) for name, progress in _pulls.items()}


def start_pull(host, name):
    """Download a model in the background; returns False if it is already downloading."""
    with _pulls_lock:
        if _pulls.get(name, {}).get("state") == "downloading":
            return False
        _pulls[name] = {"state": "downloading", "status": "starting", "completed": 0, "total": 0, "error": None}
    threading.Thread(target=_pull, args=(host, name), name=f"pull-{name}", daemon=True).start()
    return True


def _update(name, **fields):
    with _pulls_lock:
        _pulls[name].update(fields)


def _pull(host, name):
    try:
        with httpx.stream("POST", f"{host}/api/pull", json={"model": name, "stream": True}, timeout=httpx.Timeout(30, read=600)) as response:
            response.raise_for_status()
            for line in response.iter_lines():
                if not line:
                    continue
                event = json.loads(line)
                if event.get("error"):
                    raise RuntimeError(event["error"])
                fields = {"status": event.get("status", "")}
                if event.get("total"):
                    fields.update(total=event["total"], completed=event.get("completed", 0))
                _update(name, **fields)
        _update(name, state="done", status="success")
        logger.info("Downloaded model %s", name)
    except (httpx.HTTPError, ValueError, RuntimeError) as error:
        logger.warning("Downloading %s failed: %s", name, error)
        _update(name, state="error", error=str(error)[:300])
