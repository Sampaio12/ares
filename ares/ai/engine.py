"""ARES AI Engine — local Ollama integration with an offline fallback.

Design rules:
- The engine NEVER blocks the platform when no model is available.
  If Ollama is not running, unreachable, or returns an error, the
  engine falls back to a deterministic, rule-based local analysis
  and says so in the result (``provider: "fallback"``).
- No prompt, finding, or log is ever sent to a cloud provider.
  Ollama is contacted only on localhost (default http://127.0.0.1:11434).
  External providers are deliberately NOT supported in this module.
- The engine only *analyses* text. It never executes actions; any
  operation it suggests must go through the Orchestrator / Policy
  Engine and human approval like any other proposal.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field

DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_MODEL = "qwen2.5:1.5b"

# Keywords the fallback analyser recognises (deterministic, no model).
_SEVERITY_WORDS = {
    "critical": ("critical", "remote code", "rce", "sql injection", "command injection"),
    "high": ("high", "hardcoded", "secret", "password", "eval", "exec", "pickle"),
    "medium": ("medium", "weak", "debug", "http://", "md5", "sha1"),
}


@dataclass
class AIResult:
    """Result of one analysis. ``provider`` is 'ollama' or 'fallback'."""
    provider: str
    model: str
    text: str
    fallback: bool = False
    reason: str = ""


def _fallback_analysis(prompt: str) -> str:
    """Deterministic local summary when no model is available."""
    lowered = prompt.lower()
    hits = []
    for severity, words in _SEVERITY_WORDS.items():
        for word in words:
            if word in lowered:
                hits.append(f"{severity}: keyword '{word}' present")
    lines = [
        "ARES local analysis (no model available — offline fallback).",
        "No model was contacted. This is a keyword-based first pass only;",
        "a human must review the findings before acting.",
    ]
    if hits:
        lines.append("Signals found:")
        lines.extend(f"  - {h}" for h in sorted(set(hits))[:10])
    else:
        lines.append("No known risk keywords found in the input.")
    lines.append("Recommendation: review manually and run the static scanner.")
    return "\n".join(lines)


@dataclass
class OllamaClient:
    """Minimal Ollama client (stdlib only, localhost only)."""

    base_url: str = DEFAULT_OLLAMA_URL
    model: str = DEFAULT_MODEL
    timeout_seconds: float = 30.0

    def __post_init__(self) -> None:
        if not self.base_url.startswith(("http://127.0.0.1", "http://localhost")):
            raise ValueError(
                "Ollama must run on localhost. Remote model endpoints are not supported."
            )

    def generate(self, prompt: str) -> str:
        """Ask the local model. Raises on any transport/model error."""
        payload = json.dumps(
            {"model": self.model, "prompt": prompt, "stream": False}
        ).encode("utf-8")
        request = urllib.request.Request(
            f"{self.base_url.rstrip('/')}/api/generate",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, OSError, ValueError, KeyError) as exc:
            raise RuntimeError(f"Ollama request failed: {exc}") from exc
        text = body.get("response", "")
        if not isinstance(text, str) or not text.strip():
            raise RuntimeError("Ollama returned an empty response.")
        return text.strip()

    def ping(self) -> bool:
        """True if Ollama answers on localhost, False otherwise (never raises)."""
        try:
            with urllib.request.urlopen(
                f"{self.base_url.rstrip('/')}/api/tags", timeout=3.0
            ) as resp:
                return resp.status == 200
        except Exception:
            return False


@dataclass
class AIEngine:
    """Analyse text with the local model when available, else fallback.

    ``client`` may be injected (e.g. a fake in tests). When omitted,
    one is built from ARES_OLLAMA_URL / ARES_OLLAMA_MODEL.
    """

    client: OllamaClient | None = None
    _client: OllamaClient = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._client = self.client or OllamaClient(
            base_url=os.environ.get("ARES_OLLAMA_URL", DEFAULT_OLLAMA_URL),
            model=os.environ.get("ARES_OLLAMA_MODEL", DEFAULT_MODEL),
        )

    @property
    def available(self) -> bool:
        return self._client.ping()

    def analyse(self, prompt: str, system: str = "") -> AIResult:
        """Analyse ``prompt``. Never raises for model unavailability."""
        if not isinstance(prompt, str) or not prompt.strip():
            raise ValueError("prompt must be a non-empty string")
        full = f"{system}\n\n{prompt}".strip() if system else prompt
        try:
            text = self._client.generate(full)
            return AIResult(provider="ollama", model=self._client.model,
                            text=text, fallback=False)
        except Exception as exc:  # noqa: BLE001 — fallback is the point
            return AIResult(
                provider="fallback", model="local-fallback",
                text=_fallback_analysis(prompt), fallback=True,
                reason=str(exc),
            )

    def summarise_findings(self, findings: list[dict]) -> AIResult:
        """Turn scanner findings into a short analysis (model or fallback)."""
        if not findings:
            return AIResult(provider="fallback", model="local-fallback",
                            text="No findings to summarise.", fallback=True,
                            reason="empty input")
        lines = ["Summarise these security findings for a human analyst, "
                 "grouped by severity, with one recommended next step each:"]
        for f in findings:
            lines.append(
                f"- [{f.get('severity', '?')}] {f.get('rule_id', '?')}: "
                f"{f.get('message', '')} ({f.get('file', '?')}:{f.get('line', '?')})"
            )
        return self.analyse("\n".join(lines))
