"""LLM access for the synthesis node.

Two implementations behind one interface:

  OllamaClient — the real thing, constrained by the SynthesisOutput JSON schema.
  FakeLLM      — deterministic, no model, no network. CI runs the whole graph on this,
                 so the orchestrator's control flow is testable without 2 GB of weights
                 and 90 seconds of CPU inference per case.

The repair loop is deliberately bounded at ONE attempt. A model that cannot produce
valid JSON twice will not produce it on the fifth try either, and each retry costs ~90s
on this hardware. When it fails we abstain — `INSUFFICIENT_EVIDENCE` is a legitimate,
scored outcome, and a wrong-but-confident verdict is far worse than a refusal.
"""
from __future__ import annotations

import json
import logging
import re
import time
from typing import Protocol

import httpx
from pydantic import ValidationError

from .models import Disposition, Severity, SynthesisOutput

log = logging.getLogger("orchestrator.llm")


class LLM(Protocol):
    name: str

    def complete(self, system: str, user: str, schema: dict | None = None) -> str: ...


class LLMUnavailable(RuntimeError):
    """The model could not be reached at all (as opposed to answering badly)."""


class Cancelled(Exception):
    """A person cancelled the investigation. Not a failure of the model and never retried."""


def _ollama_piece(line: str) -> str:
    d = json.loads(line) if line.strip() else {}
    if d.get("error"):
        raise RuntimeError(d["error"])
    return (d.get("message") or {}).get("content") or ""


def _openai_piece(line: str) -> str:
    """Server-sent events; a server that ignores `stream` answers with one ordinary object."""
    text = line.removeprefix("data:").strip()
    if not text or text == "[DONE]" or not text.startswith("{"):
        return ""
    d = json.loads(text)
    if d.get("error"):
        raise RuntimeError(str(d["error"]))
    first = (d.get("choices") or [{}])[0]
    return (first.get("delta") or first.get("message") or {}).get("content") or ""


class OllamaClient:
    """Ollama chat client with a circuit breaker.

    The breaker exists because of the shape of the failure, not for its own sake. If
    Ollama is down, every investigation spends the FULL timeout — 240 s by default —
    discovering that, one after another, because the worker is serial. Ten queued
    investigations become forty minutes of waiting to produce ten identical failures,
    and the queue looks busy rather than broken the whole time.

    After `breaker_threshold` consecutive unreachable-errors the breaker opens and calls
    fail immediately for `breaker_cooldown_s`. One trial call is then allowed through; if
    it succeeds the breaker closes.

    Deliberately narrow: only failures to REACH the model trip it. A model that answers
    with unparseable output is answering, and that path is handled by the single bounded
    repair in `synthesize()` — tripping on it would disable the LLM over a bad generation.
    """

    def __init__(self, url: str, model: str, timeout_s: int = 240,
                 breaker_threshold: int = 3, breaker_cooldown_s: int = 120, threads: int = 0) -> None:
        self.url = url.rstrip("/")
        self.name = model
        self.options = {"temperature": 0}    # deterministic: the same case must not drift
        if threads > 0:
            self.options["num_thread"] = threads
        self.timeout_s = timeout_s
        self.breaker_threshold = breaker_threshold
        self.breaker_cooldown_s = breaker_cooldown_s
        self._consecutive_failures = 0
        self._opened_at: float | None = None
        self.stop = lambda: False            # asked every two seconds while the model writes: was the run cancelled?

    def _read(self, lines, piece) -> str:
        """The answer, piece by piece. `timeout_s` is how long the model may stay silent, not how long
        it may take: a slow computer that is still writing used to be cut off at 90% of its answer.
        Three times that is the most a whole answer gets."""
        out, began, looked = [], time.monotonic(), time.monotonic()
        for line in lines:
            now = time.monotonic()
            if now - looked >= 2:
                looked = now
                if self.stop():
                    raise Cancelled("cancelled while the model was writing")
                if now - began > 3 * self.timeout_s:
                    raise TimeoutError(f"no complete answer in {3 * self.timeout_s} s")
            out.append(piece(line))
        return "".join(out)

    @property
    def resting(self) -> bool:
        """The breaker is open: what nobody is waiting for should stay in the queue until it closes."""
        return self._opened_at is not None and time.monotonic() - self._opened_at < self.breaker_cooldown_s

    def _breaker_is_open(self) -> bool:
        if self._opened_at is None:
            return False
        if time.monotonic() - self._opened_at >= self.breaker_cooldown_s:
            # Half-open: let exactly one call through to test the water. It either closes
            # the breaker or re-opens it, so a dead Ollama costs one timeout per cooldown
            # rather than one per investigation.
            self._opened_at = None
            log.info("llm circuit breaker half-open; trying one call")
            return False
        return True

    def _record_success(self) -> None:
        if self._consecutive_failures:
            log.info("llm reachable again; circuit breaker reset")
        self._consecutive_failures = 0
        self._opened_at = None

    def _record_failure(self) -> None:
        self._consecutive_failures += 1
        if self._consecutive_failures >= self.breaker_threshold and self._opened_at is None:
            self._opened_at = time.monotonic()
            log.warning(
                "llm unreachable %d times in a row; circuit breaker open for %ds - "
                "investigations will abstain immediately instead of waiting %ds each",
                self._consecutive_failures, self.breaker_cooldown_s, self.timeout_s,
            )

    def complete(self, system: str, user: str, schema: dict | None = None) -> str:
        if self._breaker_is_open():
            raise LLMUnavailable(
                f"circuit breaker open after {self._consecutive_failures} consecutive "
                f"failures; not calling {self.url}"
            )
        payload = {
            "model": self.name,
            "stream": True,
            # Hand Ollama the actual JSON Schema rather than the string "json".
            # "json" only asks for *some* JSON; the schema constrains generation to the
            # shape we are about to validate, which is what makes one repair attempt
            # enough instead of a retry loop.
            # Per-case schema when given (orchestrator/schemas.py: evidence-first order,
            # citations limited to this case's evidence ids); otherwise the base model's.
            "format": schema or SynthesisOutput.model_json_schema(),
            "options": self.options,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        try:
            with httpx.Client(timeout=self.timeout_s) as c, c.stream("POST", f"{self.url}/api/chat", json=payload) as r:
                if r.is_error:
                    r.read()
                r.raise_for_status()
                content = self._read(r.iter_lines(), _ollama_piece)
        except Cancelled:
            raise
        except Exception as e:  # noqa: BLE001 - surfaced to the caller as a typed failure
            self._record_failure()
            raise LLMUnavailable(f"{type(e).__name__}: {e}") from e
        self._record_success()
        return content


class OpenAICompatClient(OllamaClient):
    """Any OpenAI-compatible local server: llama.cpp's `llama-server` / llama-cpp-python,
    vLLM, LM Studio. Same breaker and timeout behaviour as OllamaClient (it inherits them).

    Why a second client: Ollama is one way to serve a model inside the gap, not the only
    one. A site with a GPU server typically runs vLLM; a Mac or a small box runs llama.cpp
    with Metal/CUDA directly. All of them speak `/v1/chat/completions` and accept a JSON
    schema to constrain generation, so the synthesis contract is unchanged.
    """

    def __init__(self, *a, schema_format: str = "json_schema", **kw) -> None:
        super().__init__(*a, **kw)
        self.schema_format = schema_format

    def _response_format(self, schema: dict) -> dict:
        """Servers disagree on how a JSON schema is passed. OpenAI's form ("json_schema") is
        what vLLM, LM Studio and llama.cpp's llama-server take; llama-cpp-python's server
        only reads {"type": "json_object", "schema": ...} and would otherwise generate
        UNCONSTRAINED. Chosen per site with ORCH_LLM_SCHEMA_FORMAT."""
        if self.schema_format == "json_object":
            return {"type": "json_object", "schema": schema}
        return {"type": "json_schema", "json_schema": {"name": "synthesis", "strict": True, "schema": schema}}

    def complete(self, system: str, user: str, schema: dict | None = None) -> str:
        if self._breaker_is_open():
            raise LLMUnavailable(
                f"circuit breaker open after {self._consecutive_failures} consecutive "
                f"failures; not calling {self.url}"
            )
        payload = {
            "model": self.name,
            "temperature": 0,
            "seed": 0,
            "stream": True,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
            "response_format": self._response_format(schema or SynthesisOutput.model_json_schema()),
        }
        try:
            with httpx.Client(timeout=self.timeout_s) as c, c.stream("POST", f"{self.url}/v1/chat/completions", json=payload) as r:
                if r.is_error:
                    r.read()
                r.raise_for_status()
                content = self._read(r.iter_lines(), _openai_piece)
        except Cancelled:
            raise
        except Exception as e:  # noqa: BLE001
            self._record_failure()
            raise LLMUnavailable(f"{type(e).__name__}: {e}") from e
        self._record_success()
        return content


def client_for(settings, model: str | None = None) -> "OllamaClient":
    """The real model client for the configured provider (ollama | openai)."""
    if settings.llm_provider == "openai":
        return OpenAICompatClient(settings.ollama_url, model or settings.ollama_model, settings.llm_timeout_s,
                                  schema_format=getattr(settings, "llm_schema_format", "json_schema"))
    return OllamaClient(settings.ollama_url, model or settings.ollama_model, settings.llm_timeout_s,
                        threads=getattr(settings, "llm_threads", 0))


class FakeLLM:
    """Deterministic stand-in. Derives a defensible verdict from the prompt text alone.

    Not a mock that returns a fixed blob: it reads the severity/KEV signals the real
    prompt carries, so graph tests exercise genuinely different branches (escalate vs
    monitor) without a model.
    """

    name = "fake-llm"

    def __init__(self, force_invalid: bool = False) -> None:
        # Lets a test drive the malformed-output path, which is the one that must
        # degrade to an abstention rather than crash or invent a verdict.
        self.force_invalid = force_invalid
        self.calls = 0

    def complete(self, system: str, user: str, schema: dict | None = None) -> str:
        self.calls += 1
        if self.force_invalid:
            return "I think this looks quite bad, honestly."   # not JSON at all
        hot = ("KEV" in user) or ("CRITICAL" in user.upper())
        # Match a real citation id at the start of an evidence line. Each branch owns a
        # prefix (F/X/A/T/I/C/H), so this must accept any letter — an earlier version
        # hard-coded `E` and cited an id that did not exist, which the validator correctly
        # rejected. Anchored and colon-terminated so it cannot match the "EVIDENCE:"
        # header, which is the other way this has already gone wrong.
        cites = re.findall(r"^([A-Z]\d+):", user, flags=re.MULTILINE)
        cid = cites[0] if cites else "F1"
        return json.dumps({
            "recommended_severity": (Severity.HIGH if hot else Severity.LOW).value,
            "recommended_disposition": (Disposition.ESCALATE if hot else Disposition.MONITOR).value,
            "summary": "Escalate: known-exploited and reachable." if hot
                       else "Monitor: no exploitation signal.",
            "rationale_claims": [{"text": "Derived from the supplied evidence.",
                                  "citation_ids": [cid]}],
            "recommended_next_steps": ["Patch the affected package."] if hot else [],
            "missing_evidence": [],
        })


def build(settings) -> LLM:
    if settings.fake_llm:
        log.info("using FakeLLM (ORCH_FAKE_LLM=true)")
        return FakeLLM()
    return client_for(settings)


REPAIR = (
    "Your previous reply was not valid against the required schema ({err}). "
    "Reply again with ONLY the JSON object, no prose, no code fence."
)


def synthesize(llm: LLM, system: str, user: str,
               schema: dict | None = None) -> tuple[SynthesisOutput | None, str | None]:
    """Call the model and validate. Returns (output, error). One repair attempt.

    Never raises on a bad answer — a malformed reply is a normal operating condition for
    a 3B model, and the caller turns `None` into an abstained report.
    """
    try:
        # Only pass a schema when there is one: clients written against the original
        # two-argument interface keep working, and verdict-first sends what it always did.
        raw = llm.complete(system, user, schema) if schema is not None else llm.complete(system, user)
    except LLMUnavailable as e:
        return None, f"model unavailable: {e}"

    try:
        return SynthesisOutput.model_validate_json(raw), None
    except ValidationError as first:
        log.warning("synthesis output invalid; one repair attempt")
        try:
            fixed = user + "\n\n" + REPAIR.format(err=str(first)[:200])
            raw2 = llm.complete(system, fixed, schema) if schema is not None else llm.complete(system, fixed)
            return SynthesisOutput.model_validate_json(raw2), None
        except LLMUnavailable as e:
            return None, f"model unavailable during repair: {e}"
        except ValidationError as second:
            return None, f"invalid output after repair: {str(second)[:300]}"
