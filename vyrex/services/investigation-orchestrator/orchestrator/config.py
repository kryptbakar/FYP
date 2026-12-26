"""Orchestrator configuration.

Same env-var conventions as the other services (see services/enrichment/main.py and
ml/run.py): POSTGRES_* with PORT_INTERNAL for the in-container port. Nothing here has a
production-unsafe default that fails silently — the DSN falls back to the compose values,
and the LLM is optional (the graph degrades to an abstained report without it).
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field

# Bumped when the graph's SHAPE changes (nodes added/removed/rewired), so a stored
# investigation can always be read back against the topology that produced it.
GRAPH_VERSION = "0.1.0"
PROMPT_VERSION = "0.2.0"   # 0.2.0: evidence-first synthesis schema by default


def _env(k: str, d: str = "") -> str:
    return os.getenv(k, d)


def _int(k: str, d: int) -> int:
    try:
        return int(os.getenv(k, str(d)))
    except ValueError:
        return d


@dataclass(frozen=True)
class Settings:
    postgres_dsn: str = field(default_factory=lambda: (
        f"host={_env('POSTGRES_HOST', 'postgres')} "
        f"port={_env('POSTGRES_PORT_INTERNAL', '5432')} "
        f"dbname={_env('POSTGRES_DB', 'soc_central')} "
        f"user={_env('POSTGRES_USER', 'soc')} "
        f"password={_env('POSTGRES_PASSWORD', 'soc')}"
    ))
    ollama_url: str = field(default_factory=lambda: _env("OLLAMA_URL", "http://ollama:11434"))
    # "ollama" (/api/chat) or "openai" (/v1/chat/completions: llama.cpp server, vLLM,
    # LM Studio). With "openai", OLLAMA_URL is that server's base URL.
    llm_provider: str = field(default_factory=lambda: _env("ORCH_LLM_PROVIDER", "ollama").lower())
    # How that server takes a JSON schema: "json_schema" (OpenAI form: vLLM, LM Studio,
    # llama-server) or "json_object" (llama-cpp-python's server).
    llm_schema_format: str = field(default_factory=lambda: _env("ORCH_LLM_SCHEMA_FORMAT", "json_schema"))
    ollama_model: str = field(default_factory=lambda: _env("OLLAMA_MODEL", "llama3.2:3b"))

    # CPU threads of the model; 0 leaves it to the model server. Ollama takes every core it can see, and
    # on a machine with slow and fast cores that is worse than half of them (Apple M3 in Docker,
    # 2026-12-27: 4 threads write 24 tokens a second, 8 write 11 and nothing else gets a turn). Every
    # caller must ask for the same number: Ollama loads the model again when it changes.
    llm_threads: int = field(default_factory=lambda: _int("LLM_THREADS", 4))
    # Generous, because CPU-only inference on this hardware measured 98s for three
    # findings — and the whole point of the async job API is that nothing is waiting
    # on a socket for this.
    llm_timeout_s: int = field(default_factory=lambda: _int("ORCH_LLM_TIMEOUT_S", 240))
    # A node that hangs must not hold the single worker forever.
    node_timeout_s: int = field(default_factory=lambda: _int("ORCH_NODE_TIMEOUT_S", 300))
    poll_interval_s: int = field(default_factory=lambda: _int("ORCH_POLL_INTERVAL_S", 5))
    # Serial by default: 5.8 GiB of RAM for the whole Docker VM, and two concurrent
    # 3B-model generations is how the box starts swapping.
    concurrency: int = field(default_factory=lambda: _int("ORCH_CONCURRENCY", 1))
    # After this many delivery attempts an outbox row is parked as 'failed' rather than
    # retried forever — the repo has no dead-letter path anywhere else, and a poison
    # message that never stops retrying is worse than one that stops loudly.
    max_attempts: int = field(default_factory=lambda: _int("ORCH_MAX_ATTEMPTS", 3))
    # Set true in CI: swaps the Ollama client for a deterministic stub so the graph is
    # testable without a model.
    fake_llm: bool = field(default_factory=lambda: _env("ORCH_FAKE_LLM", "false").lower() == "true")
    # Synthesis schema (orchestrator/schemas.py), chosen by the benchmark (2026-12-15,
    # docs/AGENT-ORCHESTRATION.md): "evidence-first" took two 3B models from 0/12 to 12/12
    # cited cases with no verdict changed. "evidence-first+rubric" also stops abstention but
    # its verdicts are unmeasured until the labelling study, so it is opt-in.
    synth_schema: str = field(default_factory=lambda: _env("ORCH_SYNTH_SCHEMA", "evidence-first"))
    # Rubric floor (graph.guard_rubric). Measured 2026-12-17 on the 67-case corpus: with the
    # rubric in the prompt, llama3.2:3b escalated 7 and qwen2.5:3b 3 of the 31 cases the rules
    # escalate. A rules ESCALATE is therefore never published as less. On by default.
    # Datamarking of evidence values (graph.DATAMARK). Off until measured; see
    # docs/AGENT-ORCHESTRATION.md section 7 (injection resistance).
    datamark: bool = field(default_factory=lambda: _env("ORCH_DATAMARK", "false").lower() == "true")
    # A model DISMISS stands only when an analyst decision is recorded (graph.guard_rubric).
    dismiss_needs_record: bool = field(default_factory=lambda: _env("ORCH_DISMISS_NEEDS_RECORD", "true").lower() != "false")
    rubric_floor: bool = field(default_factory=lambda: _env("ORCH_RUBRIC_FLOOR", "true").lower() != "false")
    # FR-INV-05: re-execute each claim's check; remove claims whose check is false.
    proof_claims: bool = field(default_factory=lambda: _env("ORCH_PROOF_CLAIMS", "true").lower() != "false")

    graph_version: str = GRAPH_VERSION
    prompt_version: str = PROMPT_VERSION


settings = Settings()
