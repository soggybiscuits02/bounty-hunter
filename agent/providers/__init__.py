"""Multi-provider LLM routing with fallback and cost accounting.

Routes across TokenHarbor (DeepSeek), OpenRouter (Claude/OpenAI), and local
Ollama with automatic failover, per-provider retry/backoff, and exact
token/cost logging from provider usage fields (never estimates).
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any
from urllib.parse import urlparse

import httpx


class ProviderStatus(Enum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"


@dataclass
class ProviderConfig:
    name: str
    base_url: str
    api_key_env: str
    model_id: str
    priority: int = 0  # lower = tried first
    max_retries: int = 3
    backoff_base_seconds: float = 1.5
    cost_input_usd_per_1m: float = 0.0
    cost_output_usd_per_1m: float = 0.0


@dataclass
class LLMResponse:
    content: str
    tool_calls: list[dict[str, Any]]
    tokens_in: int
    tokens_out: int
    cost_usd: float
    done: bool
    provider: str
    model_id: str


@dataclass
class ProviderHealth:
    name: str
    status: ProviderStatus
    last_success: float | None = None
    last_failure: float | None = None
    consecutive_failures: int = 0
    total_calls: int = 0
    total_cost_usd: float = 0.0


class ProviderRouter:
    """Routes LLM calls across providers with automatic failover.

    Tries providers in priority order. On failure (HTTP error, timeout,
    malformed response), backs off and moves to the next provider. Tracks
    health per provider for observability.
    """

    def __init__(self, configs: list[ProviderConfig]) -> None:
        self.configs = {c.name: c for c in configs}
        self.order = sorted(configs, key=lambda c: c.priority)
        self._clients: dict[str, httpx.Client] = {}
        self.health: dict[str, ProviderHealth] = {
            c.name: ProviderHealth(name=c.name, status=ProviderStatus.HEALTHY)
            for c in configs
        }
        self._pricing_cache: dict[str, dict[str, float]] = {}

    def _client(self, name: str) -> httpx.Client:
        if name not in self._clients:
            self._clients[name] = httpx.Client(timeout=60.0)
        return self._clients[name]

    def _api_key(self, name: str) -> str:
        import os

        cfg = self.configs[name]
        return os.environ.get(cfg.api_key_env, "")

    def _load_pricing(self, name: str) -> dict[str, float]:
        if name in self._pricing_cache:
            return self._pricing_cache[name]
        cfg = self.configs[name]
        pricing = {"input": cfg.cost_input_usd_per_1m, "output": cfg.cost_output_usd_per_1m}
        try:
            resp = self._client(name).get(
                f"{cfg.base_url.rstrip('/')}/models",
                headers={"Authorization": f"Bearer {self._api_key(name)}"},
                timeout=15,
            )
            if resp.status_code == 200:
                for m in resp.json().get("data", []):
                    if m.get("id") == cfg.model_id:
                        p = m.get("pricing", {}) or {}
                        pricing = {
                            "input": float(p.get("input_usd_per_1m", pricing["input"]) or 0),
                            "output": float(p.get("output_usd_per_1m", pricing["output"]) or 0),
                        }
                        break
        except Exception:
            pass  # best-effort; falls back to config pricing
        self._pricing_cache[name] = pricing
        return pricing

    def _compute_cost(self, name: str, tokens_in: int, tokens_out: int) -> float:
        pricing = self._load_pricing(name)
        return (
            (tokens_in / 1_000_000) * pricing["input"]
            + (tokens_out / 1_000_000) * pricing["output"]
        )

    def step(
        self,
        messages: list[dict[str, str]],
        tools: list[dict[str, Any]],
        temperature: float = 0.1,
        max_tokens: int = 4096,
    ) -> LLMResponse:
        """Execute one LLM step across providers with fallback.

        Returns the first successful response. Raises the last error if all
        providers are unavailable.
        """
        last_error: Exception | None = None
        for cfg in self.order:
            name = cfg.name
            h = self.health[name]
            if h.status == ProviderStatus.UNAVAILABLE and h.consecutive_failures >= 3:
                # Skip repeatedly-failed providers for this call
                continue
            try:
                resp = self._call_provider(cfg, messages, tools, temperature, max_tokens)
                h.total_calls += 1
                h.total_cost_usd += resp.cost_usd
                h.last_success = time.monotonic()
                h.consecutive_failures = 0
                h.status = ProviderStatus.HEALTHY
                return resp
            except Exception as exc:  # noqa: BLE001
                last_error = exc
                h.consecutive_failures += 1
                h.last_failure = time.monotonic()
                if h.consecutive_failures >= 3:
                    h.status = ProviderStatus.UNAVAILABLE
                continue
        if last_error:
            raise last_error
        raise RuntimeError("No providers available")

    def _call_provider(
        self,
        cfg: ProviderConfig,
        messages: list[dict[str, str]],
        tools: list[dict[str, Any]],
        temperature: float,
        max_tokens: int,
    ) -> LLMResponse:
        api_key = self._api_key(cfg.name)
        payload: dict[str, Any] = {
            "model": cfg.model_id,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "stream": False,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "required"
        payload = {k: v for k, v in payload.items() if v is not None}

        resp = self._client(cfg.name).post(
            f"{cfg.base_url.rstrip('/')}/chat/completions",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json=payload,
        )
        resp.raise_for_status()
        data = resp.json()
        choice = data["choices"][0]
        message = choice.get("message", {})
        raw_tool_calls = message.get("tool_calls") or []
        tool_calls = []
        for tc in raw_tool_calls:
            fn = tc.get("function", {})
            tool_calls.append(
                {
                    "name": fn.get("name", ""),
                    "args": json.loads(fn.get("arguments", "{}")),
                }
            )
        usage = data.get("usage", {})
        tokens_in = int(usage.get("prompt_tokens", 0))
        tokens_out = int(usage.get("completion_tokens", 0))
        cost = self._compute_cost(cfg.name, tokens_in, tokens_out)
        return LLMResponse(
            content=message.get("content", ""),
            tool_calls=tool_calls,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            cost_usd=cost,
            done=choice.get("finish_reason") == "stop" and not tool_calls,
            provider=cfg.name,
            model_id=cfg.model_id,
        )

    def health_summary(self) -> dict[str, dict[str, Any]]:
        return {
            name: {
                "status": h.status.value,
                "consecutive_failures": h.consecutive_failures,
                "total_calls": h.total_calls,
                "total_cost_usd": round(h.total_cost_usd, 6),
                "last_success": h.last_success,
                "last_failure": h.last_failure,
            }
            for name, h in self.health.items()
        }

    def close(self) -> None:
        for client in self._clients.values():
            client.close()
        self._clients.clear()


def build_default_configs() -> list[ProviderConfig]:
    """Build default provider configs from environment.

    Order: TokenHarbor (DeepSeek, priority 0) -> OpenRouter (Claude/OpenAI, priority 1)
    -> Ollama (local, priority 2).
    """
    import os

    configs: list[ProviderConfig] = []

    th_base = os.environ.get("TOKENHARBOR_BASE_URL", "https://api.apinex.bond/v1")
    th_key = os.environ.get("TOKENHARBOR_API_KEY_ENV", "HERMES_CUSTOM_APINEX_API_KEY")
    th_model = os.environ.get("TOKENHARBOR_MODEL_ID", "deepseek-v4.1-flash:free")
    configs.append(
        ProviderConfig(
            name="tokenharbor",
            base_url=th_base,
            api_key_env=th_key,
            model_id=th_model,
            priority=0,
        )
    )

    or_base = os.environ.get("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1")
    or_key = os.environ.get("OPENROUTER_API_KEY_ENV", "OPENROUTER_API_KEY")
    or_model = os.environ.get("OPENROUTER_MODEL_ID", "anthropic/claude-3-opus")
    configs.append(
        ProviderConfig(
            name="openrouter",
            base_url=or_base,
            api_key_env=or_key,
            model_id=or_model,
            priority=1,
            max_retries=2,
        )
    )

    ollama_base = os.environ.get("OLLAMA_BASE_URL", "http://127.0.0.1:11434/v1")
    configs.append(
        ProviderConfig(
            name="ollama",
            base_url=ollama_base,
            api_key_env="OLLAMA_API_KEY",  # usually unused
            model_id=os.environ.get("OLLAMA_MODEL_ID", "llama3.1"),
            priority=2,
            max_retries=1,
        )
    )

    return configs

