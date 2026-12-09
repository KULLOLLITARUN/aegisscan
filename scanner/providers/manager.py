"""
ProviderManager — single entry point for all LLM completions (V5).

Manages the provider chain (Groq by default; any LLMProvider can be injected),
rate limiting, exponential backoff with jitter, and aggregate telemetry tracking.
"""
from __future__ import annotations

import inspect
import logging
import os
import threading
import time
from typing import Sequence

from scanner.providers.base import LLMProvider, LLMResponse
from scanner.providers.groq_provider import DEFAULT_MODEL, GroqProvider
from scanner.providers.rate_limiter import RateLimiter, execute_with_backoff

log = logging.getLogger(__name__)


def _accepts_response_format(provider: LLMProvider) -> bool:
    try:
        return "response_format" in inspect.signature(provider.complete).parameters
    except (TypeError, ValueError):
        return False


class ProviderManager:
    """
    Manages LLM provider instances, multi-provider fallback chain,
    rate limiting, backoff retries, and usage metrics collection.
    """

    def __init__(self, providers: Sequence[LLMProvider] | None = None) -> None:
        if providers is not None:
            self._providers = list(providers)
        else:
            self._providers = [GroqProvider()]

        llm_rpm = int(os.environ.get("AEGISSCAN_LLM_RPM", "10"))
        self._rate_limiter = RateLimiter(requests_per_minute=llm_rpm, initial_tokens=1)

        # Telemetry metrics (guarded by _lock: the auditor calls complete() from worker threads)
        self._lock = threading.Lock()
        self.requests_count: int = 0
        self.total_input_tokens: int = 0
        self.total_output_tokens: int = 0
        self.total_latency_seconds: float = 0.0
        self._manager_rate_limit_hits: int = 0
        self.fallback_triggered: bool = False

    @property
    def available_providers(self) -> list[LLMProvider]:
        """List of providers currently available and configured."""
        return [p for p in self._providers if p.is_available]

    @property
    def is_available(self) -> bool:
        """True if at least one provider is available."""
        return len(self.available_providers) > 0

    @property
    def active_provider(self) -> str:
        """Name of the primary available provider."""
        avail = self.available_providers
        return avail[0].name if avail else "none"

    @property
    def default_model(self) -> str:
        avail = self.available_providers
        if avail:
            return getattr(avail[0], "default_model", None) or DEFAULT_MODEL
        return DEFAULT_MODEL

    @property
    def rate_limit_hits(self) -> int:
        """429s seen. Providers that fail over between models internally (Groq) absorb the 429
        before it can reach the backoff wrapper, so they report their own count."""
        with self._lock:
            own = self._manager_rate_limit_hits
        return own + sum(getattr(p, "rate_limit_hits", 0) for p in self._providers)

    def _increment_rate_limit_hits(self) -> None:
        with self._lock:
            self._manager_rate_limit_hits += 1

    def complete(
        self,
        messages: list[dict],
        model: str | None = None,
        max_tokens: int = 2048,
        temperature: float = 0.0,
        response_format: dict | None = None,
    ) -> LLMResponse:
        """
        Send chat completion request using the fallback chain with backoff and rate limiting.

        *response_format* (a JSON schema or JSON object mode) is passed only to providers whose ``complete``
        accepts it; others get the request without it, so the caller must still parse defensively.
        """
        avail = self.available_providers
        if not avail:
            log.debug("ProviderManager: no provider available")
            return LLMResponse(content="", model=model or self.default_model, provider="none")

        resolved_model = model or self.default_model

        for idx, provider in enumerate(avail):
            if idx > 0:
                with self._lock:
                    self.fallback_triggered = True
                log.info("ProviderManager: failing over to provider %s", provider.name)

            self._rate_limiter.acquire()
            t0 = time.monotonic()

            try:
                def _do_call(provider=provider) -> LLMResponse:
                    return provider.complete(
                        messages=messages,
                        # An explicit model applies to every provider; otherwise each
                        # provider uses its own default (a model id from one provider is
                        # meaningless to another during failover).
                        model=model or getattr(provider, "default_model", None) or resolved_model,
                        max_tokens=max_tokens,
                        temperature=temperature,
                        **({"response_format": response_format}
                           if response_format is not None and _accepts_response_format(provider) else {}),
                    )

                response = execute_with_backoff(
                    _do_call,
                    max_retries=2,
                    on_rate_limit=self._increment_rate_limit_hits,
                )

                duration = time.monotonic() - t0
                with self._lock:
                    self.requests_count += 1
                    self.total_latency_seconds += duration
                    self.total_input_tokens += response.input_tokens
                    self.total_output_tokens += response.output_tokens

                if response.content:
                    return response

                log.warning("Provider %s returned empty response, trying fallback...", provider.name)

            except Exception as exc:
                duration = time.monotonic() - t0
                with self._lock:
                    self.total_latency_seconds += duration
                log.warning("Provider %s failed with error: %s", provider.name, exc)

        return LLMResponse(content="", model=resolved_model, provider="none")
