"""Per-provider concurrency limit for LLM calls (PLAN.md 7.4, D4c).

Until sub-agents existed, one chat session meant one in-flight LLM call and the global HTTP rate
limit was enough. An orchestrator plus three sub-agents can hold four streams open at once, all on
the same vendor key, so each provider gets its own semaphore here. The slot is held for the whole
streamed round, which is what the vendor actually counts as concurrent.

Keyed by provider name (custom providers included), not by model: the limit a vendor enforces is
per key, and a key is per provider. Semaphores are also kept per event loop, so a test that runs
its own loop never awaits one bound to a loop that has closed.
"""
import asyncio
import weakref
from contextlib import asynccontextmanager

from ..config import settings

# A subscription's burst limit is tighter than the API's; the OAuth refresh itself is already
# concurrency-safe (anthropic_oauth.py), this is about the vendor answering 429.
_PER_PROVIDER = {"claude-oauth": 1}

_BY_LOOP: "weakref.WeakKeyDictionary" = weakref.WeakKeyDictionary()


def limit_for(provider: str) -> int:
    return max(1, _PER_PROVIDER.get(provider, settings.llm_provider_concurrency))


def _semaphore(provider: str) -> asyncio.Semaphore:
    per_loop = _BY_LOOP.setdefault(asyncio.get_running_loop(), {})
    limit = limit_for(provider)
    sem, made_for = per_loop.get(provider, (None, None))
    if sem is None or made_for != limit:   # the setting changed (config reload, a test)
        sem = asyncio.Semaphore(limit)
        per_loop[provider] = (sem, limit)
    return sem


@asynccontextmanager
async def slot(provider: str):
    """Hold one of this provider's concurrency slots for the duration of one LLM round."""
    async with _semaphore((provider or "").strip().lower()):
        yield
