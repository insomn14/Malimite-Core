"""Minimal streaming tool-calling clients: Anthropic, OpenAI-compatible (openai/deepseek/ollama/glm),
and Bedrock (Anthropic models hosted on AWS Bedrock, SigV4-signed, AWS event-stream framing).

Neutral message format = Anthropic block lists:
  {"role": "user"|"assistant", "content": [text | image | tool_use | tool_result blocks]}
  image block: {"type":"image","source":{"type":"base64","media_type":"image/png","data":"<b64>"}}
chat_step() yields events: {"type":"text","text"} | {"type":"tool_use","id","name","input"}
                           | {"type":"stop","reason"}
"""
import asyncio
import base64
import json
import logging
import random
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any, AsyncIterator, Optional

import httpx

from .. import scanner
from ..config import settings
from . import anthropic_oauth, aws_eventstream, aws_sigv4, llm_config

_log = logging.getLogger("malimite")

PROVIDERS = ("claude", "claude-oauth", "openai", "deepseek", "ollama", "bedrock", "glm")
_DEFAULT_MODEL = {"claude": "claude-sonnet-5", "claude-oauth": "claude-sonnet-5",
                  "openai": "gpt-4o-mini", "deepseek": "deepseek-flash", "ollama": "llama3.1",
                  "bedrock": "anthropic.claude-sonnet-5-20260101-v1:0", "glm": "glm-4.6"}
_KEY_ENV = {"claude": "ANTHROPIC_API_KEY", "openai": "OPENAI_API_KEY", "deepseek": "DEEPSEEK_API_KEY",
           "glm": "GLM_API_KEY"}
# Providers whose chat/completions transport format accepts an image content block at all. This is
# a provider (wire-format) capability, not a per-model one — DeepSeek's chat models and most
# Ollama-pulled models (anything that isn't llava/bakllava/moondream/etc.) will still reject or
# silently ignore an image even though the provider is listed here; there is no reliable way to
# query "does this exact model support vision" without a provider-specific models API call, so a
# non-vision model's own error response is left to surface instead of guessing per-model.
VISION_CAPABLE_PROVIDERS = frozenset({"claude", "claude-oauth", "openai", "ollama", "bedrock", "glm"})

# Per-provider capability metadata (PLAN.md 7.4). `tool_use` is what an agent needs to exist at all:
#   yes          - tool calling is documented and exercised by this code base
#   experimental - the provider accepts a tools payload but the behavior is unverified here (ollama
#                  depends on the pulled model, glm is untested, and a custom endpoint is whatever
#                  the user pointed it at) — the agent editor warns, the call is still allowed
#   none         - tool calling is not available; an agent may not run on it
# Vision is the wire-format capability already tracked by VISION_CAPABLE_PROVIDERS, surfaced here too
# so one GET /config/providers answers both questions.
_TOOL_USE = {"claude": "yes", "claude-oauth": "yes", "openai": "yes", "deepseek": "yes",
             "bedrock": "yes", "ollama": "experimental", "glm": "experimental"}
# Providers that keep the conversation on this machine (agents.data_policy = local_only): ollama, and
# a custom endpoint whose base_url is a loopback host.
# OpenAI-compatible servers only report token usage on a stream when asked, and only these two
# built-ins are known to accept the flag; everything else (custom endpoints, glm) is left alone and
# simply reports no usage.
_USAGE_IN_STREAM = ("openai", "deepseek")

_LOOPBACK = ("localhost", "127.0.0.1", "::1")


def caps(provider: str) -> dict:
    """Capability metadata for one provider id, built-in or custom."""
    p = (provider or "").strip().lower()
    if p in PROVIDERS:
        return {"tool_use": _TOOL_USE.get(p, "experimental"), "vision": p in VISION_CAPABLE_PROVIDERS,
                "local": p == "ollama", "custom": False}
    c = llm_config.get_custom(p)
    if c is None:
        return {"tool_use": "none", "vision": False, "local": False, "custom": False}
    host = urllib.parse.urlsplit(c.get("base_url", "")).hostname or ""
    return {"tool_use": "experimental", "vision": True, "local": host in _LOOPBACK, "custom": True}
TRUNCATED = frozenset({"length", "max_tokens"})  # stop reasons meaning "cut off by the output limit" (openai-compat / anthropic)

# Transient HTTP statuses worth retrying — same set pi-ai's provider-retry layer uses
# (utils/provider-retry.js: 408/409/429/5xx) and that dsh-llm-retry documents as its
# normal-mode default (RATE_LIMIT/SERVER/TIMEOUT/TRANSPORT, 5 retries). 529 is
# Anthropic's "overloaded" status, not in the generic set but worth the same treatment.
RETRYABLE_STATUS = frozenset({408, 409, 429, 500, 502, 503, 504, 524, 529})
RETRYABLE_STATUS_MAX_RETRIES = 5

# Bounds for the exponential-backoff fallback when the provider gives no explicit
# delay — mirrors pi-ai's getRetryDelayMs(): min(0.5 * 2**attempt, 8) seconds, with
# up to 25% jitter shaved off (never added, so a retry never waits *longer* than the
# unjittered cap).
_BACKOFF_BASE_S = 0.5
_BACKOFF_CAP_S = 8.0
_BACKOFF_JITTER_RATIO = 0.25


def _retry_delay_seconds(headers: httpx.Headers, attempt: int) -> float:
    """How long to wait before the next retry, honoring the provider's own guidance.

    Checks `retry-after-ms` then `retry-after` (seconds, or an HTTP-date per RFC 9110)
    before falling back to exponential backoff — the same precedence
    utils/provider-retry.js's getRetryDelayMs() uses, because Anthropic's OAuth-subscription
    rate limiter (observed: short, request-count-based bursts distinct from the
    5h/7d quota reported in anthropic-ratelimit-unified-* headers) is the one most
    likely to actually send one of these.
    """
    retry_after_ms = headers.get("retry-after-ms")
    if retry_after_ms:
        try:
            return max(0.0, float(retry_after_ms) / 1000)
        except ValueError:
            pass
    retry_after = headers.get("retry-after")
    if retry_after:
        try:
            return max(0.0, float(retry_after))
        except ValueError:
            try:
                from email.utils import parsedate_to_datetime
                target = parsedate_to_datetime(retry_after)
                return max(0.0, target.timestamp() - time.time())
            except (TypeError, ValueError):
                pass
    base = min(_BACKOFF_BASE_S * 2 ** attempt, _BACKOFF_CAP_S)
    return base * (1 - random.random() * _BACKOFF_JITTER_RATIO)


class LlmError(Exception):
    """Message is safe to show to the user (never contains keys)."""


@dataclass
class LlmCfg:
    provider: str
    model: str
    api_key: str
    base_url: str
    # Bedrock-only: SigV4 needs the raw credential pair + region, not a bearer token.
    aws_access_key_id: str = ""
    aws_secret_access_key: str = ""
    aws_region: str = ""
    # Custom (Config tab "Custom Model API") providers only: "openai" or "anthropic" wire format.
    # base_url is then the full prefix the user entered (version path included).
    protocol: str = ""
    headers: Optional[dict] = None   # custom providers: extra request headers, {session} already expanded
    options: Optional[dict] = None   # ollama only: effective request parameters (llm_config.ollama_options())


def _resolve_custom(pid: str, model: str, session: str) -> LlmCfg:
    c = llm_config.get_custom(pid)
    if not c:
        raise LlmError(f"Custom provider '{pid}' is not configured on the server.")
    m = model or (c.get("models") or [""])[0]
    if not m:
        raise LlmError(f"Custom provider '{pid}' has no model; add one in the Config tab or pick it in the Assistant.")
    headers = {k: v.replace("{session}", session or "malimite") for k, v in llm_config.custom_headers(c).items()}
    return LlmCfg(pid, m, c.get("api_key", ""), c["base_url"].rstrip("/"),
                  protocol=c.get("protocol", "openai"), headers=headers)


def resolve_llm(scan_provider: str, scan_model: str,
                provider: Optional[str] = None, model: Optional[str] = None, session: str = "") -> LlmCfg:
    """Scan's provider/model unless overridden; key only from server settings (never meta.json)."""
    def known(x: str) -> bool:
        return x in PROVIDERS or llm_config.get_custom(x) is not None
    cfg_default = llm_config.load()   # Config tab "Set as default": used when neither the request nor the scan names a provider
    default_p, default_m = cfg_default["default_provider"], cfg_default["default_model"]
    p = (provider or "").strip().lower() or (scan_provider if known(scan_provider) else "") \
        or (default_p if known(default_p) else "") \
        or (settings.llm_provider if known(settings.llm_provider) else "")
    if not known(p):
        raise LlmError("No LLM provider configured for this scan; choose one in the Assistant tab.")
    # a model saved for another provider is meaningless: inherit only when the provider matches
    m = (model or "").strip()
    if not m and p == scan_provider:
        m = scan_model
    if not m and p == default_p:
        m = default_m
    if not m and p == settings.llm_provider:
        m = settings.llm_model
    if p not in PROVIDERS:
        return _resolve_custom(p, m, session)
    m = m or _DEFAULT_MODEL[p]
    env = scanner.llm_env(p)
    # claude-oauth's "key" is a short-lived access token resolved per-request in
    # chat_step() (it can expire mid-session and needs an async refresh this sync
    # function can't do) — api_key stays empty here and is filled in just before
    # the HTTP call instead. ollama needs no key either; every other provider does.
    if p == "bedrock":
        if not env.get("AWS_ACCESS_KEY_ID") or not env.get("AWS_SECRET_ACCESS_KEY"):
            raise LlmError(
                "AWS Bedrock is not configured on the server. Add an access key/secret in the "
                "Config tab.")
        return LlmCfg(p, m, "", "", env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                     env.get("AWS_REGION", "us-east-1"))
    if p not in ("ollama", "claude-oauth"):
        key = env.get(_KEY_ENV.get(p, ""), "")
        if not key:
            raise LlmError(f"{_KEY_ENV[p]} is not configured on the server.")
    elif p == "claude-oauth" and not anthropic_oauth.is_configured():
        raise LlmError(
            "No Anthropic OAuth session found on the server. The operator needs to run "
            "'malimite claude-login'.")
    else:
        key = ""
    base = {"claude": "https://api.anthropic.com", "claude-oauth": "https://api.anthropic.com",
            "openai": "https://api.openai.com",
            "deepseek": env.get("DEEPSEEK_BASE_URL", "https://api.deepseek.com"),
            "ollama": env.get("OLLAMA_BASE_URL", "http://localhost:11434"),
            "glm": env.get("GLM_BASE_URL", "https://open.bigmodel.cn/api/paas/v4")}[p]
    return LlmCfg(p, m, key, base.rstrip("/"), options=llm_config.ollama_options() if p == "ollama" else None)


def resolve_agent_llm(agent: dict, scan_provider: str, scan_model: str, session: str = "") -> list[LlmCfg]:
    """Every config one agent's turn may run on, primary first then its fallback[] entries.

    Reuses resolve_llm() for the precedence (request override -> scan -> Config default -> settings),
    so an agent that names no provider is exactly "Scan default". An entry that cannot be resolved at
    all (not configured, no tool calling, or outside data_policy) is dropped; dropping ALL of them
    raises, with the primary's own reason — a chat must not silently run on nobody's model.
    """
    wanted = [{"provider": agent.get("provider") or "", "model": agent.get("model") or ""}]
    wanted += list(agent.get("fallback") or [])
    local_only = (agent.get("data_policy") or "redacted_only") == "local_only"
    out: list[LlmCfg] = []
    first_error: Optional[LlmError] = None
    for entry in wanted:
        try:
            cfg = resolve_llm(scan_provider, scan_model, entry.get("provider") or None,
                              entry.get("model") or None, session=session)
            c = caps(cfg.provider)
            if c["tool_use"] == "none":
                raise LlmError(f"Provider '{cfg.provider}' does not support tool calling, which this "
                               f"agent needs.")
            if local_only and not c["local"]:
                raise LlmError(f"Agent '{agent.get('name') or agent.get('id')}' is local_only, so it "
                               f"cannot run on '{cfg.provider}'. Pick Ollama or a local endpoint.")
        except LlmError as e:
            first_error = first_error or e
            continue
        if not any(x.provider == cfg.provider and x.model == cfg.model for x in out):
            out.append(cfg)
    if not out:
        raise first_error or LlmError("No LLM provider configured for this agent.")
    return out


# ── message translation ───────────────────────────────────────────────────────

def _openai_image_part(b: dict) -> dict:
    src = b["source"]
    return {"type": "image_url",
            "image_url": {"url": f"data:{src['media_type']};base64,{src['data']}"}}


def to_openai(system: str, messages: list[dict]) -> list[dict]:
    out: list[dict] = [{"role": "system", "content": system}]
    for m in messages:
        blocks = m["content"]
        if m["role"] == "assistant":
            text = "".join(b["text"] for b in blocks if b["type"] == "text")
            calls = [{"id": b["id"], "type": "function",
                      "function": {"name": b["name"], "arguments": json.dumps(b["input"])}}
                     for b in blocks if b["type"] == "tool_use"]
            msg: dict = {"role": "assistant", "content": text or None}
            if calls:
                msg["tool_calls"] = calls
            out.append(msg)
        else:
            for b in blocks:
                if b["type"] == "tool_result":
                    out.append({"role": "tool", "tool_call_id": b["tool_use_id"], "content": b["content"]})
            images = [b for b in blocks if b["type"] == "image"]
            text = "".join(b["text"] for b in blocks if b["type"] == "text")
            if images:
                # OpenAI-compatible vision wire format: content is a list of typed parts, not a
                # bare string, whenever an image is present (text-only messages keep the plain
                # string form above — both are valid per-message, they just can't mix here).
                parts: list[dict] = []
                if text:
                    parts.append({"type": "text", "text": text})
                parts.extend(_openai_image_part(b) for b in images)
                out.append({"role": "user", "content": parts})
            elif text:
                out.append({"role": "user", "content": text})
    return out


def to_ollama(system: str, messages: list[dict]) -> list[dict]:
    """Native /api/chat shape: tool-call arguments are objects (not JSON strings), tool results carry
    the tool's name instead of an id, and images ride in a per-message base64 `images` list."""
    out: list[dict] = [{"role": "system", "content": system}]
    names: dict[str, str] = {}
    for m in messages:
        blocks = m["content"]
        if m["role"] == "assistant":
            for b in blocks:
                if b["type"] == "tool_use":
                    names[b["id"]] = b["name"]
            calls = [{"function": {"name": b["name"], "arguments": b["input"]}}
                     for b in blocks if b["type"] == "tool_use"]
            msg: dict = {"role": "assistant", "content": "".join(b["text"] for b in blocks if b["type"] == "text")}
            if calls:
                msg["tool_calls"] = calls
            out.append(msg)
        else:
            for b in blocks:
                if b["type"] == "tool_result":
                    out.append({"role": "tool", "tool_name": names.get(b["tool_use_id"], ""), "content": b["content"]})
            text = "".join(b["text"] for b in blocks if b["type"] == "text")
            images = [b["source"]["data"] for b in blocks if b["type"] == "image"]
            if text or images:
                out.append({"role": "user", "content": text, **({"images": images} if images else {})})
    return out


# Ollama option keys that live inside the request's `options` object; `think` and `keep_alive` are top-level.
_OLLAMA_OPTION_KEYS = ("num_ctx", "num_predict", "temperature", "top_p", "top_k", "min_p",
                       "repeat_penalty", "num_thread", "num_batch")
OLLAMA_CHAT_PREDICT = 2048   # CPU generates ~15 tok/s: the 8192 default meant minutes per round


def ollama_body_parts(o: dict, default_predict: int = OLLAMA_CHAT_PREDICT) -> dict:
    opts = {k: o[k] for k in _OLLAMA_OPTION_KEYS if k in o}
    opts.setdefault("num_predict", default_predict)
    return {"options": opts, "think": bool(o.get("think", False)), "keep_alive": o.get("keep_alive", "30m")}


def _tools_anthropic(tools):
    return [{"name": t["name"], "description": t["description"], "input_schema": t["schema"]} for t in tools]


def _tools_openai(tools):
    return [{"type": "function", "function": {"name": t["name"], "description": t["description"],
                                              "parameters": t["schema"]}} for t in tools]


def _args(raw) -> dict:
    if isinstance(raw, dict):  # some ollama models return an object, not a JSON string
        return raw
    try:
        v = json.loads(raw or "{}")
        return v if isinstance(v, dict) else {}
    except ValueError:
        return {"_invalid_json": str(raw)[:200]}


def _usage_event(tokens_in: Any, tokens_out: Any) -> Optional[dict]:
    """A `usage` event, or None when the provider did not report any (PLAN.md 7.4, D4d).

    Every vendor names these differently and some never send them at all, so this is the one place
    that normalizes them. Counts are what the provider says they are — this never estimates.
    """
    try:
        tin, tout = int(tokens_in or 0), int(tokens_out or 0)
    except (TypeError, ValueError):
        return None
    return {"type": "usage", "in": tin, "out": tout} if (tin or tout) else None


# ── stream parsers (pure: take SSE `data:` payload strings) ───────────────────

async def parse_anthropic(data: AsyncIterator[str]) -> AsyncIterator[dict]:
    blocks: dict[int, dict] = {}
    reason = "end_turn"
    # Diagnostics only (never yielded as events, never changes behavior): a round that ends with
    # no text and no tool_use looks identical from loop.py's side whether the stream was truly
    # empty or the model spent its whole output budget on a "thinking" block we silently drop
    # below (seen for real: claude-opus-5-5 reasons by default with no `thinking` request param,
    # and reasoning counts against the same max_tokens as the visible answer). Logged so the next
    # occurrence is diagnosable from stop_reason/usage instead of guessed at again.
    saw_visible = False
    block_types_seen: set[str] = set()
    usage: dict = {}
    async for d in data:
        try:
            ev = json.loads(d)
        except ValueError:
            continue
        t = ev.get("type")
        if t == "content_block_start":
            cb = ev["content_block"]
            block_types_seen.add(cb["type"])
            blocks[ev["index"]] = {"type": cb["type"], "id": cb.get("id"), "name": cb.get("name"), "json": ""}
        elif t == "content_block_delta":
            dl = ev["delta"]
            if dl.get("type") == "text_delta":
                saw_visible = True
                yield {"type": "text", "text": dl["text"]}
            elif dl.get("type") == "input_json_delta" and ev["index"] in blocks:
                blocks[ev["index"]]["json"] += dl.get("partial_json", "")
        elif t == "content_block_stop":
            b = blocks.pop(ev["index"], None)
            if b and b["type"] == "tool_use":
                saw_visible = True
                yield {"type": "tool_use", "id": b["id"], "name": b["name"], "input": _args(b["json"])}
        elif t in ("message_start", "message_delta"):
            reason = ev.get("delta", {}).get("stop_reason") or reason
            usage.update((ev.get("message") or {}).get("usage") or ev.get("usage") or {})
        elif t == "error":
            raise LlmError(ev.get("error", {}).get("message", "provider stream error")[:200])
    if not saw_visible:
        _log.warning("claude stream produced no visible text/tool_use: stop_reason=%s block_types=%s usage=%s",
                     reason, sorted(block_types_seen), usage)
    ev = _usage_event(usage.get("input_tokens"), usage.get("output_tokens"))
    if ev:
        yield ev
    yield {"type": "stop", "reason": reason}


async def parse_openai(data: AsyncIterator[str]) -> AsyncIterator[dict]:
    calls: dict[int, dict] = {}
    reason = "stop"
    usage: dict = {}
    saw_visible = False
    saw_reasoning = False
    async for d in data:
        if d.strip() == "[DONE]":
            break
        try:
            ev = json.loads(d)
        except ValueError:
            continue
        if isinstance(ev.get("usage"), dict):   # only sent when the server was asked for it
            usage = ev["usage"]
        for ch in ev.get("choices", []):
            dl = ch.get("delta") or {}
            if dl.get("reasoning") or dl.get("reasoning_content"):
                saw_reasoning = True
            if dl.get("content"):
                saw_visible = True
                yield {"type": "text", "text": dl["content"]}
            for tc in dl.get("tool_calls") or []:
                c = calls.setdefault(tc.get("index", 0), {"id": None, "name": "", "args": ""})
                c["id"] = tc.get("id") or c["id"]
                fn = tc.get("function") or {}
                c["name"] += fn.get("name") or ""
                a = fn.get("arguments")
                if isinstance(a, dict):
                    c["args"] = a
                elif a:
                    c["args"] += a
            reason = ch.get("finish_reason") or reason
    if not saw_visible and not calls:
        _log.warning("openai stream produced no visible content/tool_calls: finish_reason=%s reasoning=%s usage=%s",
                     reason, saw_reasoning, usage)
    for i, c in sorted(calls.items()):
        yield {"type": "tool_use", "id": c["id"] or f"call_{i}", "name": c["name"], "input": _args(c["args"])}
    ev = _usage_event(usage.get("prompt_tokens"), usage.get("completion_tokens"))
    if ev:
        yield ev
    yield {"type": "stop", "reason": "tool_use" if calls else reason}


async def parse_ollama(data: AsyncIterator[str]) -> AsyncIterator[dict]:
    """Native /api/chat stream: one JSON object per line; tool calls arrive whole (args as an object)."""
    calls: list[dict] = []
    reason = "stop"
    usage: dict | None = None
    async for d in data:
        try:
            ev = json.loads(d)
        except ValueError:
            continue
        if ev.get("error"):
            raise LlmError(f"ollama: {str(ev['error'])[:200]}")
        m = ev.get("message") or {}
        if m.get("content"):
            yield {"type": "text", "text": m["content"]}
        for tc in m.get("tool_calls") or []:
            fn = tc.get("function") or {}
            calls.append({"id": tc.get("id") or f"call_{len(calls)}", "name": fn.get("name", ""),
                          "input": _args(fn.get("arguments"))})
        if ev.get("done"):
            reason = ev.get("done_reason") or reason
            usage = _usage_event(ev.get("prompt_eval_count"), ev.get("eval_count"))
    for c in calls:
        yield {"type": "tool_use", **c}
    if usage:
        yield usage
    yield {"type": "stop", "reason": "tool_use" if calls else reason}


# ── HTTP ──────────────────────────────────────────────────────────────────────

async def _sse(resp: httpx.Response) -> AsyncIterator[str]:
    async for line in resp.aiter_lines():
        if line.startswith("data:"):
            yield line[5:].strip()


async def _ndjson(resp: httpx.Response) -> AsyncIterator[str]:
    async for line in resp.aiter_lines():
        if line.strip():
            yield line


async def _bedrock_sse(resp: httpx.Response) -> AsyncIterator[str]:
    """Unwraps Bedrock's event-stream framing into the same bare-JSON-string shape _sse()
    yields, so parse_anthropic() (built for the native Messages API's SSE) can be reused
    unchanged — InvokeModelWithResponseStream's per-chunk payload IS an Anthropic
    content_block_delta/message_start/etc. event, just base64-wrapped inside one more
    JSON envelope ({"bytes": "<b64>", ...}) and framed as an AWS event-stream message
    instead of a `data: ...` SSE line."""
    async for ev_headers, payload in aws_eventstream.iter_events(resp.aiter_bytes()):
        if ev_headers.get(":event-type") == "exception" or ev_headers.get(":message-type") == "exception":
            try:
                detail = json.loads(payload.decode("utf-8", "replace"))
            except ValueError:
                detail = {}
            raise LlmError(f"bedrock stream error: {str(detail.get('message') or payload)[:200]}")
        try:
            envelope = json.loads(payload.decode("utf-8", "replace"))
        except ValueError:
            continue
        b64 = envelope.get("bytes")
        if not b64:
            continue
        try:
            yield base64.b64decode(b64).decode("utf-8", "replace")
        except (ValueError, TypeError):
            continue


async def chat_step(cfg: LlmCfg, system: str, messages: list[dict], tools: list[dict],
                    client: Optional[httpx.AsyncClient] = None, allow_tools: bool = True) -> AsyncIterator[dict]:
    """allow_tools=False keeps the tool definitions (history may contain tool blocks) but forbids new calls."""
    own = client is None
    # a CPU-only Ollama can prefill a long prompt for minutes before the first token
    client = client or httpx.AsyncClient(timeout=httpx.Timeout(600 if cfg.provider == "ollama" else 120, connect=15))
    lines = _sse

    if cfg.provider == "bedrock":
        # Bedrock's Anthropic-model wire format is the Messages API body (system/messages/
        # tools, same shape _tools_anthropic() already builds) MINUS "model" — the model id
        # is part of the URL path instead, not a JSON field. anthropic_version replaces the
        # claude/claude-oauth branch's "anthropic-version" HEADER (Bedrock wants it IN the
        # body); max_tokens is still required.
        region = cfg.aws_region or "us-east-1"
        host = f"bedrock-runtime.{region}.amazonaws.com"
        url_path = f"/model/{cfg.model}/invoke-with-response-stream"
        url = f"https://{host}{url_path}"
        body = {"anthropic_version": "bedrock-2023-05-31", "max_tokens": settings.chat_max_output_tokens,
                "system": system, "messages": messages, "tools": _tools_anthropic(tools)}
        if not allow_tools:
            body["tool_choice"] = {"type": "none"}
        body_bytes = json.dumps(body).encode("utf-8")
        headers = aws_sigv4.sign_request(
            method="POST", url_path=url_path, region=region, service="bedrock",
            access_key_id=cfg.aws_access_key_id, secret_access_key=cfg.aws_secret_access_key,
            host=host, body=body_bytes,
            extra_headers={"content-type": "application/json", "accept": "application/vnd.amazon.eventstream"},
        )
        try:
            max_retries = RETRYABLE_STATUS_MAX_RETRIES
            for attempt in range(max_retries + 1):
                if attempt > 0:
                    # SigV4 signatures are timestamped (X-Amz-Date) and AWS rejects a request
                    # signed more than ~5 minutes in the past — cheap to re-sign per attempt
                    # rather than risk a stale signature on a slow backoff.
                    headers = aws_sigv4.sign_request(
                        method="POST", url_path=url_path, region=region, service="bedrock",
                        access_key_id=cfg.aws_access_key_id, secret_access_key=cfg.aws_secret_access_key,
                        host=host, body=body_bytes,
                        extra_headers={"content-type": "application/json",
                                      "accept": "application/vnd.amazon.eventstream"},
                    )
                async with client.stream("POST", url, headers=headers, content=body_bytes) as resp:
                    if resp.status_code in RETRYABLE_STATUS and attempt < max_retries:
                        await asyncio.sleep(_retry_delay_seconds(resp.headers, attempt))
                        continue
                    if resp.status_code != 200:
                        raw = (await resp.aread()).decode("utf-8", "replace")
                        try:
                            msg = json.loads(raw).get("message", raw)
                        except ValueError:
                            msg = raw
                        raise LlmError(f"bedrock returned HTTP {resp.status_code}: {(msg or '')[:200]}")
                    async for ev in parse_anthropic(_bedrock_sse(resp)):
                        yield ev
                    return
        except httpx.HTTPError as e:
            raise LlmError(f"bedrock request failed: {type(e).__name__}") from None
        finally:
            if own:
                await client.aclose()
        return

    if cfg.provider in ("claude", "claude-oauth") or cfg.protocol == "anthropic":
        url = f"{cfg.base_url}/messages" if cfg.protocol else f"{cfg.base_url}/v1/messages"
        if cfg.provider == "claude-oauth":
            # Resolved per-call (not in resolve_llm, which is sync): the access token can
            # expire mid-session and refreshing it needs an await. The Messages API only
            # honors an OAuth bearer token when these beta features AND the Claude Code
            # identity system-prompt line are both present — see
            # core/.../ClaudeOAuthProvider.java for the Java side of the same contract.
            try:
                access_token = await anthropic_oauth.get_access_token(client)
            except anthropic_oauth.AnthropicOAuthError as e:
                raise LlmError(str(e)) from None
            headers = {
                "Authorization": f"Bearer {access_token}",
                "anthropic-version": "2023-06-01",
                "anthropic-beta": anthropic_oauth.BETA_HEADER_VALUE,
                "anthropic-dangerous-direct-browser-access": "true",
            }
            # MUST be a two-block system array (identity block, then the real
            # prompt as its own block) — NOT a concatenated string. Confirmed by
            # direct testing: concatenating "<identity>\n\n<our prompt>" into one
            # string gets this OAuth token a 429 on every request once our prompt
            # is non-trivial (even ~50 extra characters triggers it), while the
            # exact same content split into two system blocks succeeds every
            # time. This matches Anthropic's own Claude Code CLI wire format and
            # pi-ai's reimplementation of it (see ClaudeOAuthProvider.java's
            # systemArray, built the same way) — apparently Anthropic validates
            # that an OAuth request "looks like" Claude Code at the message-shape
            # level, not just by string content, and a single merged block fails
            # that check even though a 429 is what comes back for it.
            effective_system = [
                {"type": "text", "text": anthropic_oauth.CLAUDE_CODE_IDENTITY},
                {"type": "text", "text": system},
            ]
        else:
            headers = {"x-api-key": cfg.api_key, "anthropic-version": "2023-06-01"}
            effective_system = system
        headers.update(cfg.headers or {})
        body = {"model": cfg.model, "max_tokens": settings.chat_max_output_tokens, "stream": True,
                "system": effective_system, "messages": messages, "tools": _tools_anthropic(tools)}
        if not allow_tools:
            body["tool_choice"] = {"type": "none"}
        parse = parse_anthropic
    elif cfg.provider == "ollama":
        # Native endpoint, not the OpenAI-compat /v1 one: /v1 silently ignores num_ctx (the model stays
        # at Ollama's 4096 default) and cannot switch thinking off per request.
        url, headers, lines, parse = f"{cfg.base_url}/api/chat", {}, _ndjson, parse_ollama
        body = {"model": cfg.model, "stream": True, "messages": to_ollama(system, messages),
                **ollama_body_parts(cfg.options or {}, min(settings.chat_max_output_tokens, OLLAMA_CHAT_PREDICT))}
        if allow_tools:
            body["tools"] = _tools_openai(tools)
    else:
        url = f"{cfg.base_url}/chat/completions" if cfg.protocol else f"{cfg.base_url}/v1/chat/completions"
        headers = {"Authorization": f"Bearer {cfg.api_key}"} if cfg.api_key else {}
        headers.update(cfg.headers or {})
        body = {"model": cfg.model, "stream": True, "max_tokens": settings.chat_max_output_tokens,
                "messages": to_openai(system, messages), "tools": _tools_openai(tools)}
        if cfg.provider in _USAGE_IN_STREAM:   # not for custom endpoints: an unknown field can 400 them
            body["stream_options"] = {"include_usage": True}
        if not allow_tools:
            body["tool_choice"] = "none"
        parse = parse_openai

    try:
        max_retries = RETRYABLE_STATUS_MAX_RETRIES
        for attempt in range(max_retries + 1):
            # claude-oauth hits a much tighter short-burst rate limit on 429 than a paid
            # API key does — https://github.com/earendil-works/pi/issues/4621 and
            # https://dev.to/alexey-pelykh/claude-code-retries-rate-limit-errors-for-api-keys-not-for-your-max-plan-4p31
            # document the same subscription-side throttling. One retry at a flat 2s
            # delay (the old behavior here) burns through it almost immediately; this
            # mirrors pi-ai's own provider-retry backoff instead (see
            # utils/provider-retry.js: Retry-After[-ms] honored verbatim, else
            # exponential min(0.5*2^n, 8)s with jitter, 5 attempts by default).
            if cfg.provider == "claude-oauth" and attempt > 0:
                try:
                    access_token = await anthropic_oauth.get_access_token(client)
                except anthropic_oauth.AnthropicOAuthError as e:
                    raise LlmError(str(e)) from None
                headers["Authorization"] = f"Bearer {access_token}"
            async with client.stream("POST", url, headers=headers, json=body) as resp:
                if resp.status_code in RETRYABLE_STATUS and attempt < max_retries:
                    await asyncio.sleep(_retry_delay_seconds(resp.headers, attempt))
                    continue
                if resp.status_code != 200:
                    raw = (await resp.aread()).decode("utf-8", "replace")
                    try:
                        err = json.loads(raw).get("error", {})
                        msg = err.get("message") if isinstance(err, dict) else str(err)
                    except ValueError:
                        msg = raw
                    if resp.status_code == 429 and cfg.provider == "claude-oauth":
                        # Claude Pro/Max OAuth sessions hit a much tighter (and, empirically,
                        # fairly bursty/short-window) rate limit than a paid API key — see the
                        # citations above chat_step(). Already retried RETRYABLE_STATUS_MAX_RETRIES
                        # times with backoff by this point, so this is a real exhaustion, not a
                        # config problem; say so plainly instead of a bare HTTP 429.
                        raise LlmError(
                            "Claude (OAuth) is temporarily rate-limited by Anthropic — this happens "
                            "on Pro/Max subscription usage during bursts of requests, independent of "
                            "the server's ANTHROPIC_API_KEY quota. Wait a bit and try again.")
                    raise LlmError(f"{cfg.provider} returned HTTP {resp.status_code}: {(msg or '')[:200]}")
                async for ev in parse(lines(resp)):
                    yield ev
                return
    except httpx.HTTPError as e:
        raise LlmError(f"{cfg.provider} request failed: {type(e).__name__}") from None
    finally:
        if own:
            await client.aclose()
