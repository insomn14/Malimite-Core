"""Rate limits for the Malimite Agent endpoints (pairing, agent token routes, the agent WebSocket).

Client IP is the socket peer as uvicorn reports it. uvicorn rewrites it from X-Forwarded-For only for a proxy listed
in --forwarded-allow-ips / FORWARDED_ALLOW_IPS (default 127.0.0.1), so a reverse proxy on the same host is honoured
and a remote client cannot spoof its IP with the header.
"""
import logging
import time
from collections import deque

from fastapi import HTTPException
from starlette.requests import HTTPConnection

from . import agents

log = logging.getLogger("malimite")
clock = time.monotonic  # tests replace it


# ponytail: in-memory and per process (the web runs one process); several workers would each count on their own and
# need a shared store such as Redis.
class Limiter:
    """At most `limit` hits per key in any `period` seconds (sliding window)."""

    def __init__(self, name: str, limit: int, period: float):
        self.name, self.limit, self.period = name, limit, period
        self._hits: dict[str, deque] = {}
        self._logged: set[str] = set()

    def retry_after(self, key: str) -> int:
        """Seconds until the key may hit again; 0 when it may now. Does not count a hit."""
        now = clock()
        q = self._hits.get(key)
        while q and now - q[0] >= self.period:
            q.popleft()
        if not q:
            self._hits.pop(key, None)
            self._logged.discard(key)
            return 0
        if len(q) < self.limit:
            self._logged.discard(key)
            return 0
        if key not in self._logged:
            self._logged.add(key)
            log.warning("rate limit %s: %s locked out for %d s", self.name, key, int(self.period))
        return max(1, int(self.period - (now - q[0]) + 0.999))

    def add(self, key: str) -> None:
        if len(self._hits) > 10_000:  # bound memory under a flood of distinct keys
            now = clock()
            for k in [k for k, q in self._hits.items() if now - q[-1] >= self.period]:
                del self._hits[k]
        self._hits.setdefault(key, deque()).append(clock())

    def hit(self, key: str) -> int:
        """Counts a hit and returns 0, or returns the wait without counting it."""
        wait = self.retry_after(key)
        if not wait:
            self.add(key)
        return wait

    def reset(self) -> None:
        self._hits.clear()
        self._logged.clear()


# Pairing codes carry 128 bits and live 10 minutes, so these limits only bound the noise; see AGENT_BRIDGE.md § 6.
PAIR_IP = Limiter("pair/ip", 10, 60)               # any attempt; the app pairs once
PAIR_FAIL_IP = Limiter("pair-fail/ip", 20, 600)    # wrong codes per IP
PAIR_FAIL_ALL = Limiter("pair-fail/all", 60, 60)   # wrong codes from everyone: a distributed grind
# Agent token routes: a heartbeat every 30 s and the odd APK download or unpair.
AGENT_IP = Limiter("agent/ip", 120, 60)            # several phones may share one NAT address
AGENT_ID = Limiter("agent/id", 30, 60)             # 15x the heartbeat cadence
BAD_TOKEN_IP = Limiter("bad-token/ip", 20, 600)    # unknown agent tokens per IP (HTTP and WebSocket)
# WebSocket: the app reconnects with a 1 -> 60 s backoff.
WS_IP = Limiter("ws/ip", 60, 60)
WS_AGENT = Limiter("ws/agent", 20, 60)

# The public agent APK download: a few downloads per phone, never a mirror.
APK_IP = Limiter("apk/ip", 10, 600)

ALL = (APK_IP, PAIR_IP, PAIR_FAIL_IP, PAIR_FAIL_ALL, AGENT_IP, AGENT_ID, BAD_TOKEN_IP, WS_IP, WS_AGENT)


def client_ip(conn: HTTPConnection) -> str:
    return conn.client.host if conn.client else "unknown"


def too_many(wait: int) -> HTTPException:
    return HTTPException(status_code=429, detail="Too many requests; try again later",
                         headers={"Retry-After": str(wait)})


def first_wait(*checks: tuple[Limiter, str]) -> int:
    return next((w for lim, key in checks if (w := lim.retry_after(key))), 0)


def check_pair(ip: str) -> None:
    wait = first_wait((PAIR_FAIL_IP, ip), (PAIR_FAIL_ALL, "")) or PAIR_IP.hit(ip)
    if wait:
        raise too_many(wait)


def pair_failed(ip: str) -> None:
    PAIR_FAIL_IP.add(ip)
    PAIR_FAIL_ALL.add("")


def agent_from_header(ip: str, authorization: str) -> str:
    """The agent of a `Bearer <token>` header on an agent HTTP route; 429 over a limit, 401 for an unknown token."""
    wait = BAD_TOKEN_IP.retry_after(ip) or AGENT_IP.hit(ip)
    if wait:
        raise too_many(wait)
    agent_id = agents.agent_for_token(authorization.removeprefix("Bearer ").strip())
    if agent_id is None:
        BAD_TOKEN_IP.add(ip)
        raise HTTPException(status_code=401, detail="unknown agent token")
    if wait := AGENT_ID.hit(agent_id):
        raise too_many(wait)
    return agent_id


def reset() -> None:
    """Tests only."""
    for lim in ALL:
        lim.reset()
