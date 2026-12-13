# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Agent request bodies: at most 4 MB, and a request from an unknown key is answered before its body is read."""

import hashlib

import httpx

from smp.modules.agent.api import MAX_BODY_BYTES
from tests.test_agent import FakeAgent, approve


class _Body:
    """A streamed request body (no Content-Length) that counts how much of it the server took."""

    def __init__(self, size: int, chunk: int = 64 * 1024) -> None:
        self.size, self.chunk, self.sent = size, chunk, 0

    async def __aiter__(self):
        while self.sent < self.size:
            n = min(self.chunk, self.size - self.sent)
            self.sent += n
            yield b"x" * n


async def _put(app, path: str, content, headers: dict) -> httpx.Response:
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        return await c.put(path, content=content, headers=headers)


async def test_unknown_or_malformed_keys_are_refused_before_the_body_is_read(app, admin):
    unknown = hashlib.sha256(b"nobody").hexdigest()
    for key in (unknown, "not-a-fingerprint"):
        body = _Body(8 * 1024 * 1024)
        r = await _put(app, "/api/v1/classroom/frames", body, {"x-smp-key": key, "x-smp-time": "0", "x-smp-signature": "x"})
        assert r.status_code == 401, r.text
        assert body.sent <= 2 * body.chunk  # at most what the transport hands over before the answer
    agent = FakeAgent(app)
    r = await agent.post("/api/v1/agent/heartbeat", {}, headers={"x-smp-key": "../etc", "content-type": "application/json"})
    assert r.status_code == 401


async def test_bodies_over_the_limit_are_refused(app, admin):
    agent = FakeAgent(app)
    await agent.join()
    await approve(admin, agent)
    big = b"x" * (MAX_BODY_BYTES + 1)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        # with a Content-Length: refused before reading; streamed: refused once it passes the limit
        r = await c.post("/api/v1/agent/heartbeat", content=big, headers=agent.headers("/api/v1/agent/heartbeat", big))
        assert r.status_code == 413, r.text
        body = _Body(MAX_BODY_BYTES + 1024 * 1024)
        r = await c.put("/api/v1/classroom/frames", content=body, headers=agent.headers("/api/v1/classroom/frames", b""))
        assert r.status_code == 413, r.text
        assert body.sent < body.size
        r = await c.post("/api/v1/agent/join", content=big, headers=agent.headers("/api/v1/agent/join", big))
        assert r.status_code == 413, r.text
    assert (await agent.heartbeat()).status_code == 200  # a normal one still works
