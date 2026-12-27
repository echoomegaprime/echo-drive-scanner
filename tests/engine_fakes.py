from __future__ import annotations

import asyncio
from collections import deque
from typing import Any

from intelligence.engine_client import EngineClient
from storage.models import FileSample


def run(coro):
    return asyncio.run(coro)


class FakeResponse:
    def __init__(self, status: int, data: dict[str, Any], reason: str = "reason") -> None:
        self.status = status
        self._data = data
        self.reason = reason

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return None

    async def json(self):
        return self._data


class RaisingContext:
    def __init__(self, exc: BaseException) -> None:
        self.exc = exc

    async def __aenter__(self):
        raise self.exc

    async def __aexit__(self, *args):
        return None


class FakeSession:
    def __init__(self, responses: list[Any] | None = None) -> None:
        self.responses = deque(responses or [])
        self.get_calls: list[tuple[str, dict[str, Any]]] = []
        self.post_calls: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
        self.closed = False

    def _next(self):
        item = self.responses.popleft()
        if isinstance(item, BaseException):
            return RaisingContext(item)
        return item

    def get(self, url: str, headers: dict[str, Any]):
        self.get_calls.append((url, headers))
        return self._next()

    def post(self, url: str, json: dict[str, Any] | None, headers: dict[str, Any]):
        self.post_calls.append((url, json or {}, headers))
        return self._next()

    async def close(self):
        self.closed = True


def enabled_client(responses: list[Any] | None = None) -> EngineClient:
    client = EngineClient()
    client.base_url = "http://engine"
    client._enabled = True
    client.session = FakeSession(responses)
    return client


def sample(path: str, domain: str = "UNKNOWN", confidence: float = 0.0) -> FileSample:
    return FileSample(
        path=path,
        filename=path.rsplit("/", 1)[-1],
        extension=".py",
        size_bytes=10,
        mime_type="text/plain",
        keywords=["alpha", "beta"],
        detected_domain=domain,
        domain_confidence=confidence,
    )
