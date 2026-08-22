"""Shared probing helpers for parameter-injection modules."""

from __future__ import annotations

import asyncio
from typing import Any

from httpx import HTTPError

from apollo.core.http import TimedResponse
from apollo.detect.baseline import Observation
from apollo.modules.base import InjectParam


async def send_value(
    client: Any,
    inj: InjectParam,
    value: str,
    *,
    timeout: float | None = None,
) -> Observation:
    """Send one request with `inj.param` set to `value`; never raises."""
    try:
        if inj.method.upper() == "POST":
            data = {k: v for k, v in inj.extra_data.items()}
            data[inj.param] = value
            resp: TimedResponse = await client.post(inj.url, data=data, timeout=timeout)
        else:
            params = {k: v for k, v in inj.extra_data.items()}
            params[inj.param] = value
            resp = await client.get(inj.url, params=params, timeout=timeout)
        return Observation(status=resp.status_code, body=resp.text, elapsed=resp.elapsed)
    except (HTTPError, asyncio.TimeoutError):
        return Observation(status=None, body=None, elapsed=0.0)


def make_sender(client: Any, inj: InjectParam):
    async def send(url: str, *, param: str | None = None, value: str = "", method: str = "GET", extra: dict | None = None) -> Observation:
        return await send_value(client, inj, value)
    return send
