"""Offline test helpers: no test may reach the network."""

from __future__ import annotations

import json
from typing import Callable

import pytest
import requests
from requests.adapters import BaseAdapter
from requests.structures import CaseInsensitiveDict

import facebook_gql_scraper as fgs
from facebook_gql_scraper.session import RequestPolicy

DTSG_PAGE = '<html><script>["DTSGInitialData",[],{"token":"DTSG-TEST-TOKEN"},1]</script></html>'


class FakeAdapter(BaseAdapter):
    """Answers every request with ``handler(prepared_request) -> (status, body, headers)``."""

    def __init__(self, handler: Callable):
        super().__init__()
        self.handler = handler
        self.calls: list[requests.PreparedRequest] = []

    def send(self, request, **kwargs):
        self.calls.append(request)
        status, body, headers = self.handler(request)
        resp = requests.Response()
        resp.status_code = status
        resp._content = body.encode("utf-8") if isinstance(body, str) else body
        resp._content_consumed = True
        resp.headers = CaseInsensitiveDict(headers or {})
        resp.url = request.url
        resp.request = request
        resp.encoding = "utf-8"
        resp.reason = "OK" if status < 400 else "ERR"
        resp.connection = self
        return resp

    def close(self):
        pass


class FakeClock:
    def __init__(self):
        self.now = 1000.0
        self.sleeps: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def make_policy(clock: FakeClock | None = None, **kw) -> RequestPolicy:
    clock = clock or FakeClock()
    kw.setdefault("min_interval", 10.0)
    kw.setdefault("jitter", 0.0)
    return RequestPolicy(sleep=clock.sleep, clock=clock.clock, **kw)


def mount(session: requests.Session, handler: Callable) -> FakeAdapter:
    adapter = FakeAdapter(handler)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return adapter


def gql(data) -> tuple[int, str, dict]:
    return 200, json.dumps(data), {"content-type": "application/json"}


@pytest.fixture
def cookie_file(tmp_path):
    p = tmp_path / "cookies.json"
    p.write_text(
        json.dumps(
            [
                {"name": "c_user", "value": "100000000000001", "domain": ".facebook.com", "path": "/", "secure": True},
                {"name": "xs", "value": "SECRET-XS", "domain": ".facebook.com", "path": "/", "secure": True, "httpOnly": True},
                {"name": "datr", "value": "DATR", "domain": ".facebook.com", "path": "/", "secure": True},
            ]
        ),
        encoding="utf-8",
    )
    return p


@pytest.fixture
def make_context(cookie_file):
    """Logged-in context with a fake clock and a fake transport."""

    def factory(handler, *, clock=None, policy_kw=None, **ctx_kw):
        clock = clock or FakeClock()
        ctx_kw.setdefault("cookies_file", str(cookie_file))
        ctx = fgs.FacebookContext(policy=make_policy(clock, **(policy_kw or {})), **ctx_kw)
        adapter = mount(ctx.session, handler)
        return ctx, adapter, clock

    return factory
