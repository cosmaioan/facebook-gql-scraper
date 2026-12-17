"""
Request policy for every HTTP call the library makes (fork safety layer).

- Only ``facebook.com`` (and subdomains) and ``fbcdn.net`` (static files, images) may be contacted,
  also across redirects.
- One request at a time. Requests to facebook.com are spaced by ``min_interval`` seconds plus a
  random ``jitter``; static fbcdn requests by ``cdn_min_interval``.
- Optional caps on the number of requests per context.
- A redirect to a checkpoint or login page, or an HTTP error from facebook.com, stops with an
  exception. Nothing here retries.
"""

from __future__ import annotations

import logging
import random
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional
from urllib.parse import urlparse

import requests

from .exceptions import (
    CheckpointError,
    DisallowedHostError,
    FacebookHTTPError,
    RequestCapReachedError,
)

logger = logging.getLogger(__name__)

FACEBOOK = "facebook"
CDN = "cdn"

_CHECKPOINT_MARKERS = ("/checkpoint", "/login", "/two_step_verification")


def _host_matches(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def classify_host(url: str) -> str:
    """Return ``"facebook"`` or ``"cdn"`` for an allowed URL; raise :class:`DisallowedHostError` otherwise."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https":
        raise DisallowedHostError(f"only https is allowed: {parsed.scheme}://{host}")
    if _host_matches(host, "facebook.com"):
        return FACEBOOK
    if _host_matches(host, "fbcdn.net"):
        return CDN
    raise DisallowedHostError(f"host not allowed: {host!r}")


def is_checkpoint_url(url: str) -> bool:
    path = urlparse(url).path.lower()
    return any(path.startswith(m) for m in _CHECKPOINT_MARKERS)


@dataclass
class RequestPolicy:
    """
    How the library may talk to Facebook.

    :param min_interval: Minimum seconds between two facebook.com requests (default 10).
    :param jitter: Extra random seconds, 0..jitter, added to each facebook.com gap (default 5).
    :param max_requests: Maximum facebook.com requests per context, ``None`` for no cap.
    :param cdn_min_interval: Minimum seconds between two fbcdn.net requests (default 0.2).
    :param cdn_max_requests: Maximum fbcdn.net requests per context, ``None`` for no cap.
    """

    min_interval: float = 10.0
    jitter: float = 5.0
    max_requests: Optional[int] = None
    cdn_min_interval: float = 0.2
    cdn_max_requests: Optional[int] = None
    sleep: Callable[[float], None] = field(default=time.sleep, repr=False)
    clock: Callable[[], float] = field(default=time.monotonic, repr=False)
    rng: random.Random = field(default_factory=random.Random, repr=False)

    def interval(self, kind: str) -> float:
        if kind == FACEBOOK:
            return self.min_interval + (self.rng.uniform(0, self.jitter) if self.jitter > 0 else 0.0)
        return self.cdn_min_interval

    def cap(self, kind: str) -> Optional[int]:
        return self.max_requests if kind == FACEBOOK else self.cdn_max_requests


class GuardedSession(requests.Session):
    """A :class:`requests.Session` that enforces a :class:`RequestPolicy`."""

    def __init__(self, policy: Optional[RequestPolicy] = None):
        super().__init__()
        self.policy = policy or RequestPolicy()
        self.counts = {FACEBOOK: 0, CDN: 0}
        self._last_done = {FACEBOOK: None, CDN: None}
        self._lock = threading.Lock()

    # requests calls this for every redirect hop before following it
    def get_redirect_target(self, resp):
        target = super().get_redirect_target(resp)
        if target:
            absolute = requests.compat.urljoin(resp.url, target)
            classify_host(absolute)
            if is_checkpoint_url(absolute):
                raise CheckpointError(
                    f"Facebook redirected to {urlparse(absolute).path}: check the account in a browser"
                )
        return target

    def request(self, method, url, *args, **kwargs):
        kind = classify_host(url)
        with self._lock:
            cap = self.policy.cap(kind)
            if cap is not None and self.counts[kind] >= cap:
                raise RequestCapReachedError(f"{kind} request cap {cap} reached")

            last = self._last_done[kind]
            if last is not None:
                wait = self.policy.interval(kind) - (self.policy.clock() - last)
                if wait > 0:
                    self.policy.sleep(wait)

            self.counts[kind] += 1
            try:
                response = super().request(method, url, *args, **kwargs)
            finally:
                self._last_done[kind] = self.policy.clock()

        if kind == FACEBOOK:
            logger.debug("%s %s -> %s", method, urlparse(url).path, response.status_code)
            if is_checkpoint_url(response.url):
                raise CheckpointError(
                    f"Facebook sent a {urlparse(response.url).path} page: check the account in a browser"
                )
            if response.status_code >= 400:
                raise FacebookHTTPError(
                    f"HTTP {response.status_code} from {urlparse(url).hostname}{urlparse(url).path}"
                )
        return response
