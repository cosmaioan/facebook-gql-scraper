import pytest
import requests

import facebook_gql_scraper as fgs
from facebook_gql_scraper.exceptions import (
    CheckpointError,
    DisallowedHostError,
    FacebookHTTPError,
    RequestCapReachedError,
)
from facebook_gql_scraper.session import GuardedSession, classify_host

from conftest import FakeClock, make_policy, mount


def ok(_req):
    return 200, "ok", {}


def test_classify_host():
    assert classify_host("https://www.facebook.com/x") == "facebook"
    assert classify_host("https://web.facebook.com/api/graphql/") == "facebook"
    assert classify_host("https://static.xx.fbcdn.net/rsrc.php/a.js") == "cdn"
    for bad in (
        "https://example.com/",
        "https://facebook.com.evil.example/",
        "https://evilfacebook.com/",
        "http://www.facebook.com/",
    ):
        with pytest.raises(DisallowedHostError):
            classify_host(bad)


def test_disallowed_host_never_reaches_transport():
    s = GuardedSession(make_policy())
    adapter = mount(s, ok)
    with pytest.raises(DisallowedHostError):
        s.get("https://example.com/")
    assert adapter.calls == []


def test_facebook_requests_are_spaced_with_jitter():
    clock = FakeClock()
    s = GuardedSession(make_policy(clock, min_interval=10.0, jitter=5.0))
    s.policy.rng.seed(1)
    mount(s, ok)
    s.get("https://www.facebook.com/a")
    s.get("https://www.facebook.com/b")
    s.get("https://www.facebook.com/c")
    assert len(clock.sleeps) == 2
    assert all(10.0 <= w <= 15.0 for w in clock.sleeps)


def test_cdn_has_its_own_short_spacing():
    clock = FakeClock()
    s = GuardedSession(make_policy(clock, cdn_min_interval=0.2))
    mount(s, ok)
    s.get("https://www.facebook.com/a")
    s.get("https://static.xx.fbcdn.net/rsrc.php/1.js")
    s.get("https://static.xx.fbcdn.net/rsrc.php/2.js")
    assert clock.sleeps == [pytest.approx(0.2)]


def test_request_cap():
    s = GuardedSession(make_policy(min_interval=0, max_requests=2))
    adapter = mount(s, ok)
    s.get("https://www.facebook.com/1")
    s.get("https://www.facebook.com/2")
    with pytest.raises(RequestCapReachedError):
        s.get("https://www.facebook.com/3")
    assert len(adapter.calls) == 2


def test_http_error_from_facebook_raises():
    s = GuardedSession(make_policy())
    mount(s, lambda r: (500, "boom", {}))
    with pytest.raises(FacebookHTTPError):
        s.post("https://web.facebook.com/api/graphql/", data={})


def test_cdn_http_error_is_left_to_the_caller():
    s = GuardedSession(make_policy())
    mount(s, lambda r: (404, "gone", {}))
    r = s.get("https://static.xx.fbcdn.net/rsrc.php/x.js")
    assert r.status_code == 404


def test_redirect_to_checkpoint_stops():
    s = GuardedSession(make_policy())

    def handler(req):
        if "/checkpoint" in req.url:
            return 200, "checkpoint page", {}
        return 302, "", {"location": "https://www.facebook.com/checkpoint/828281030927956/"}

    adapter = mount(s, handler)
    with pytest.raises(CheckpointError):
        s.get("https://www.facebook.com/")
    assert len(adapter.calls) == 1  # the checkpoint page itself is never fetched


def test_redirect_to_other_host_is_refused():
    s = GuardedSession(make_policy())
    adapter = mount(s, lambda r: (302, "", {"location": "https://tracker.example/"}))
    with pytest.raises(DisallowedHostError):
        s.get("https://www.facebook.com/")
    assert len(adapter.calls) == 1


def test_proxy_keeps_tls_verification():
    ctx = fgs.FacebookContext(proxy="http://user:pw@127.0.0.1:3128", policy=make_policy())
    assert ctx.session.verify is True
    assert ctx.session.proxies["https"] == "http://user:pw@127.0.0.1:3128"


def test_user_agent_and_client_hints_agree():
    ctx = fgs.FacebookContext(policy=make_policy())
    h = ctx.session.headers
    major = h["user-agent"].split("Chrome/")[1].split(".")[0]
    assert f'"Google Chrome";v="{major}"' in h["sec-ch-ua"]

    custom = fgs.FacebookContext(
        policy=make_policy(),
        user_agent="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36",
    )
    assert '"Google Chrome";v="140"' in custom.session.headers["sec-ch-ua"]

    not_chrome = fgs.FacebookContext(policy=make_policy(), user_agent="Mozilla/5.0 Firefox/130.0")
    assert "sec-ch-ua" not in not_chrome.session.headers


def test_session_is_a_requests_session():
    assert isinstance(GuardedSession(), requests.Session)
