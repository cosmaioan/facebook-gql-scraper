import json

import pytest
import requests

import facebook_gql_scraper as fgs
from facebook_gql_scraper import cookies as ck
from facebook_gql_scraper.exceptions import ChromeCookiesError, CookiesError, InvalidUsageError

from conftest import make_policy


def test_normalize_formats_and_drops_other_domains():
    raw = [
        {"name": "c_user", "value": "1", "domain": ".facebook.com", "expirationDate": 1893456000.5},
        {"name": "xs", "value": "x", "domain": "www.facebook.com", "httpOnly": True},
        {"name": "tracker", "value": "t", "domain": ".example.com"},
        {"name": "bad"},
    ]
    out = ck.normalize_cookies(raw)
    assert [c["name"] for c in out] == ["c_user", "xs"]
    assert out[0]["expires"] == 1893456000
    assert out[1]["domain"] == "www.facebook.com" and out[1]["httpOnly"] is True

    mapping = ck.normalize_cookies({"c_user": "1", "xs": "x"})
    assert {c["domain"] for c in mapping} == {".facebook.com"}


def test_load_cookie_file_requires_login_cookies(tmp_path):
    p = tmp_path / "c.json"
    p.write_text(json.dumps([{"name": "datr", "value": "d"}]), encoding="utf-8")
    with pytest.raises(CookiesError, match="c_user, xs"):
        ck.load_cookie_file(p)
    with pytest.raises(CookiesError):
        ck.load_cookie_file(tmp_path / "missing.json")
    (tmp_path / "bad.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(CookiesError):
        ck.load_cookie_file(tmp_path / "bad.json")


def test_save_and_load_roundtrip(tmp_path):
    cookies = ck.normalize_cookies({"c_user": "1", "xs": "x"})
    p = ck.save_cookie_file(tmp_path / "sub" / "c.json", cookies)
    assert ck.load_cookie_file(p) == cookies


def _cookie_header(session, url):
    return session.prepare_request(requests.Request("GET", url)).headers.get("Cookie")


def test_context_sends_cookies_only_to_facebook(cookie_file):
    ctx = fgs.FacebookContext(cookies_file=str(cookie_file), policy=make_policy())
    assert "xs=SECRET-XS" in _cookie_header(ctx.session, "https://web.facebook.com/api/graphql/")
    assert "c_user=" in _cookie_header(ctx.session, "https://www.facebook.com/")
    assert _cookie_header(ctx.session, "https://static.xx.fbcdn.net/rsrc.php/x.js") is None
    assert _cookie_header(ctx.session, "https://scontent.xx.fbcdn.net/v/photo.jpg") is None


def test_cookie_file_and_chrome_are_exclusive(cookie_file):
    with pytest.raises(InvalidUsageError):
        fgs.FacebookContext(cookies_file=str(cookie_file), cookies_from_chrome=True)


# ---------------------------------------------------------------------------
# Chrome remote debugging (fake websocket)
# ---------------------------------------------------------------------------


class FakeChromeSocket:
    def __init__(self, contexts):
        self.contexts = contexts  # {context_id or None: [cookies]}
        self.sent = []
        self._pending = []
        self.closed = False

    def settimeout(self, _t):
        pass

    def send(self, text):
        msg = json.loads(text)
        self.sent.append(msg["method"])
        if msg["method"] == "Browser.getVersion":
            result = {
                "product": "Chrome/158.0.8127.108",
                "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
            }
        elif msg["method"] == "Target.getBrowserContexts":
            result = {"browserContextIds": [k for k in self.contexts if k]}
        elif msg["method"] == "Storage.getCookies":
            result = {"cookies": self.contexts.get(msg["params"].get("browserContextId"), [])}
        else:
            raise AssertionError(f"unexpected CDP method {msg['method']}")
        self._pending.append(json.dumps({"id": 999}))  # an unrelated event first
        self._pending.append(json.dumps({"id": msg["id"], "result": result}))

    def recv(self):
        return self._pending.pop(0)

    def close(self):
        self.closed = True


@pytest.fixture
def chrome_dir(tmp_path):
    (tmp_path / "DevToolsActivePort").write_text("9222\n/devtools/browser/abc\n", encoding="utf-8")
    return tmp_path


def _fb(name, value, domain=".facebook.com"):
    return {"name": name, "value": value, "domain": domain, "path": "/", "secure": True, "expires": -1}


def test_read_chrome_session_picks_logged_in_profile(monkeypatch, chrome_dir):
    import websocket

    sock = FakeChromeSocket(
        {
            None: [_fb("datr", "d")],
            "CTX2": [_fb("c_user", "42"), _fb("xs", "x"), _fb("other", "o", ".example.com")],
        }
    )
    seen = {}

    def fake_connect(url, **kw):
        seen["url"] = url
        return sock

    monkeypatch.setattr(websocket, "create_connection", fake_connect)
    session = ck.read_chrome_session(chrome_dir, timeout=5)
    assert seen["url"] == "ws://127.0.0.1:9222/devtools/browser/abc"
    assert sorted(c["name"] for c in session.cookies) == ["c_user", "xs"]
    assert session.product == "Chrome/158.0.8127.108"
    assert set(sock.sent) == {"Browser.getVersion", "Target.getBrowserContexts", "Storage.getCookies"}
    assert sock.closed


def test_read_chrome_session_errors(monkeypatch, tmp_path, chrome_dir):
    import websocket

    with pytest.raises(ChromeCookiesError, match="remote-debugging"):
        ck.read_chrome_session(tmp_path / "no-chrome", timeout=1)

    monkeypatch.setattr(websocket, "create_connection", lambda url, **kw: FakeChromeSocket({None: [_fb("datr", "d")]}))
    with pytest.raises(ChromeCookiesError, match="no Chrome profile"):
        ck.read_chrome_session(chrome_dir, timeout=1)

    def refuse(url, **kw):
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr(websocket, "create_connection", refuse)
    with pytest.raises(ChromeCookiesError, match="could not connect"):
        ck.read_chrome_session(chrome_dir, timeout=1)


def test_context_from_chrome_uses_chrome_identity(monkeypatch, chrome_dir):
    import websocket

    monkeypatch.setattr(
        websocket, "create_connection",
        lambda url, **kw: FakeChromeSocket({None: [_fb("c_user", "42"), _fb("xs", "x")]}),
    )
    ctx = fgs.FacebookContext(cookies_from_chrome=True, chrome_user_data_dir=str(chrome_dir), policy=make_policy())
    assert ctx.login is True
    assert "Chrome/158.0.0.0" in ctx.session.headers["user-agent"]
    assert '"Google Chrome";v="158.0.8127.108"' in ctx.session.headers["sec-ch-ua-full-version-list"]
    assert _cookie_header(ctx.session, "https://web.facebook.com/api/graphql/") == "c_user=42; xs=x"


def test_export_cli(monkeypatch, chrome_dir, tmp_path):
    import websocket

    monkeypatch.setattr(
        websocket, "create_connection",
        lambda url, **kw: FakeChromeSocket({None: [_fb("c_user", "42"), _fb("xs", "x")]}),
    )
    out = tmp_path / "exported.json"
    assert ck.main(["--out", str(out), "--user-data-dir", str(chrome_dir), "--timeout", "1"]) == 0
    assert [c["name"] for c in ck.load_cookie_file(out)] == ["c_user", "xs"]
