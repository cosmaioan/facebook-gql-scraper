"""
Facebook session cookies: load from a JSON file, or read them from the running Chrome.

Reading from Chrome uses Chrome's own remote-debugging switch: tick "Allow remote debugging for
this browser instance" on ``chrome://inspect/#remote-debugging`` once; Chrome then writes
``DevToolsActivePort`` into its user data directory. Each new connection makes Chrome show an
"Allow" dialog, and only after the user clicks it are cookies returned (``Storage.getCookies``).
Nothing else is sent to Chrome: no page is opened or changed.

Only cookies of ``facebook.com`` and its subdomains are kept, each with its own domain, so the
HTTP session never sends them to another host.

Export once to a file (one Allow click), then use the file::

    python -m facebook_gql_scraper.cookies --out facebook_cookies.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional, Union

from .exceptions import ChromeCookiesError, CookiesError

LOGIN_COOKIES = ("c_user", "xs")

PathLike = Union[str, os.PathLike]


def is_facebook_domain(domain: Optional[str]) -> bool:
    d = (domain or "").lstrip(".").lower()
    return d == "facebook.com" or d.endswith(".facebook.com")


def normalize_cookies(raw) -> list[dict]:
    """
    Normalize cookies to ``[{name, value, domain, path, secure, httpOnly, expires}]``.

    Accepts a ``{name: value}`` mapping (domain ``.facebook.com`` is assumed), a Cookie-Editor /
    EditThisCookie export (``expirationDate``) or a Chrome DevTools ``Storage.getCookies`` list
    (``expires``). Cookies of other domains are dropped.
    """
    if isinstance(raw, dict):
        raw = [{"name": k, "value": v} for k, v in raw.items()]
    if not isinstance(raw, list):
        raise CookiesError("cookies must be a JSON list of cookie objects or a {name: value} object")

    out = []
    for c in raw:
        if not isinstance(c, dict) or not isinstance(c.get("name"), str) or not isinstance(c.get("value"), str):
            continue
        domain = c.get("domain") or ".facebook.com"
        if not is_facebook_domain(domain):
            continue
        expires = c.get("expires", c.get("expirationDate"))
        out.append(
            {
                "name": c["name"],
                "value": c["value"],
                "domain": domain,
                "path": c.get("path") or "/",
                "secure": bool(c.get("secure", True)),
                "httpOnly": bool(c.get("httpOnly", False)),
                "expires": int(expires) if isinstance(expires, (int, float)) and expires > 0 else None,
            }
        )
    return out


def require_login(cookies: Iterable[dict]) -> None:
    names = {c["name"] for c in cookies}
    missing = [n for n in LOGIN_COOKIES if n not in names]
    if missing:
        raise CookiesError(f"Facebook login cookies missing: {', '.join(missing)}")


def load_cookie_file(path: PathLike) -> list[dict]:
    """Load and validate Facebook cookies from a JSON file."""
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError as e:
        raise CookiesError(f"Facebook cookies file not found: {path}") from e
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise CookiesError(f"Invalid JSON in cookies file: {path}") from e
    cookies = normalize_cookies(raw)
    require_login(cookies)
    return cookies


def save_cookie_file(path: PathLike, cookies: list[dict]) -> Path:
    """Write cookies as JSON (readable by :func:`load_cookie_file`). The file is a login: keep it private."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(cookies, indent=1), encoding="utf-8")
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    return p


def apply_cookies(session, cookies: list[dict]) -> None:
    """Replace the session's cookies; each keeps its own facebook.com domain and path."""
    session.cookies.clear()
    for c in cookies:
        rest = {"HttpOnly": None} if c.get("httpOnly") else {}
        session.cookies.set(
            c["name"],
            c["value"],
            domain=c["domain"],
            path=c.get("path") or "/",
            secure=bool(c.get("secure", True)),
            expires=c.get("expires"),
            rest=rest,
        )


# ---------------------------------------------------------------------------
# Chrome remote debugging
# ---------------------------------------------------------------------------


@dataclass
class ChromeSession:
    """What was read from Chrome: Facebook cookies and the browser's own identity."""

    cookies: list[dict]
    user_agent: Optional[str] = None
    product: Optional[str] = None  # e.g. "Chrome/158.0.8127.108"


def default_chrome_user_data_dir() -> Path:
    if sys.platform.startswith("win"):
        return Path(os.environ.get("LOCALAPPDATA", "")) / "Google" / "Chrome" / "User Data"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "Google" / "Chrome"
    return Path.home() / ".config" / "google-chrome"


def read_active_port(user_data_dir: PathLike) -> tuple[int, str]:
    f = Path(user_data_dir) / "DevToolsActivePort"
    try:
        lines = f.read_text(encoding="utf-8").split()
        return int(lines[0]), lines[1]
    except FileNotFoundError as e:
        raise ChromeCookiesError(
            f"{f} not found: in Chrome open chrome://inspect/#remote-debugging and tick "
            '"Allow remote debugging for this browser instance"'
        ) from e
    except (IndexError, ValueError) as e:
        raise ChromeCookiesError(f"unreadable {f}") from e


def read_chrome_session(
    user_data_dir: Optional[PathLike] = None,
    *,
    timeout: float = 300,
    host: str = "127.0.0.1",
) -> ChromeSession:
    """
    Read the Facebook cookies (and user agent) of the running Chrome.

    Blocks until the user clicks "Allow" in Chrome's dialog, or ``timeout`` seconds.
    Uses the first browser context (profile) that holds a Facebook login.
    """
    try:
        import websocket  # websocket-client
    except ImportError as e:  # pragma: no cover
        raise ChromeCookiesError("reading cookies from Chrome needs the 'websocket-client' package") from e

    port, path = read_active_port(user_data_dir or default_chrome_user_data_dir())
    url = f"ws://{host}:{port}{path}"
    try:
        ws = websocket.create_connection(url, timeout=timeout, suppress_origin=True)
    except Exception as e:
        raise ChromeCookiesError(
            f"could not connect to Chrome at {host}:{port} (not allowed, Chrome closed, or timed out): {e}"
        ) from e

    counter = 0

    def call(method: str, params: Optional[dict] = None) -> dict:
        nonlocal counter
        counter += 1
        ws.send(json.dumps({"id": counter, "method": method, "params": params or {}}))
        while True:
            msg = json.loads(ws.recv())
            if msg.get("id") == counter:
                if "error" in msg:
                    raise ChromeCookiesError(f"{method}: {msg['error']}")
                return msg.get("result") or {}

    try:
        ws.settimeout(30)
        version = call("Browser.getVersion")
        contexts = [None] + list(call("Target.getBrowserContexts").get("browserContextIds") or [])
        chosen = None
        for ctx in contexts:
            raw = call("Storage.getCookies", {"browserContextId": ctx} if ctx else {}).get("cookies") or []
            cookies = normalize_cookies(raw)
            if any(c["name"] == "c_user" for c in cookies):
                chosen = cookies
                break
    finally:
        ws.close()

    if not chosen:
        raise ChromeCookiesError("no Chrome profile with a Facebook login (c_user cookie) found")
    require_login(chosen)
    return ChromeSession(cookies=chosen, user_agent=version.get("userAgent"), product=version.get("product"))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Export the Facebook cookies of the running Chrome to a JSON file.")
    ap.add_argument("--out", required=True, help="cookie file to write (a login: keep it private)")
    ap.add_argument("--user-data-dir", help="Chrome user data directory (default: the standard one)")
    ap.add_argument("--timeout", type=float, default=300, help="seconds to wait for the Allow click")
    args = ap.parse_args(argv)
    print("Waiting for Chrome: click Allow in the remote-debugging dialog ...", file=sys.stderr, flush=True)
    try:
        session = read_chrome_session(args.user_data_dir, timeout=args.timeout)
    except ChromeCookiesError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    p = save_cookie_file(args.out, session.cookies)
    print(f"wrote {len(session.cookies)} facebook.com cookies to {p}: {sorted(c['name'] for c in session.cookies)}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
