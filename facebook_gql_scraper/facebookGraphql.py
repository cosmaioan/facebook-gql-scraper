import json
import base64
import copy
import logging
import os
import re
from datetime import datetime, timezone, timedelta, date
from importlib import resources
from typing import Optional, Literal
from urllib.parse import quote, parse_qs, urlencode

from . import __version__
from .cookies import apply_cookies, load_cookie_file, read_chrome_session
from .facebookConsolidater import consolidate_jsonl
from .unifiedFacebookParser import parse_facebook_payload, json_default
from .exceptions import (
    DocIdStillInvalidError,
    DtsgTokenStillInvalidError,
    DtsgTokenFetchError,
    LsdTokenFetchError,
    SessionExpiredError,
    SchemaChangedError,
    EmptyNodeError,
    RateLimitExceededError,
    LoginRequiredError,
    InvalidUsageError,
)
from .facebookNoiseRemoval import remove_raw_facebook_json_noise
from .facebookOperationDiscovery import FacebookOperationDiscovery
from .session import GuardedSession, RequestPolicy

logger = logging.getLogger(__name__)

# Chrome version the default headers claim to be. Kept in one place so the User-Agent and the
# client hints (sec-ch-ua) always agree.
DEFAULT_CHROME_VERSION = "152.0.7977.83"

_REDACT_FORM_KEYS = ("fb_dtsg", "lsd", "jazoest", "__user", "av")
_REDACT_HEADERS = ("cookie", "set-cookie", "x-fb-lsd", "authorization", "proxy-authorization")


def _chrome_user_agent(major: str) -> str:
    return (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        f"Chrome/{major}.0.0.0 Safari/537.36"
    )


def _client_hints(full_version: str) -> dict:
    major = full_version.split(".")[0]
    return {
        "sec-ch-ua": f'"Chromium";v="{major}", "Not?A_Brand";v="24", "Google Chrome";v="{major}"',
        "sec-ch-ua-full-version-list": (
            f'"Chromium";v="{full_version}", "Not?A_Brand";v="24.0.0.0", "Google Chrome";v="{full_version}"'
        ),
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-model": '""',
        "sec-ch-ua-platform": '"Windows"',
        "sec-ch-ua-platform-version": '"19.0.0"',
    }


def _load_seed_operations() -> dict:
    """Known GraphQL operations shipped with the package (docId + variables), see operations.json."""
    try:
        text = resources.files(__package__).joinpath("operations.json").read_text(encoding="utf-8")
    except (FileNotFoundError, ModuleNotFoundError):
        return {}
    return json.loads(text).get("operations") or {}


_REDACT_TEXT_PATTERNS = (
    re.compile(r'("(?:token|dtsgToken|async_get_token|USER_ID|ACCOUNT_ID|actorID)"\s*:\s*")[^"]*(")'),
    re.compile(r'(name=\\?"(?:fb_dtsg|lsd|jazoest)\\?" value=\\?")[^"\\]*'),
)


def _redact_text(text: str) -> str:
    """Remove session tokens and the logged-in user's id from a response body kept for debugging."""
    for pattern in _REDACT_TEXT_PATTERNS:
        text = pattern.sub(lambda m: m.group(1) + "<redacted>" + (m.group(2) if m.lastindex and m.lastindex >= 2 else ""), text)
    return text


def _redact_headers(headers) -> dict:
    return {
        k: ("<redacted>" if k.lower() in _REDACT_HEADERS else v)
        for k, v in dict(headers).items()
    }


def _redact_form(body) -> Optional[str]:
    if body is None:
        return None
    if isinstance(body, bytes):
        body = body.decode("utf-8", errors="replace")
    form = parse_qs(body, keep_blank_values=True)
    for key in _REDACT_FORM_KEYS:
        if key in form:
            form[key] = ["<redacted>"]
    return urlencode(form, doseq=True)


class FacebookContext:
    """
    Facebook request context.

    Manages the shared session, cookies, and GraphQL request state.

    Every request goes through a :class:`~facebook_gql_scraper.session.RequestPolicy`: only
    facebook.com / fbcdn.net, one request at a time, 10 s + 0-5 s between facebook.com requests by
    default, no automatic retries except one doc-id rediscovery and one token refresh per call.

    :param cookies_file: Path to a Facebook cookies JSON file (Cookie-Editor export, Chrome
        DevTools list, or ``{name: value}``).
    :param state_file: Optional path where discovered doc ids are cached between runs. ``None``
        (default) keeps them in memory only. The session token is written there only with
        ``persist_token=True``.
    :param user_agent: User-Agent for Facebook requests. Default: the running Chrome's own when
        ``cookies_from_chrome`` is used, else a fixed Chrome on Windows.
    :param proxy: Proxy URL for Facebook requests, e.g. ``http://user:password@host:port``.
        TLS certificates are still verified.
    :param quiet: Log progress messages at DEBUG instead of INFO.
    :param debug: Save request/response data (cookies and tokens redacted) to ``debug_dir``.
    :param debug_dir: Directory for debug files.
    :param cookies_from_chrome: Read the cookies from the running Chrome over its
        remote-debugging endpoint (the user clicks "Allow" in Chrome). See
        :mod:`facebook_gql_scraper.cookies`.
    :param chrome_user_data_dir: Chrome user data directory (default: the standard one).
    :param chrome_timeout: Seconds to wait for the Allow click.
    :param policy: Request policy (spacing, caps). Default :class:`RequestPolicy()`.
    :param bundle_cache_dir: Optional directory to cache Facebook's static JS bundles used by
        doc-id discovery (their URLs are content-hashed).
    :param persist_token: Also store the fb_dtsg session token in ``state_file``.
    """

    def __init__(
        self,
        cookies_file: Optional[str] = None,
        state_file: Optional[str] = None,
        user_agent: Optional[str] = None,
        proxy: Optional[str] = None,
        quiet: bool = False,
        debug: bool = False,
        debug_dir: str = "graphql_debug",
        *,
        cookies_from_chrome: bool = False,
        chrome_user_data_dir: Optional[str] = None,
        chrome_timeout: float = 300,
        policy: Optional[RequestPolicy] = None,
        bundle_cache_dir: Optional[str] = None,
        persist_token: bool = False,
    ):
        if cookies_file and cookies_from_chrome:
            raise InvalidUsageError("use either cookies_file or cookies_from_chrome, not both")

        self.quiet = quiet
        self.debug = debug
        self.debug_dir = debug_dir
        self.login = bool(cookies_file or cookies_from_chrome)

        self._cookies_file = cookies_file
        self._cookies_from_chrome = cookies_from_chrome
        self._chrome_user_data_dir = chrome_user_data_dir
        self._chrome_timeout = chrome_timeout
        self._state_file = state_file
        self._persist_token = persist_token
        self.bundle_cache_dir = bundle_cache_dir

        self.session = GuardedSession(policy)

        chrome_session = None
        if cookies_from_chrome:
            chrome_session = read_chrome_session(chrome_user_data_dir, timeout=chrome_timeout)

        full_version = DEFAULT_CHROME_VERSION
        if user_agent is None and chrome_session and chrome_session.user_agent:
            user_agent = chrome_session.user_agent
            product = chrome_session.product or ""
            if product.startswith("Chrome/"):
                full_version = product.split("/", 1)[1]
        if user_agent is None:
            user_agent = _chrome_user_agent(full_version.split(".")[0])

        headers = {
            "user-agent": user_agent,
            "accept": "*/*",
            "accept-language": "en-GB,en-US;q=0.9,en;q=0.8",
            "cache-control": "no-cache",
            "content-type": "application/x-www-form-urlencoded",
            "origin": "https://web.facebook.com",
            "pragma": "no-cache",
            "priority": "u=1, i",
            "sec-fetch-site": "same-origin",
            "referer": "https://web.facebook.com/",
            "sec-fetch-dest": "empty",
            "sec-fetch-mode": "cors",
        }
        # Client hints only when they can match the user agent's Chrome version.
        m = re.search(r"Chrome/(\d+)", user_agent)
        if m:
            if not full_version.startswith(m.group(1) + "."):
                full_version = f"{m.group(1)}.0.0.0"
            headers.update(_client_hints(full_version))
        self.session.headers.update(headers)

        if proxy:
            self.session.proxies.update({"http": proxy, "https": proxy})

        # --- doc-id caches ---
        self.operations = {}  # { operation_name: {docId, args} } learned or loaded this session
        self._seed_operations = _load_seed_operations()
        self._invalidated_operations = set()
        self._bundle_cache = {}

        self.operation_discovery: FacebookOperationDiscovery = FacebookOperationDiscovery(self)

        # --- csrf token (lazy, refreshed on demand) ---
        self.csrf_token = None

        if self.login:
            self._load_cookies(chrome_session.cookies if chrome_session else None)
        self._load_state()

    def progress(self, message):
        """Progress message: logged at INFO, or DEBUG with quiet=True."""
        logger.log(logging.DEBUG if self.quiet else logging.INFO, message)

    def _load_cookies(self, cookies=None):
        """Load cookies (from Chrome, the cookies file, or the given list) into the session."""
        if cookies is None:
            if self._cookies_from_chrome:
                cookies = read_chrome_session(
                    self._chrome_user_data_dir, timeout=self._chrome_timeout
                ).cookies
            else:
                cookies = load_cookie_file(self._cookies_file)
        apply_cookies(self.session, cookies)

    def _load_state(self):
        """Attempt to load previously-saved state (operations, and fb_dtsg if persisted)."""
        if not self._state_file:
            return
        try:
            with open(self._state_file, "r", encoding="utf-8") as f:
                state = json.load(f)
        except FileNotFoundError:
            return
        except (json.JSONDecodeError, OSError):
            return

        if state.get("version") != __version__:
            logger.info(
                "Discarding cached state: saved with version %r, current is %r",
                state.get("version"),
                __version__,
            )
            return

        self.operations = state.get("operations") or {}
        if self.login and self._persist_token:
            self.csrf_token = state.get("fb_dtsg")

    def _save_state(self):
        """Persist operation doc-ids (and the dtsg token only with persist_token=True)."""
        if not self._state_file:
            return

        state = {
            "version": __version__,
            "operations": self.operations,
        }
        if self.login and self._persist_token:
            state["fb_dtsg"] = self.csrf_token

        with open(self._state_file, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2, ensure_ascii=False)

    def _check_session_dead(self, response) -> bool:
        """Return True if the session is dead, False otherwise."""
        all_headers = response.headers
        set_cookie = all_headers.get("set-cookie", "") or ""

        if ("c_user=deleted" in set_cookie):
           return True
        
        return False

    def _classify_error(self, response) -> Optional[str]:
        """Return 'schema', 'doc_id', or None from a GraphQL error response."""
        try:
            data = json.loads(response.text)
        except json.JSONDecodeError:
            return None
        if not isinstance(data, dict):
            return None

        messages = [
            (err or {}).get("message", "") for err in (data.get("errors") or [])
        ]

        for msg in messages:
            if "missing_required_variable_value" in msg:
                return "schema"
        for msg in messages:
            if "GraphQL document with ID" in msg and "was not found" in msg:
                return "doc_id"
        for msg in messages:
            if "Rate limit exceeded" in msg:
                return "rate_limit"
        for msg in messages:
            if "Unauthorized logged out query" in msg:
                return "login_required"
        # soft failure: HTTP 200, no errors, but the node is null
        if not messages:
            if (
                set(data.keys()) == {"data", "extensions"}
                and data["data"] == {"node": None}
                and data["extensions"].get("is_final") is True
            ):
                return "empty_node"
                
        return None

    def _populate_pv_args(self, record: dict, variables: dict) -> dict:
        """
        Return {pvName: domain} for internal Relay pv args in the discovered
        schema that are not already present in `variables`.

        """
        discovered = record.get("args") or {}
        absent = {}

        for name, domain in discovered.items():
            if not name.startswith("__relay_internal__pv__"):
                continue
            if name in variables:
                continue
            absent[name] = domain

        return absent

    # ------------------------------------------------------------------
    # dtsg handling
    # ------------------------------------------------------------------

    def _get_csrf_token(self) -> str:
        """Return a cached dtsg token, fetching one from www.facebook.com if needed."""
        if self.csrf_token:
            return self.csrf_token

        self.progress("Fetching csrf_token ...")


        if self.login:
            html = self.get("https://www.facebook.com").text
            
            m = re.search(r'"DTSGInitialData",\[\],\{"token":"([^"]+)"', html)

            if not m:
                raise DtsgTokenFetchError("Could not find fb_dtsg")
        else:
            html = self.get("https://www.facebook.com", {
                "sec-fetch-dest": "document",
                "sec-fetch-mode": "navigate",
            }).text

            m = re.search(r'"LSD",\[\],\{"token":"([^"]+)"', html)
            
            if not m:
                raise LsdTokenFetchError("Could not find lsd")
            
        self.csrf_token = m.group(1)
        self._save_state()
        return self.csrf_token

    def _is_csrf_token_invalid(self, response) -> bool:
        """
        Return True if the response says 'Sorry, something went wrong'. (LOGIN)
        Return True if the response says 'Your request couldn't be processed'. (NON LOGIN)
        """
        text = response.text
        if not text.startswith("for (;;);"):
            return False
        try:
            data = json.loads(text.removeprefix("for (;;);"))
        except (json.JSONDecodeError, TypeError):
            return False
        return data.get("errorSummary") in ["Sorry, something went wrong", "Your request couldn't be processed"]

    def _extract_dtsg_from_response(self, response):
        """Return the dtsgToken from an error response, or None."""
        text = response.text
        if not text.startswith("for (;;);"):
            return None
        try:
            data = json.loads(text.removeprefix("for (;;);"))
        except (json.JSONDecodeError, TypeError):
            return None
        return data.get("dtsgToken")

    def _refresh_dtsg_from_response(self, response) -> bool:
        """Try to update the dtsg token from an error response. Returns True on success."""
        token = self._extract_dtsg_from_response(response)
        if token:
            self.csrf_token = token
            self._save_state()
            return True
        return False

    # ------------------------------------------------------------------
    # Doc-id resolution
    # ------------------------------------------------------------------

    def _resolve_doc_id(self, operation_name: str, reference_page_url: str) -> str:
        """
        Return the doc_id for the given operation.

        Order: operations learned this session or loaded from ``state_file``, then the operations
        shipped in ``operations.json``, then discovery from Facebook's JS bundles.
        """
        cached = self.operations.get(operation_name)
        if cached and cached.get("docId"):
            return cached["docId"]

        seed = self._seed_operations.get(operation_name)
        if seed and seed.get("docId") and operation_name not in self._invalidated_operations:
            self.operations[operation_name] = copy.deepcopy(seed)
            return seed["docId"]

        self.progress(f"Discovering doc_id for {operation_name} ...")
        record = self.operation_discovery.discover_operation(reference_page_url, operation_name)

        doc_id = (record or {}).get("docId")
        if not doc_id:
            raise LookupError(
                f"Could not discover {operation_name!r} on {reference_page_url!r}"
            )
        self.operations[operation_name] = record
        self._save_state()
        return doc_id

    def _invalidate_doc_id(self, operation_name: str):
        """Drop a stale doc_id (also the shipped one for this session), and persist."""
        self.operations.pop(operation_name, None)
        self._invalidated_operations.add(operation_name)
        self._save_state()

    def reload_cookies(self):
        """Re-read the cookies (from the cookies file, or from Chrome) into the current session."""
        self._load_cookies()

    def get(self, url, headers=None):
        """
        GET a Facebook HTML page as a browser navigation.

        Not a GraphQL request. Overrides the session's ``Accept`` header so Facebook returns the HTML page instead of an XHR/worker payload.

        :param url: Page URL to fetch.
        :type url: str
        :return: The HTTP response.
        :rtype: requests.Response
        """
        headers = dict(headers or {})
        headers["accept"] = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"

        response = self.session.get(url, headers=headers)

        if self.debug:
            self.debug_response(response=response)

        if self._check_session_dead(response):
            raise SessionExpiredError("Facebook Cookies are expired.")

        return response

    def post(self, url, *, data=None, headers=None):
        """Generic HTTP POST."""
        data = dict(data or {})
        data["__comet_req"] = 15
        data["__a"] = 1

        return self.session.post(url, data=data, headers=headers)

    def post_graphql(self, operation_name, reference_page_url, variables, _retried_count=0):
        """
        Send a GraphQL request for the given operation.

        Looks up the doc_id (from cache, operations.json or discovery) and sends the variables.
        At most one recovery per call: a doc-id rediscovery or a fb_dtsg refresh. An empty node,
        rate limit, login wall or schema change raises at once; nothing else is retried.
        """

        doc_id = self._resolve_doc_id(operation_name, reference_page_url)

        record = self.operations.get(operation_name) or {}
        pv_to_add = self._populate_pv_args(record, variables)

        for name, domain in pv_to_add.items():
            variables[name] = domain[0] if domain else None

        payload = {
            "doc_id": doc_id,
            "variables": json.dumps(variables),
        }

        csrf_token = self._get_csrf_token()
        if self.login:
            payload["fb_dtsg"] = csrf_token

        self.progress(f"GraphQL request {operation_name}")

        response = self.post(
            "https://web.facebook.com/api/graphql/", data=payload
        )

        if self.debug:
            self.debug_response(response, operation_name, doc_id)

        if self.login and self._check_session_dead(response):
            raise SessionExpiredError("Facebook Cookies are expired.")

        reason = self._classify_error(response)

        if reason == "schema":
            logger.error(
                "GraphQL schema changed for %s — variables no longer match",
                operation_name,
            )
            raise SchemaChangedError(
                f"Facebook GraphQL schema for {operation_name!r} required variables no longer match. "
                f"Update operations.json / the operation's variables."
            )

        if reason == "doc_id":
            if _retried_count >= 1:
                raise DocIdStillInvalidError(
                    f"'{operation_name}' doc id still invalid after re-discovery."
                )
            self.progress(f"Facebook rotated the doc_id of {operation_name}. Re-discovering ...")
            self._invalidate_doc_id(operation_name)
            return self.post_graphql(
                operation_name, reference_page_url, variables, _retried_count=_retried_count + 1
            )

        if reason == "rate_limit":
            raise RateLimitExceededError("Facebook rate limit exceeded.")

        if reason == "login_required":
            raise LoginRequiredError(
                "Login required: Facebook restricts access to this data to authenticated users."
            )

        if self._is_csrf_token_invalid(response):
            if _retried_count >= 1:
                if self.login:
                    raise DtsgTokenStillInvalidError("still invalid after using a new fb_dtsg token.")
                raise LsdTokenFetchError("Facebook still rejects the lsd token after one refresh.")

            self.csrf_token = None
            if self.login:
                self.progress("Refreshing fb_dtsg token ...")
                refreshed = self._refresh_dtsg_from_response(response)
                if not refreshed and self._get_csrf_token() is None:
                    raise DtsgTokenFetchError("Failed to refetch a new fb_dtsg token.")

            return self.post_graphql(
                operation_name, reference_page_url, variables, _retried_count=_retried_count + 1
            )

        if reason == "empty_node":
            raise EmptyNodeError(
                f"'{operation_name}' returned an empty node (possible soft block or transient error); "
                f"not retried."
            )

        return response

    def post_ajax_navigation(self, user_id, collection_name):
        """POST to a Facebook /ajax/navigation endpoint"""
        data = {
            "route_url": f"/profile.php?id={user_id}&sk={collection_name}",
            "lsd": self.csrf_token
        }

        response = self.post("https://web.facebook.com/ajax/navigation/", data=data)
        if self.debug:
            self.debug_response(response=response)
        return response

    def parse_graphql_response(self, raw):
        obj = consolidate_jsonl(raw)

        if obj is None:
            return None

        parsed = parse_facebook_payload(obj)

        if parsed is None:
            return None

        return parsed

    # ------------------------------------------------------------------
    # Debug saving (cookies, tokens and Set-Cookie headers are redacted)
    # ------------------------------------------------------------------

    def _debug_request(self, response, variables=None) -> dict:
        req = response.request
        data = {
            "url": req.url,
            "method": req.method,
            "headers": _redact_headers(req.headers),
            "body": _redact_form(req.body) if req.body else None,
        }
        if variables is not None:
            data["variables"] = variables
        return data

    def debug_response(self, response, operation_name=None, doc_id=None):
        """Save a response with its request (cookies and tokens redacted) to ``debug_dir``."""

        get_debug_dir = os.path.join(self.debug_dir, "GET")
        post_debug_dir = os.path.join(self.debug_dir, "POST")
        os.makedirs(get_debug_dir, exist_ok=True)
        os.makedirs(post_debug_dir, exist_ok=True)

        if operation_name is None and doc_id is None:
            debug_data = {
                "request": self._debug_request(response),
                "response": {
                    "status_code": response.status_code,
                    "reason": response.reason,
                    "url": response.url,
                    "headers": _redact_headers(response.headers),
                    "body": _redact_text(response.text),
                },
            }
            filepath = os.path.join(get_debug_dir, f"{quote(response.request.url, safe='')[:50]}.json")
            with open(filepath, "w", encoding="utf-8") as f:
                json.dump(debug_data, f, indent=2, ensure_ascii=False, default=json_default)
            return

        with open(os.path.join(post_debug_dir, f"{operation_name}_{doc_id}_raw.txt"), "w", encoding="utf-8") as f:
            f.write(_redact_text(response.text))

        post_data = response.request.body or ""
        if isinstance(post_data, bytes):
            post_data = post_data.decode("utf-8", errors="replace")
        variables_raw = parse_qs(post_data, keep_blank_values=True).get("variables", [None])[0]
        try:
            variables = json.loads(variables_raw) if variables_raw else None
        except json.JSONDecodeError:
            variables = variables_raw

        consolidated_json = consolidate_jsonl(response.text)
        with open(os.path.join(post_debug_dir, f"{operation_name}_{doc_id}_consolidated.json"), "w", encoding="utf-8") as f:
            json.dump(consolidated_json, f, indent=2, ensure_ascii=False)

        parsed = None
        if consolidated_json is not None:
            noise_removed_json = remove_raw_facebook_json_noise(consolidated_json)
            with open(os.path.join(post_debug_dir, f"{operation_name}_{doc_id}_cleaned.json"), "w", encoding="utf-8") as f:
                json.dump(noise_removed_json, f, indent=2, ensure_ascii=False)
            try:
                parsed = parse_facebook_payload(consolidated_json)
            except Exception as e:
                logger.info("Parse failed: %s", e)
        else:
            logger.warning("Failed to consolidate (%s); saving request/response only.", operation_name)

        debug_data = {
            "request": self._debug_request(response, variables),
            "response": {
                "status_code": response.status_code,
                "reason": response.reason,
                "url": response.url,
                "headers": _redact_headers(response.headers),
                "parsed": parsed,
            },
        }
        filepath_parsed = os.path.join(post_debug_dir, f"{operation_name}_{doc_id}_parsed.json")
        with open(filepath_parsed, "w", encoding="utf-8") as f:
            json.dump(debug_data, f, indent=2, ensure_ascii=False, default=json_default)

        logger.info("GraphQL debug data saved: %s", filepath_parsed)


class FacebookGraphQL:
    OPERATION_NAME: str = None
    REFERENCE_PAGE_URL: str = None
    VARIABLES: dict = None

    def __init__(self, context: FacebookContext):
        self.context = context

    def send(self, variables):
        return self.context.post_graphql(
            operation_name=self.OPERATION_NAME,
            reference_page_url=self.REFERENCE_PAGE_URL,
            variables=variables,
        )


class ProfileCometAboutAppSectionQueryGraphQL(FacebookGraphQL):
    """Profile About tab — sections and collections for a user's About page."""

    OPERATION_NAME = "ProfileCometAboutAppSectionQuery"
    REFERENCE_PAGE_URL = "https://www.facebook.com/ajax/bootloader-endpoint/?modules=ProfileCometAboutTabRoot.react"

    VARIABLES = {
        "appSectionFeedKey": None,
        "collectionToken": None,
        "pageID": None,
        "rawSectionToken": None,
        "scale": 1,
        "sectionToken": None,
        "showReactions": True,
        "userID": None,
    }

    def send(self, userId: str, sectionToken: str, collectionToken: str):
        variables = dict(self.VARIABLES)
        variables["userID"] = userId
        variables["pageID"] = userId
        variables["sectionToken"] = sectionToken
        variables["collectionToken"] = collectionToken
        return super().send(variables)


class ProfileCometHeaderQueryGraphQL(FacebookGraphQL):
    """
    Profile header — basic profile info and the collection IDs used to
    navigate the user's profile tabs (About, Followers, Photos, Reels, etc.).
    """

    OPERATION_NAME = "ProfileCometHeaderQuery"
    REFERENCE_PAGE_URL = "https://www.facebook.com/ajax/bootloader-endpoint/?modules=ProfileCometHeader.react"

    VARIABLES = {
        "isViewingSelf": False,
        "scale": 1,
        "selectedID": None,
        "selectedSpaceType": "profile",
        "shouldUseFXIMProfilePicEditor": False,
        "userID": None,
    }

    def send(self, userId: str):
        variables = dict(self.VARIABLES)
        variables["userID"] = userId
        variables["selectedID"] = userId
        return super().send(variables)


class ProfileCometAppCollectionListRendererPaginationQueryGraphQL(FacebookGraphQL):
    """Timeline app collection — followers, followees, friends, or photos, paginated."""

    OPERATION_NAME = (
        "ProfileCometAppCollectionListRendererPaginationQuery"
    )
    REFERENCE_PAGE_URL = "https://www.facebook.com/ajax/bootloader-endpoint/?modules=ProfileCometAppCollectionListRenderer.react"

    VARIABLES = {
        "count": 8,
        "cursor": None,
        "scale": 1,
        "search": None,
        "id": None,
    }

    def send(self, collectionId: str, cursor: str = None):
        variables = dict(self.VARIABLES)
        variables["id"] = collectionId
        variables["cursor"] = cursor
        return super().send(variables)


class ProfileCometAppCollectionReelsRendererPaginationQueryGraphQL(FacebookGraphQL):
    """Timeline app collection — reels with fuller video metadata, paginated."""

    OPERATION_NAME = (
        "ProfileCometAppCollectionReelsRendererPaginationQuery"
    )
    REFERENCE_PAGE_URL = "https://www.facebook.com/ajax/bootloader-endpoint/?modules=ProfileCometAppCollectionReelsRenderer.react"

    VARIABLES = {
        "count": 10,
        "cursor": None,
        "renderLocation": None,
        "scale": 1,
        "useDefaultActor": False,
        "id": None,
    }

    def send(self, collectionId: str, cursor: str = None):
        variables = dict(self.VARIABLES)
        variables["id"] = collectionId
        variables["cursor"] = cursor
        return super().send(variables)

class ProfileCometDirectoryAuthenticityModalQueryGraphQL(FacebookGraphQL):
    """Page Details"""

    OPERATION_NAME = (
        "ProfileCometDirectoryAuthenticityModalQuery"
    )
    REFERENCE_PAGE_URL = "https://www.facebook.com/ajax/bootloader-endpoint/?modules=ProfileCometDirectoryHeaderTopRow.react"

    VARIABLES = {
        "scale": 1,
        "userID": None,
    }

    def send(self, userId: str):
        variables = dict(self.VARIABLES)
        variables["userID"] = userId
        return super().send(variables)

class ProfileCometTimelineFeedRefetchQueryGraphQL(FacebookGraphQL):
    """Profile timeline — the user's own posts, paginated."""

    OPERATION_NAME = "ProfileCometTimelineFeedRefetchQuery"
    REFERENCE_PAGE_URL = "https://www.facebook.com/ajax/bootloader-endpoint/?modules=ProfileCometTimeline.react"

    VARIABLES = {
        "afterTime": None,
        "beforeTime": None,
        "count": 2,
        "cursor": None,
        "feedLocation": "TIMELINE",
        "feedbackSource": 0,
        "focusCommentID": None,
        "id": None,
        "memorializedSplitTimeFilter": None,
        "omitPinnedPost": True,
        "postedBy": {"group": "OWNER"},
        "privacy": None,
        "privacySelectorRenderLocation": "COMET_STREAM",
        "referringStoryRenderLocation": None,
        "renderLocation": "timeline",
        "run_with_continuation_key": True,
        "scale": 1,
        "stream_count": 1,
        "taggedInOnly": None,
        "trackingCode": None,
        "useDefaultActor": False,
    }

    def send(
        self,
        userId: str,
        cursor: str = None,
        afterTime: str = None,
        beforeTime: str = None,
    ):
        variables = dict(self.VARIABLES)
        variables["id"] = userId
        variables["cursor"] = cursor
        if afterTime is not None:
            dt = datetime.strptime(afterTime, "%Y-%m-%d %H:%M:%S").replace(
                tzinfo=timezone.utc
            )
            variables["afterTime"] = int(dt.timestamp())
        if beforeTime is not None:
            dt = datetime.strptime(beforeTime, "%Y-%m-%d %H:%M:%S").replace(
                tzinfo=timezone.utc
            )
            variables["beforeTime"] = int(dt.timestamp())
        return super().send(variables)


class CometSinglePostDialogContentQueryGraphQL(FacebookGraphQL):
    """Single post detail — full post content, comments, reactions."""

    OPERATION_NAME = "CometSinglePostDialogContentQuery"
    REFERENCE_PAGE_URL = "https://www.facebook.com/ajax/bootloader-endpoint/?modules=CometSinglePostDialogContent.react"
    VARIABLES = {
        "feedbackSource": 2,
        "feedLocation": "POST_PERMALINK_DIALOG",
        "focusCommentID": None,
        "privacySelectorRenderLocation": "COMET_STREAM",
        "renderLocation": "permalink",
        "referringStoryRenderLocation": None,
        "scale": 1,
        "shouldChangeNodeFieldName": True,
        "storyID": None,
        "useDefaultActor": False,
    }

    def send(self, postId: str, postType: Literal["user_post", "group_post"]= "user_post", userId: str = "1"):
        variables = dict(self.VARIABLES)
        if postType == "user_post":
            story_id = f"S:_I{userId}:{postId}:{postId}"
            variables["referringStoryRenderLocation"] = "timeline"
        elif postType == "group_post":
            story_id = f"S:_I{userId}:VK:{postId}"
            variables["referringStoryRenderLocation"] = "group"
        else:
            raise ValueError(f"Unknown post type: {postType!r}")
        variables["storyID"] = base64.b64encode(story_id.encode()).decode()
        return super().send(variables)


class CommentsListComponentsPaginationQueryGraphQL(FacebookGraphQL):
    """Post comments — top-level comments, paginated."""

    OPERATION_NAME = "CommentsListComponentsPaginationQuery"
    REFERENCE_PAGE_URL = "https://www.facebook.com/ajax/bootloader-endpoint/?modules=CometUFICommentListRendererForCommentsAPIMediaViewer.react"

    VARIABLES = {
        "commentsAfterCount": None,
        "commentsAfterCursor": None,
        "commentsBeforeCount": None,
        "commentsBeforeCursor": None,
        "commentsIntentToken": "REVERSE_CHRONOLOGICAL_UNFILTERED_INTENT_V1",
        "feedLocation": "POST_PERMALINK_DIALOG",
        "focusCommentID": None,
        "id": None,
        "scale": 1,
        "targetDialect": None,
        "useDefaultActor": False,
    }

    def send(self, feedbackId: str, commentsAfterCursor: str = None):
        variables = dict(self.VARIABLES)
        variables = dict(self.VARIABLES)
        variables["id"] = feedbackId
        if commentsAfterCursor is not None:
            variables["commentsAfterCount"] = -1
            variables["commentsAfterCursor"] = commentsAfterCursor
        return super().send(variables)


class Depth1CommentsListPaginationQueryGraphQL(FacebookGraphQL):
    """Comment replies — first-level replies to a comment, paginated."""

    OPERATION_NAME = "Depth1CommentsListPaginationQuery"
    REFERENCE_PAGE_URL = "https://www.facebook.com/ajax/bootloader-endpoint/?modules=CometUFICommentListRendererForCommentsAPIMediaViewer.react"
    VARIABLES = {
        "clientKey": None,
        "expansionToken": None,
        "feedLocation": "POST_PERMALINK_DIALOG",
        "focusCommentID": None,
        "id": None,
        "repliesAfterCount": None,
        "repliesAfterCursor": None,
        "repliesBeforeCount": None,
        "repliesBeforeCursor": None,
        "scale": 1,
        "useDefaultActor": False,
    }

    def send(
        self,
        feedbackId: str,
        expansionToken: str,
        repliesAfterCursor: str = None,
    ):
        variables = dict(self.VARIABLES)
        variables["id"] = feedbackId
        variables["expansionToken"] = expansionToken
        if repliesAfterCursor is not None:
            variables["repliesAfterCount"] = -1
            variables["repliesAfterCursor"] = repliesAfterCursor
        return super().send(variables)


class CometUFIReactionsDialogTabContentRefetchQueryGraphQL(FacebookGraphQL):
    """Post and comment reactors — list of users who reacted, paginated."""

    OPERATION_NAME = (
        "CometUFIReactionsDialogTabContentRefetchQuery"
    )
    REFERENCE_PAGE_URL = "https://www.facebook.com/ajax/bootloader-endpoint/?modules=CometUFIReactionsDialog.react"

    VARIABLES = {
        "count": 10,
        "cursor": None,
        "feedbackTargetID": None,
        "id": None,
        "reactionID": None,
        "scale": 1,
    }

    def send(
        self,
        feedbackId: str,
        reactionID: str = None,
        cursor: str = None,
    ):
        variables = dict(self.VARIABLES)
        variables["feedbackTargetID"] = feedbackId
        variables["id"] = feedbackId
        if reactionID is not None:
            variables["reactionID"] = reactionID
        if cursor is not None:
            variables["cursor"] = cursor
        return super().send(variables)


class CometHovercardQueryRendererQueryGraphQL(FacebookGraphQL):
    """Profile or group hovercard — lightweight summary card."""

    OPERATION_NAME = "CometHovercardQueryRendererQuery"
    REFERENCE_PAGE_URL = "https://www.facebook.com/ajax/bootloader-endpoint/?modules=CometHovercardQueryRenderer.react"

    VARIABLES = {
        "actionBarRenderLocation": "WWW_COMET_HOVERCARD",
        "context": "GROUP",
        "entityID": None,
        "groupID": None,
        "scale": 1,
    }

    def send(self, groupId: str):
        variables = dict(self.VARIABLES)
        variables["entityID"] = groupId
        variables["groupID"] = groupId
        return super().send(variables)


class CometGroupAboutRootQueryGraphQL(FacebookGraphQL):
    """Group About page — description, privacy, member count, created time."""

    OPERATION_NAME = "CometGroupAboutRootQuery"
    REFERENCE_PAGE_URL = "https://www.facebook.com/ajax/bootloader-endpoint/?modules=CometGroupAboutRoot.react"

    VARIABLES = {"groupID": None, "scale": 1}

    def send(self, groupId: str):
        variables = dict(self.VARIABLES)
        variables["groupID"] = groupId
        return super().send(variables)


class GroupsCometFeedRegularStoriesPaginationQueryGraphQL(FacebookGraphQL):
    """Group timeline — posts within a group, paginated."""

    OPERATION_NAME = (
        "GroupsCometFeedRegularStoriesPaginationQuery"
    )
    REFERENCE_PAGE_URL = "https://www.facebook.com/ajax/bootloader-endpoint/?modules=CometGroupDiscussionRoot.Success.react"

    VARIABLES = {
        "count": 3,
        "cursor": None,
        "feedLocation": "GROUP",
        "feedType": "DISCUSSION",
        "feedbackSource": 0,
        "filterTopicId": None,
        "focusCommentID": None,
        "id": None,
        "privacySelectorRenderLocation": "COMET_STREAM",
        "referringStoryRenderLocation": None,
        "renderLocation": "group",
        "scale": 1,
        "sortingSetting": "CHRONOLOGICAL",
        "stream_initial_count": 1,
        "useDefaultActor": False,
        "youthIntegrityHostID": None,
    }

    def send(self, groupId: str, cursor: str, sortingSetting: str = "CHRONOLOGICAL"):
        variables = dict(self.VARIABLES)
        variables["id"] = groupId
        variables["youthIntegrityHostID"] = groupId
        variables["sortingSetting"] = sortingSetting
        variables["cursor"] = cursor
        return super().send(variables)


class GroupsCometMembersPageNewMembersSectionRefetchQueryGraphQL(FacebookGraphQL):
    """Group members — list of members, paginated."""

    OPERATION_NAME = (
        "GroupsCometMembersPageNewMembersSectionRefetchQuery"
    )
    REFERENCE_PAGE_URL = "https://www.facebook.com/ajax/bootloader-endpoint/?modules=GroupsCometMembersSummaryTwoColumnWrapper.react"

    VARIABLES = {
        "count": 10,
        "cursor": None,
        "groupID": None,
        "id": None,
        "recruitingGroupFilterNonCompliant": False,
        "scale": 1,
    }

    def send(self, groupId: str, cursor: str = None):
        variables = dict(self.VARIABLES)
        variables["groupID"] = groupId
        variables["id"] = groupId
        variables["cursor"] = cursor
        return super().send(variables)


class SearchCometResultsPaginatedResultsQueryGraphQL(FacebookGraphQL):
    """Facebook SERP — profiles, posts, and groups matching a search query, paginated."""

    OPERATION_NAME = "SearchCometResultsPaginatedResultsQuery"
    REFERENCE_PAGE_URL = "https://www.facebook.com/ajax/bootloader-endpoint/?modules=SearchCometResultsInitialResults.react"

    VARIABLES = {
        "allow_streaming": False,
        "args": {
            "callsite": "COMET_GLOBAL_SEARCH",
            "config": {
                "exact_match": False,
                "high_confidence_config": None,
                "intercept_config": None,
                "sts_disambiguation": None,
                "watch_config": None,
            },
            "context": {"bsid": None, "tsid": None},
            "experience": {
                "client_defined_experiences": ["ADS_PARALLEL_FETCH"],
                "encoded_server_defined_params": None,
                "fbid": None,
                "type": "PEOPLE_TAB",
            },
            "filters": [],
            "text": None,
        },
        "count": 5,
        "cursor": None,
        "feedLocation": "SEARCH",
        "feedbackSource": 23,
        "fetch_filters": True,
        "focusCommentID": None,
        "locale": None,
        "privacySelectorRenderLocation": "COMET_STREAM",
        "referringStoryRenderLocation": None,
        "renderLocation": "search_results_page",
        "scale": 1,
        "stream_initial_count": 0,
        "useDefaultActor": False,
    }

    def send(
        self,
        text: str = "",
        filter_type: str = "all",
        exact_match: bool = False,
        cursor: str = None,
    ):
        variables = dict(self.VARIABLES)
        exp_type = "GLOBAL_SEARCH"
        filters = []
        if filter_type == "profile":
            exp_type = "PEOPLE_TAB"
        elif filter_type == "group":
            exp_type = "GROUPS_TAB"
        elif filter_type == "page":
            exp_type = "PAGES_TAB"
        elif filter_type == "post":
            filters = ['{"name":"merged_public_posts","args":""}']
        variables["args"] = {
            **self.VARIABLES["args"],
            "config": {**self.VARIABLES["args"]["config"], "exact_match": exact_match},
            "experience": {**self.VARIABLES["args"]["experience"], "type": exp_type},
            "filters": filters,
            "text": text,
        }
        variables["cursor"] = cursor
        return super().send(variables)


class CometMarketplaceSearchContentPaginationQueryGraphQL(FacebookGraphQL):
    """Marketplace search — listings matching a query, paginated."""

    OPERATION_NAME = (
        "CometMarketplaceSearchContentPaginationQuery"
    )
    REFERENCE_PAGE_URL = "https://www.facebook.com/ajax/bootloader-endpoint/?modules=CometMarketplaceSearchContent.react"
    VARIABLES = {
        "count": 24,
        "cursor": None,
        "params": {
            "bqf": {"callsite": "COMMERCE_MKTPLACE_WWW", "query": None},
            "browse_request_params": {
                "commerce_enable_local_pickup": True,
                "commerce_enable_shipping": True,
                "commerce_search_and_rp_available": True,
                "commerce_search_and_rp_category_id": [],
                "commerce_search_and_rp_condition": None,
                "commerce_search_and_rp_ctime_days": None,
                "filter_location_latitude": 35.656091,
                "filter_location_longitude": 139.736009,
                "filter_price_lower_bound": 0,
                "filter_price_upper_bound": 214748364700,
                "filter_radius_km": 500,
            },
            "custom_request_params": {
                "browse_context": None,
                "contextual_filters": [],
                "referral_code": None,
                "referral_ui_component": None,
                "saved_search_strid": None,
                "search_vertical": "C2C",
                "seo_url": None,
                "serp_landing_settings": {"virtual_category_id": ""},
                "surface": "SEARCH",
                "virtual_contextual_filters": [],
            },
        },
        "scale": 1,
    }

    def send(
        self,
        query: str,
        cursor: str = None,
        is_stock_available: bool = True,
        filter_location_latitude: float = 40.7128,
        filter_location_longitude: float = -74.0060,
        filter_price_lower_bound: int = 0,
        filter_price_upper_bound: int = 2147483647,
        filter_radius_km: int = 500,
        item_condition: str = None,  # new, used_like_new, used_good, used_fair,
        last_n_days: int = None,
        sort_by: str = None,  # PRICE_DESCEND, PRICE_ASCEND, CREATION_TIME_DESCEND, DISTANCE_ASCEND
    ):

        commerce_search_and_rp_ctime_days = None
        if last_n_days:
            today_utc = datetime.now(timezone.utc).date()
            ids = [
                (today_utc - timedelta(days=i) - date(1970, 1, 1)).days
                for i in range(last_n_days + 1)
            ]
            commerce_search_and_rp_ctime_days = ";".join(str(i) for i in ids)

        variables = dict(self.VARIABLES)
        variables["cursor"] = cursor
        variables["params"] = {
            **self.VARIABLES["params"],
            "bqf": {
                **self.VARIABLES["params"]["bqf"],
                "query": query,
            },
            "browse_request_params": {
                **self.VARIABLES["params"]["browse_request_params"],
                "commerce_search_and_rp_available": is_stock_available,
                "commerce_search_and_rp_condition": item_condition,
                "commerce_search_and_rp_ctime_days": commerce_search_and_rp_ctime_days,
                "filter_location_latitude": filter_location_latitude,
                "filter_location_longitude": filter_location_longitude,
                "filter_price_lower_bound": filter_price_lower_bound * 100,
                "filter_price_upper_bound": filter_price_upper_bound * 100,
                "filter_radius_km": filter_radius_km,
            },
        }
        if sort_by is not None:
            variables["params"]["browse_request_params"]["commerce_search_sort_by"] = (
                sort_by
            )

        return super().send(variables)


class MarketplacePDPContainerQueryGraphQL(FacebookGraphQL):
    """Marketplace product details page — listing fields and seller context."""

    OPERATION_NAME = "MarketplacePDPContainerQuery"
    REFERENCE_PAGE_URL = "https://www.facebook.com/ajax/bootloader-endpoint/?modules=MarketplacePDPContainer.react"

    VARIABLES = {
        "enableJobEmployerActionBar": False,
        "enableJobSeekerActionBar": False,
        "feedbackSource": 56,
        "feedLocation": "MARKETPLACE_MEGAMALL",
        "referralCode": "null",
        "referralSurfaceString": "search",
        "scale": 1,
        "shouldFetchLoggedOutSimilarListings": False,
        "targetId": None,
        "useDefaultActor": False,
    }

    def send(self, marketListingId: str):
        variables = dict(self.VARIABLES)
        variables["targetId"] = marketListingId
        return super().send(variables)


class MarketplacePDPC2CMediaViewerWithImagesQueryGraphQL(FacebookGraphQL):
    """Marketplace PDP media — photos and videos for a listing."""

    OPERATION_NAME = (
        "MarketplacePDPC2CMediaViewerWithImagesQuery"
    )
    REFERENCE_PAGE_URL = "https://www.facebook.com/ajax/bootloader-endpoint/?modules=MarketplacePDPPartnerListingComponent.react"

    VARIABLES = {"targetId": None}

    def send(self, marketListingId: str):
        variables = dict(self.VARIABLES)
        variables["targetId"] = marketListingId
        return super().send(variables)


class CometPhotoRootContentQueryGraphQL(FacebookGraphQL):
    """Media Post Details"""

    OPERATION_NAME = (
        "CometPhotoRootContentQuery"
    )
    REFERENCE_PAGE_URL = "https://www.facebook.com/ajax/bootloader-endpoint/?modules=CometPhotoRootContent.react"

    VARIABLES = {
        "feedbackSource": 65,
        "feedLocation": "COMET_MEDIA_VIEWER",
        "privacySelectorRenderLocation": "COMET_MEDIA_VIEWER",
        "renderLocation": "comet_media_viewer",
        "useDefaultActor": False,
        "isMediaset": True,
        "mediasetToken": None,
        "nodeID": None,
        "scale": 1,
        "focusCommentID": None,
        "glbFileURIHackToRenderAs3D_DO_NOT_USE": None,
    }

    def send(self, mediaPostId: str, postId: str = None):
        variables = dict(self.VARIABLES)
        variables["nodeID"] = mediaPostId
        if postId:
            variables["mediasetToken"] = f"pcb.{postId}"
        return super().send(variables)


class GroupsCometMediaPhotosTabGridQueryGraphQL(FacebookGraphQL):
    """Media Post Details"""

    OPERATION_NAME = (
        "GroupsCometMediaPhotosTabGridQuery"
    )
    REFERENCE_PAGE_URL = "https://www.facebook.com/ajax/bootloader-endpoint/?modules=GroupsCometPhotosRootQueryContainer.react"

    VARIABLES = {
        "count": 65,
        "cursor": None,
        "scale": 1,
        "id": None,
    }

    def send(self, groupId: str, cursor: str = None):
        variables = dict(self.VARIABLES)
        variables["id"] = groupId
        variables["cursor"] = cursor
        return super().send(variables)


class GroupsCometMediaVideosTabGridQueryGraphQL(FacebookGraphQL):
    """Media Post Details"""

    OPERATION_NAME = (
        "GroupsCometMediaVideosTabGridQuery"
    )
    REFERENCE_PAGE_URL = "https://www.facebook.com/ajax/bootloader-endpoint/?modules=GroupsCometVideosRootQueryContainer.react"

    VARIABLES = {
        "count": 65,
        "cursor": None,
        "scale": 1,
        "id": None,
    }

    def send(self, groupId: str, cursor: str = None):
        variables = dict(self.VARIABLES)
        variables["id"] = groupId
        variables["cursor"] = cursor
        return super().send(variables)

class AdLibraryMobileFocusedStateProviderRefetchQueryGraphQL(FacebookGraphQL):
    """Page Info"""

    OPERATION_NAME = (
        "AdLibraryMobileFocusedStateProviderRefetchQuery"
    )
    REFERENCE_PAGE_URL = "https://www.facebook.com/ajax/bootloader-endpoint/?modules=AdLibraryFoundationRoot.react"

    VARIABLES = {
        "activeStatus": "ALL", # ALL, ACTIVE , INACTIVE
        "adType": "ALL",
        "audienceTimeframe": "LAST_7_DAYS",
        "bylines": [],
        "collationToken": None,
        "contentLanguages": [],
        "countries": ["ALL"],
        "country": "ALL",
        "deeplinkAdID": None,
        "excludedIDs": [],
        "fetchPageInfo": True,
        "fetchSharedDisclaimers": True,
        "hasDeeplinkAdID": False,
        "isAboutTab": True,
        "isAudienceTab": False,
        "isLandingPage": False,
        "isTargetedCountry": False,
        "location": None,
        "mediaType": "ALL", # VIDEO, IMAGE, MEME, IMAGE_AND_MEME, NONE 
        "multiCountryFilterMode": None,
        "pageIDs": [],
        "potentialReachInput": [],
        "publisherPlatforms": [],
        "queryString": "",
        "regions": [],
        "searchType": None,
        "sessionID": None,
        "sortData": None,
        "source": None,
        "startDate": None,
        "v": None,
        "viewAllPageID": "0",
    }

    def send(self, query: str = "", pageId: str= "0", filter_active_status: str = "ALL", filter_country: str = "ALL", from_date: str = None, to_date: str = None, deeplinkAdID: str = None):
        variables = dict(self.VARIABLES)
        ## page info
        variables["viewAllPageID"] = pageId

        ## single ad
        if deeplinkAdID:
            variables["hasDeeplinkAdID"] = True
            variables["deeplinkAdID"] = deeplinkAdID

        ## page's ads info
        # ---- Resolve dates ----
        startDate = None
        if to_date is not None or  from_date is not None: 
            
            if to_date is None:
                to_date = date.today().isoformat()

            if from_date is None:
                to_dt = date.fromisoformat(to_date)
                try:
                    from_date = to_dt.replace(year=to_dt.year - 7).isoformat()
                except ValueError:  # Feb 29 -> non-leap year
                    from_date = to_dt.replace(year=to_dt.year - 7, day=28).isoformat()

            startDate = {
                "max": to_date,
                "min": from_date,
            }   
            
        variables["queryString"] = query
        variables["activeStatus"] = filter_active_status
        variables["countries"] = [filter_country]
        variables["country"] = filter_country
        variables["startDate"] = startDate

        return super().send(variables)


class AdLibrarySearchPaginationQueryGraphQL(FacebookGraphQL):
    """Advertisement Pagniated Search"""

    OPERATION_NAME = (
        "AdLibrarySearchPaginationQuery"
    )
    REFERENCE_PAGE_URL = "https://www.facebook.com/ajax/bootloader-endpoint/?modules=AdLibraryFoundationRoot.react"

    VARIABLES = {
        "activeStatus": "ACTIVE",
        "adType": "ALL",
        "bylines": [],
        "collationToken": None,
        "contentLanguages": [],
        "countries": ["ALL"],
        "cursor": None,
        "excludedIDs": [],
        "first": 30,
        "isTargetedCountry": False,
        "location": None,
        "mediaType": "ALL",
        "multiCountryFilterMode": None,
        "pageIDs": [],
        "potentialReachInput": [],
        "publisherPlatforms": [],
        "queryString": None,
        "regions": [],
        "searchType": "KEYWORD_UNORDERED",
        "sessionID": None,
        "sortData": {
            "direction": "DESCENDING",
            "mode": "SORT_BY_TOTAL_IMPRESSIONS",
        },
        "source": "NAV_HEADER",
        "startDate": None,
        "v": None,
        "viewAllPageID": "0",
    }

    def send(self, query: str = "", cursor: str = None, filter_page_id: str = "0", filter_active_status: str = "ALL", filter_country: str = "ALL", from_date: str = None, to_date: str = None ):

        # ---- Resolve dates ----
        startDate = None
        if to_date is not None or  from_date is not None: 
            
            if to_date is None:
                to_date = date.today().isoformat()

            if from_date is None:
                to_dt = date.fromisoformat(to_date)
                try:
                    from_date = to_dt.replace(year=to_dt.year - 7).isoformat()
                except ValueError:  # Feb 29 -> non-leap year
                    from_date = to_dt.replace(year=to_dt.year - 7, day=28).isoformat()

            startDate = {
                "max": to_date,
                "min": from_date,
            }   

        variables = dict(self.VARIABLES)
        variables["activeStatus"] = filter_active_status
        variables["queryString"] = query
        variables["cursor"] = cursor
        variables["countries"] = [filter_country]
        variables["startDate"] = startDate
        if filter_page_id:
            variables["searchType"] = "PAGE"
            variables["viewAllPageID"] = filter_page_id
        else:
            variables["searchType"] = "KEYWORD_UNORDERED"

        return super().send(variables)

class AdLibraryAdCollationDetailsQueryGraphQL(FacebookGraphQL):
    """Ads Collation Details"""

    OPERATION_NAME = (
        "AdLibraryAdCollationDetailsQuery"
    )
    REFERENCE_PAGE_URL = "https://www.facebook.com/ajax/bootloader-endpoint/?modules=AdLibraryFoundationRoot.react"

    VARIABLES = {
        "collationGroupID": None,
        "forwardCursor": None,
        "backwardCursor": None,
        "activeStatus": "ALL",
        "adType": "ALL",
        "bylines": [],
        "countries": ["ALL"],
        "location": None,
        "potentialReach": [],
        "publisherPlatforms": [],
        "regions": [],
        "sessionID": None,
        "startDate": None,
    }

    def send(self, collationGroupID: str, cursor: str = None):
        variables = dict(self.VARIABLES)
        variables["collationGroupID"] = collationGroupID
        variables["forwardCursor"] = cursor
        return super().send(variables)