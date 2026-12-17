# Fork changes (cosmaioan/facebook-gql-scraper)

Base: upstream [XD-MHLOO/facebook-gql-scraper](https://github.com/XD-MHLOO/facebook-gql-scraper) 0.13.0, commit `e03613a`.
Fork version: `0.13.0+fork.1`. The local version label (`+fork`) keeps it off PyPI.
All upstream features are kept.

The problems below were found in a code review and in one guarded live run on 2026-12-17. That run read one private group: 61 facebook.com requests, 10-15 s apart, with no checkpoint or rate limit.

| # | Upstream problem | Evidence | Fork change |
|---|---|---|---|
| 1 | Cookies were loaded with an empty domain, so `requests` sent the whole Facebook session to every host the session contacted (static CDN, proxy targets). | Verified locally: cookie domain `''`. | `cookies.py` keeps each cookie's own `facebook.com` domain and drops cookies of other domains. Test: no `Cookie` header to fbcdn. |
| 2 | No throttling anywhere. An empty node was retried up to 10 times back-to-back while logging "Retrying with backoff". | Code: no `sleep`; recursion in `post_graphql`. | `session.py` `RequestPolicy`/`GuardedSession`: one request at a time, 10 s + 0-5 s between facebook.com requests, optional caps. Empty node, rate limit, login wall and schema change raise at once. |
| 3 | The proxy option set `session.verify = False` (TLS not checked). | Code. | Removed. Test: `verify` stays `True` with a proxy. |
| 4 | `debug=True` wrote all session cookies, headers and request bodies (fb_dtsg) to `graphql_debug/`. | Code. | Debug files redact `Cookie`/`Set-Cookie` headers, `fb_dtsg`/`lsd`/`jazoest`/`__user`/`av` form fields, and token or user-id values in bodies. Test. |
| 5 | Doc-id discovery caught every `Exception` per bundle. Network errors and stop signals were swallowed, and discovery kept going. | Observed: a stop raised during discovery was ignored for about 1,500 bundles. | Only a single bundle that is missing on the CDN (HTTP error) or fails to evaluate (`JSEvalException`) is skipped. Policy, session and network errors propagate. Test. |
| 6 | To find one doc id, discovery downloaded every JS bundle the bootloader listed: about 2,088 for the group feed, and 2,808 files (58 MB) for five operations, with no cache. | Live run. | The 5 operations used for groups ship in `operations.json`, so normal use downloads no bundle. Discovery caches bundles in memory and optionally on disk (`bundle_cache_dir`, content-hashed URLs). Discovery runs only for other operations, or after Facebook rejects a shipped id. |
| 7 | `state_file` defaulted to `facebook_state.json` in the working directory and always stored the `fb_dtsg` session token. | Code. | No state file unless `state_file` is given. The token is stored only with `persist_token=True`. |
| 8 | Hidden requests: reading a field the listing lacked silently fetched the full post. Feed posts had no `feedback_id`, so every `get_comments()` cost one extra `CometSinglePostDialogContentQuery`. | Live run: 10 extra requests for 10 posts. | The feed parser sets `feedback_id` and `group_id`, checked offline on 10 real posts: same feedback id as the single-post query. Remaining hidden fetches are logged at INFO. |
| 9 | Anonymous mode: when the `lsd` token was rejected twice, `post_graphql` recursed forever. | Code. | Raises `LsdTokenFetchError` after one refresh. Test. |
| 10 | The default User-Agent claimed Chrome 151 while `sec-ch-ua` claimed 152. | Code. | One version constant. A custom UA gets matching client hints, or none if it is not Chrome. With `cookies_from_chrome`, the real Chrome UA and version are used. |
| 11 | Progress was printed to stdout. | Code. | Python `logging`. `quiet=True` logs at DEBUG. |
| 12 | Any host could be contacted, also through redirects. | Code. | Allowlist: `https` to `facebook.com`/`fbcdn.net` only, checked on every redirect hop. A redirect to `/checkpoint` or `/login` raises `CheckpointError`. |
| 13 | The test suite called live Facebook with a real account. | `test/fgs_unittests.py`. | Offline suite in `tests/` (fake transport, synthetic data). The live suite only runs with `FGS_LIVE=1`. |

## Checked and not a problem

- `Post.from_post_id` always builds a `user_post` story id, even for group posts. In the live run this query returned the right group post for all 10 group posts, so it was left unchanged.
- Replies looked incomplete (`reply_count` larger than the replies returned). `reply_count` counts the whole thread, and `Depth1CommentsListPaginationQuery` returns the first level only. Second-level replies come from calling `get_replies()` on each reply, as the README shows.

## New

- `FacebookContext(cookies_from_chrome=True)`: read the Facebook cookies of the running Chrome over its remote-debugging endpoint. The user clicks Allow in Chrome.
- `python -m facebook_gql_scraper.cookies --out file.json`: export those cookies once.
- `fgs.RequestPolicy`, `fgs.GuardedSession`, `fgs.read_chrome_session`, `fgs.load_cookie_file`, `fgs.save_cookie_file`.
- New errors: `RequestPolicyError` (`DisallowedHostError`, `RequestCapReachedError`, `CheckpointError`, `FacebookHTTPError`) and `CookiesError` (`ChromeCookiesError`).

## Behaviour changes to note

- Requests are slow by default (10-15 s apart). Pass a `RequestPolicy` to change this.
- `cookies_file` errors now raise `CookiesError` instead of `FileNotFoundError`/`ValueError`. A file without `c_user` and `xs` is refused.
- `EmptyNodeError` is raised on the first empty node instead of after 10 silent retries.
- An HTTP status >= 400 from facebook.com raises `FacebookHTTPError`.
- `docs-site/` has not been updated for these changes yet. The README and this file are current.
