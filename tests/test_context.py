import json
from urllib.parse import parse_qs

import pytest

import facebook_gql_scraper as fgs
from facebook_gql_scraper.exceptions import (
    EmptyNodeError,
    LsdTokenFetchError,
    RateLimitExceededError,
    SchemaChangedError,
)
from facebook_gql_scraper.facebookGraphql import GroupsCometFeedRegularStoriesPaginationQueryGraphQL

from conftest import DTSG_PAGE, FakeClock, gql, make_policy, mount

OP = "GroupsCometFeedRegularStoriesPaginationQuery"


def router(graphql_responses):
    """www.facebook.com -> DTSG page; graphql -> next response; anything else fails the test."""
    queue = list(graphql_responses)

    def handler(req):
        if req.url.rstrip("/") == "https://www.facebook.com":
            return 200, DTSG_PAGE, {}
        if "/api/graphql/" in req.url:
            return queue.pop(0)
        raise AssertionError(f"unexpected request {req.method} {req.url}")

    return handler


def graphql_calls(adapter):
    return [c for c in adapter.calls if "/api/graphql/" in c.url]


def send_feed(ctx):
    return GroupsCometFeedRegularStoriesPaginationQueryGraphQL(ctx).send(groupId="111", cursor=None)


def test_shipped_operations_are_used_without_discovery(make_context):
    ctx, adapter, _ = make_context(router([gql({"data": {"node": {"group_feed": {"edges": []}}}})]))
    send_feed(ctx)
    urls = [c.url for c in adapter.calls]
    assert not any("bootloader-endpoint" in u or "fbcdn" in u for u in urls)
    body = parse_qs(graphql_calls(adapter)[0].body)
    assert body["doc_id"] == [ctx._seed_operations[OP]["docId"]]
    assert body["fb_dtsg"] == ["DTSG-TEST-TOKEN"]
    variables = json.loads(body["variables"][0])
    assert any(k.startswith("__relay_internal__pv__") for k in variables)


def test_empty_node_is_not_retried(make_context):
    empty = gql({"data": {"node": None}, "extensions": {"is_final": True}})
    ctx, adapter, _ = make_context(router([empty, empty]))
    with pytest.raises(EmptyNodeError):
        send_feed(ctx)
    assert len(graphql_calls(adapter)) == 1


def test_rate_limit_raises_at_once(make_context):
    limited = gql({"errors": [{"message": "Rate limit exceeded"}]})
    ctx, adapter, _ = make_context(router([limited, limited]))
    with pytest.raises(RateLimitExceededError):
        send_feed(ctx)
    assert len(graphql_calls(adapter)) == 1


def test_schema_change_raises(make_context):
    bad = gql({"errors": [{"message": "missing_required_variable_value: x"}]})
    ctx, _, _ = make_context(router([bad]))
    with pytest.raises(SchemaChangedError):
        send_feed(ctx)


def test_anonymous_token_rejection_stops_after_one_refresh():
    rejected = (200, 'for (;;);{"errorSummary":"Your request couldn\'t be processed"}', {})
    lsd_page = '<script>["LSD",[],{"token":"LSD-TOKEN"},1]</script>'

    def handler(req):
        if req.url.rstrip("/") == "https://www.facebook.com":
            return 200, lsd_page, {}
        return rejected

    ctx = fgs.FacebookContext(policy=make_policy(min_interval=0))
    adapter = mount(ctx.session, handler)
    with pytest.raises(LsdTokenFetchError):
        send_feed(ctx)
    assert len(graphql_calls(adapter)) == 2  # upstream looped forever here


def test_no_state_file_by_default(make_context, tmp_path, monkeypatch):
    workdir = tmp_path / "work"
    workdir.mkdir()
    monkeypatch.chdir(workdir)
    ctx, _, _ = make_context(router([gql({"data": {"node": {"group_feed": {"edges": []}}}})]))
    send_feed(ctx)
    ctx._save_state()
    assert list(workdir.iterdir()) == []


def test_state_file_keeps_token_only_on_request(make_context, tmp_path):
    state = tmp_path / "state.json"
    ctx, _, _ = make_context(router([]), state_file=str(state))
    ctx.csrf_token = "DTSG-TEST-TOKEN"
    ctx.operations = {"X": {"docId": "1", "args": {}}}
    ctx._save_state()
    saved = json.loads(state.read_text(encoding="utf-8"))
    assert saved["operations"] == {"X": {"docId": "1", "args": {}}}
    assert "fb_dtsg" not in saved and "DTSG-TEST-TOKEN" not in state.read_text(encoding="utf-8")

    ctx2, _, _ = make_context(router([]), state_file=str(state), persist_token=True)
    ctx2.csrf_token = "DTSG-TEST-TOKEN"
    ctx2._save_state()
    assert json.loads(state.read_text(encoding="utf-8"))["fb_dtsg"] == "DTSG-TEST-TOKEN"


def test_debug_output_has_no_secrets(make_context, tmp_path):
    debug_dir = tmp_path / "dbg"
    ctx, _, _ = make_context(
        router([gql({"data": {"node": {"group_feed": {"edges": []}}}})]),
        debug=True,
        debug_dir=str(debug_dir),
    )
    send_feed(ctx)
    dumped = "".join(p.read_text(encoding="utf-8") for p in debug_dir.rglob("*") if p.is_file())
    assert dumped
    for secret in ("SECRET-XS", "DTSG-TEST-TOKEN", "100000000000001"):
        assert secret not in dumped


def test_progress_does_not_print(make_context, capsys):
    ctx, _, _ = make_context(router([gql({"data": {"node": {"group_feed": {"edges": []}}}})]))
    send_feed(ctx)
    assert capsys.readouterr().out == ""


def test_spacing_applies_to_context_requests(make_context):
    clock = FakeClock()
    ok = gql({"data": {"node": {"group_feed": {"edges": []}}}})
    ctx, _, clock = make_context(router([ok, ok]), clock=clock, policy_kw={"min_interval": 10.0})
    send_feed(ctx)  # GET www (token) + POST graphql
    send_feed(ctx)  # POST graphql
    assert clock.sleeps == [pytest.approx(10.0), pytest.approx(10.0)]
