import json

import pytest

import facebook_gql_scraper as fgs
from facebook_gql_scraper.exceptions import RequestCapReachedError

from conftest import make_policy, mount

OP = "SomeTestPaginationQuery"
BOOT = "https://www.facebook.com/ajax/bootloader-endpoint/?modules=X"
URLS = [f"https://static.xx.fbcdn.net/rsrc.php/v4/{i}.js" for i in range(4)]

GOOD = '__d("' + OP + '_facebookRelayOperation",[],(function(t,n,r,o,a,i){a.exports="123456"}),null);'
BROKEN = "this is not javascript ((( " + OP


def boot_page():
    rsrc = {f"r{i}": {"type": "js", "src": u} for i, u in enumerate(URLS)}
    return 'for (;;);' + json.dumps({"payload": {"rsrcMap": rsrc}})


def handler_factory(bodies, missing=()):
    def handler(req):
        if req.url == BOOT:
            return 200, boot_page(), {}
        if req.url in missing:
            return 404, "", {}
        return 200, bodies.get(req.url, "var unrelated = 1;"), {}

    return handler


def anon_context(**kw):
    return fgs.FacebookContext(policy=make_policy(min_interval=0, cdn_min_interval=0, **kw.pop("policy_kw", {})), **kw)


def test_discovery_finds_doc_id_and_skips_bad_bundles():
    ctx = anon_context()
    mount(ctx.session, handler_factory({URLS[0]: BROKEN, URLS[2]: GOOD}, missing={URLS[1]}))
    record = ctx.operation_discovery.discover_operation(BOOT, OP)
    assert record["docId"] == "123456"


def test_policy_errors_are_not_swallowed():
    ctx = anon_context(policy_kw={"cdn_max_requests": 1})
    mount(ctx.session, handler_factory({URLS[2]: GOOD}))
    with pytest.raises(RequestCapReachedError):
        ctx.operation_discovery.discover_operation(BOOT, OP)


def test_bundles_are_cached_in_memory_and_on_disk(tmp_path):
    ctx = anon_context(bundle_cache_dir=str(tmp_path / "cache"))
    adapter = mount(ctx.session, handler_factory({URLS[2]: GOOD}))
    ctx.operation_discovery.discover_operation(BOOT, OP)
    cdn_calls = sum("fbcdn" in c.url for c in adapter.calls)
    ctx.operation_discovery.discover_operation(BOOT, OP)
    assert sum("fbcdn" in c.url for c in adapter.calls) == cdn_calls == len(URLS)

    fresh = anon_context(bundle_cache_dir=str(tmp_path / "cache"))
    fresh_adapter = mount(fresh.session, handler_factory({URLS[2]: GOOD}))
    assert fresh.operation_discovery.discover_operation(BOOT, OP)["docId"] == "123456"
    assert not any("fbcdn" in c.url for c in fresh_adapter.calls)


def test_invalidated_shipped_operation_is_rediscovered():
    ctx = anon_context()
    op = "GroupsCometFeedRegularStoriesPaginationQuery"
    assert ctx._resolve_doc_id(op, BOOT) == ctx._seed_operations[op]["docId"]
    ctx._invalidate_doc_id(op)
    calls = []
    ctx.operation_discovery.discover_operation = lambda url, name: calls.append(name) or {"docId": "999", "args": {}}
    assert ctx._resolve_doc_id(op, BOOT) == "999"
    assert calls == [op]
