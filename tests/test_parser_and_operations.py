import inspect
import json
from importlib import resources

import facebook_gql_scraper.facebookGraphql as fg
from facebook_gql_scraper.unifiedFacebookParser import _parse_feed_post


def _feed_edge():
    """Synthetic group feed edge (invented ids and text)."""
    return {
        "node": {
            "post_id": "5550001",
            "creation_time": 1765900000,
            "actors": [{"id": "9001", "name": "Anna Beispiel", "url": "https://www.facebook.com/anna"}],
            "feedback": {
                "id": "ZmVlZGJhY2s6NTU1MDAwMQ==",
                "associated_group": {"id": "111"},
            },
            "attachments": [],
            "comet_sections": {
                "content": {"story": {"message": {"text": "Hallo Gruppe"}, "wwwURL": "https://www.facebook.com/groups/111/posts/5550001/"}},
                "feedback": {
                    "story": {
                        "story_ufi_container": {
                            "story": {
                                "shareable_from_perspective_of_feed_ufi": {"__typename": "Story"},
                                "feedback_context": {"feedback_target_with_context": {}},
                            }
                        }
                    }
                },
            },
        }
    }


def test_feed_post_carries_feedback_and_group_id():
    [post] = _parse_feed_post(_feed_edge())
    assert post.id == "5550001"
    assert post.feedback_id == "ZmVlZGJhY2s6NTU1MDAwMQ=="
    assert post.group_id == "111"
    assert post.creation_time == 1765900000


def _operation_classes():
    return [
        c for _, c in inspect.getmembers(fg, inspect.isclass)
        if issubclass(c, fg.FacebookGraphQL) and c is not fg.FacebookGraphQL
    ]


def test_only_read_queries():
    names = [c.OPERATION_NAME for c in _operation_classes()]
    assert names
    for name in names:
        assert name.endswith("Query"), f"{name} does not look like a read query"
        assert "Mutation" not in name


def test_shipped_operations_match_known_classes():
    data = json.loads(resources.files("facebook_gql_scraper").joinpath("operations.json").read_text(encoding="utf-8"))
    known = {c.OPERATION_NAME for c in _operation_classes()}
    assert data["operations"]
    for name, record in data["operations"].items():
        assert name in known
        assert record["docId"].isdigit()
    assert "fb_dtsg" not in json.dumps(data)
