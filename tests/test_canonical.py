import pytest

from gate_demo.canonical import CanonicalError, action_hash, canonical_bytes


def test_sorted_compact_utf8():
    assert canonical_bytes({"b": 1, "a": [True, None, "\u00e9"]}) == '{"a":[true,null,"\u00e9"],"b":1}'.encode()


def test_control_characters_escaped_like_rfc8785():
    assert canonical_bytes("a\nb\x01") == b'"a\\nb\\u0001"'


@pytest.mark.parametrize("bad", [1.5, {"\u00e9": 1}, 2**53, {1: "x"}, b"bytes", "\ud800"])
def test_rejected_values(bad):
    with pytest.raises(CanonicalError):
        canonical_bytes(bad)


def test_hash_ignores_key_order_but_not_values():
    a = {"tool": "t", "args": {"x": "1", "y": "2"}, "target": "z"}
    b = {"target": "z", "args": {"y": "2", "x": "1"}, "tool": "t"}
    assert action_hash(a) == action_hash(b)
    assert action_hash(a) != action_hash({**a, "target": "z2"})
