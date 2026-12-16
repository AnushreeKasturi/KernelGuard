import pytest

from kernelguard.policy_maps import compile_policy, make_key, net_rule, path_rules


def test_net_rules():
    assert net_rule("127.0.0.1") == (4, 32, b"\x7f\0\0\1")
    assert net_rule("10.1.2.3/8") == (4, 8, b"\x0a\0\0\0")  # host bits cleared
    assert net_rule("::1") == (6, 128, b"\0" * 15 + b"\1")


def test_path_rules_end_at_a_component_boundary():
    assert path_rules("/nope/a") == [(64, b"/nope/a\0"), (64, b"/nope/a/")]
    assert path_rules("/nope/a/") == path_rules("/nope/a")
    assert path_rules("/") == [(8, b"/")]


def test_too_long_path_is_refused():
    with pytest.raises(ValueError, match="too long"):
        path_rules("/" + "a" * 255)


def test_key_layout():
    key = make_key("kg_net4_deny", (8, b"\x0a\0\0\0"))
    assert bytes(key) == b"\x08\0\0\0\x0a\0\0\0"
    assert len(bytes(make_key("kg_path_deny", (8, b"/")))) == 260


def test_compile_policy():
    rules, net_deny, fs_deny = compile_policy({
        "network": {"default": "deny", "allow": ["127.0.0.1", "::1"], "deny": []},
        "filesystem": {"default": "allow", "allow": [], "deny": ["/nope"]},
    })
    assert (net_deny, fs_deny) == (True, False)
    assert len(rules["kg_net4_allow"]) == len(rules["kg_net6_allow"]) == 1
    assert len(rules["kg_path_deny"]) == 2
    assert not rules["kg_net4_deny"] and not rules["kg_path_allow"]
