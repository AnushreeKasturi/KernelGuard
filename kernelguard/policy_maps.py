"""Turns a parsed JSON policy into keys for the kernel policy maps.

Takes the structure validated by policy.SecurityPolicy: "network" and
"filesystem" sections, each with "default", "allow" and "deny". As in
SecurityPolicy.check_ip/check_path, deny rules win over allow rules, and the
default applies when nothing matches.

All rule maps are longest-prefix tries (see kg_common.h).
"""

import ctypes as ct
import ipaddress
import os

PATH_LEN = 256


class Net4Key(ct.Structure):
    _fields_ = [("prefixlen", ct.c_uint32), ("addr", ct.c_uint8 * 4)]


class Net6Key(ct.Structure):
    _fields_ = [("prefixlen", ct.c_uint32), ("addr", ct.c_uint8 * 16)]


class PathKey(ct.Structure):
    _fields_ = [("prefixlen", ct.c_uint32), ("path", ct.c_uint8 * PATH_LEN)]


RULE_MAPS = {
    "kg_net4_deny": Net4Key, "kg_net4_allow": Net4Key,
    "kg_net6_deny": Net6Key, "kg_net6_allow": Net6Key,
    "kg_path_deny": PathKey, "kg_path_allow": PathKey,
}


def net_rule(value):
    """Return (ip version, prefix length, address bytes)."""
    net = ipaddress.ip_network(value, strict=False)
    return net.version, net.prefixlen, net.network_address.packed


def path_rules(value):
    """Return the (prefix length, bytes) keys that match a path and
    everything below it, but not siblings: /tmp must not match /tmpfoo.

    One key ends in NUL (the path itself), the other in "/" (its contents).
    """
    path = os.fsencode(os.path.realpath(value))
    if path == b"/":
        return [(8, b"/")]
    if len(path) + 1 >= PATH_LEN:
        raise ValueError(f"path too long for the kernel policy map: {value}")
    return [(8 * (len(path) + 1), path + end) for end in (b"\0", b"/")]


def make_key(map_name, rule):
    prefixlen, data = rule
    key = RULE_MAPS[map_name]()
    key.prefixlen = prefixlen
    ct.memmove(ct.byref(key, 4), data, len(data))
    return key


def compile_policy(policy):
    """Return ({map name: {(prefixlen, bytes)}}, net_deny, fs_deny), where the
    last two say whether the section's default is deny."""
    data = getattr(policy, "data", policy)
    rules = {name: set() for name in RULE_MAPS}
    for verdict in ("deny", "allow"):
        for value in data["network"][verdict]:
            version, prefixlen, addr = net_rule(value)
            rules[f"kg_net{version}_{verdict}"].add((prefixlen, addr))
        for value in data["filesystem"][verdict]:
            rules[f"kg_path_{verdict}"].update(path_rules(value))
    return (rules, data["network"]["default"] == "deny",
            data["filesystem"]["default"] == "deny")
