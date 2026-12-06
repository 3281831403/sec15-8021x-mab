"""Public smoke tests for the 802.1X MAC bypass pipeline."""

from __future__ import annotations

import hashlib

import pytest

from dot1xmab import (
    STAGES,
    apply_policy,
    canonical_request,
    check_endpoint,
    choose_method,
    mab_profile,
    parse_request,
    request_digest,
    run_mab,
)

MAC = "02-00-5a-11-3c-91"


def request(port="gi1/0/7", mac=MAC, method="mab", domain="corp", eap="timeout",
            endpoint=None):
    return {
        "port": port,
        "mac": mac,
        "method": method,
        "domain": domain,
        "eap": eap,
        "endpoint": {"oui": "001a2b", "type": "phone"} if endpoint is None else dict(endpoint),
    }


def test_profile_tables_and_default_policy():
    front = mab_profile()
    assert front["policy"] == "closed" and front["default_policy"] == "closed"
    assert front["stages"] == list(STAGES)
    assert front["ouis"]["001b63"] == "printer"
    assert front["vlans"]["guest/mab"] == 200
    assert front["reserved"] == [1, 1002, 1003, 1004, 1005]
    assert front["quarantine"] == 999
    with pytest.raises(ValueError):
        mab_profile("half")


def test_envelope_port_and_mac_shapes():
    assert parse_request(request())["mac"] == MAC
    assert parse_request(request(port="gi1/0/7"))["port"] == "gi1/0/7"
    for bad in ("Gi1/0/7", "1gi/0/7", "gi1//0", "gi1/0/", "gi1-0-", "ab"):
        with pytest.raises(ValueError):
            parse_request(request(port=bad))
    with pytest.raises(ValueError):
        parse_request(request(port="gi1/0/1234567890123456"))
    for bad in ("02-00-5a-11-3c-9", "02:00:5a:11:3c:91", "02-00-5A-11-3C-91",
                "ff-ff-ff-ff-ff-ff", "00-00-00-00-00-00"):
        with pytest.raises(ValueError):
            parse_request(request(mac=bad))
    with pytest.raises(ValueError):
        parse_request(request(mac="01-00-5a-11-3c-91"))
    with pytest.raises(ValueError):
        parse_request(dict(request(), extra=1))
    with pytest.raises(ValueError):
        parse_request(request(method="eap"))
    with pytest.raises(ValueError):
        parse_request(request(eap="failure"))


def test_endpoint_oui_must_match_declared_type():
    assert check_endpoint(parse_request(request()))["endpoint"] == {
        "oui": "001a2b", "type": "phone", "known": True
    }
    printer = check_endpoint(
        parse_request(request(endpoint={"oui": "001b63", "type": "printer"}))
    )
    assert printer["endpoint"]["type"] == "printer"
    unknown = check_endpoint(
        parse_request(request(endpoint={"oui": "aabbcc", "type": "unknown"}))
    )
    assert unknown["endpoint"]["known"] is False
    for bad in (
        {"oui": "001a2b", "type": "printer"},
        {"oui": "001b63", "type": "phone"},
        {"oui": "aabbcc", "type": "phone"},
        {"oui": "001a2", "type": "phone"},
        {"oui": "001a2b"},
        {"oui": "001a2b", "type": "badge"},
    ):
        with pytest.raises(ValueError):
            check_endpoint(parse_request(request(endpoint=bad)))


def test_method_falls_back_only_after_timeout():
    fallback = run_mab(request(method="both", eap="timeout"), "closed")
    assert fallback["method"] == "mab" and fallback["vlan"] == 130
    success = run_mab(request(method="both", eap="success"), "closed")
    assert success["method"] == "dot1x" and success["vlan"] == 120
    for bad in ({"method": "dot1x", "eap": "timeout"}, {"method": "mab", "eap": "success"},
                {"method": "mab", "eap": "identity"}, {"method": "both", "eap": "identity"}):
        out = run_mab(request(**bad))
        assert out["state"] == "rejected" and out["stage"] == "method"
        assert out["stages"] == list(STAGES[:3])


def test_policy_grant_quarantine_and_digest():
    published = run_mab(request())
    assert published["state"] == "published" and published["stages"] == list(STAGES)
    assert published["vlan"] == 130 and published["decision"] == "permit"
    assert published["digest"] == request_digest(request())
    assert canonical_request({"b": 1, "a": [2, 3]}) == b'{"a":[2,3],"b":1}'
    guest = run_mab(request(domain="guest"))
    assert guest["vlan"] == 200
    refused = run_mab(request(domain="guest", method="dot1x", eap="success"))
    assert refused["stage"] == "policy" and refused["stages"] == list(STAGES[:4])
    loose = run_mab(request(domain="guest", method="dot1x", eap="success"), "open")
    assert loose["vlan"] == 999 and loose["decision"] == "restricted"
    assert apply_policy(choose_method(check_endpoint(parse_request(request()))), "closed")["vlan"] == 130