"""802.1X with MAC authentication bypass: endpoint, method and vlan policy."""

from __future__ import annotations

import hashlib
import json

ERROR = "invalid access request"
STAGES = ("request", "endpoint", "method", "policy", "verdict")
POLICIES = ("closed", "open")
DEFAULT_POLICY = "closed"
METHODS = ("both", "dot1x", "mab")
DOMAINS = ("corp", "guest", "voice")
EAP = ("success", "timeout", "identity")
TYPES = ("phone", "printer", "camera", "unknown")
PORT_MIN = 4
PORT_MAX = 20
PORT_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789/-"
HEX = "0123456789abcdef"
OUIS = {
    "001a2b": "phone",
    "001b63": "printer",
    "0026bb": "camera",
    "0090a9": "phone",
}
VLANMAP = {
    ("corp", "dot1x"): 120,
    ("corp", "mab"): 130,
    ("guest", "mab"): 200,
    ("voice", "dot1x"): 320,
    ("voice", "mab"): 310,
}
RESERVED = (1, 1002, 1003, 1004, 1005)
QUARANTINE = 999
MAX_VLAN = 4094


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _port(value):
    text = _text(value, PORT_MAX)
    if len(text) < PORT_MIN:
        raise ValueError(ERROR)
    if text[0] not in "abcdefghijklmnopqrstuvwxyz":
        raise ValueError(ERROR)
    if any(char not in PORT_CHARS for char in text):
        raise ValueError(ERROR)
    if not text[-1].isalnum():
        raise ValueError(ERROR)
    for pair in ("//", "--", "/-", "-/"):
        if pair in text:
            raise ValueError(ERROR)
    if not any(char.isdigit() for char in text):
        raise ValueError(ERROR)
    return text


def _mac(value):
    text = _text(value, 17)
    if len(text) != 17:
        raise ValueError(ERROR)
    parts = text.split("-")
    if len(parts) != 6:
        raise ValueError(ERROR)
    for part in parts:
        if len(part) != 2 or any(char not in HEX for char in part):
            raise ValueError(ERROR)
    if text in ("00-00-00-00-00-00", "ff-ff-ff-ff-ff-ff"):
        raise ValueError(ERROR)
    if int(parts[0], 16) % 2:
        raise ValueError(ERROR)
    return text


def _endpoint(value):
    if not isinstance(value, dict) or set(value) != {"oui", "type"}:
        raise ValueError(ERROR)
    oui = _text(value["oui"], 6)
    if len(oui) < 6 or any(char not in HEX for char in oui):
        raise ValueError(ERROR)
    kind = _text(value["type"], 8)
    if kind not in TYPES:
        raise ValueError(ERROR)
    known = OUIS.get(oui)
    if known is None:
        if kind != "unknown":
            raise ValueError(ERROR)
    elif kind != known:
        raise ValueError(ERROR)
    return {"oui": oui, "type": kind, "known": known is not None}


def canonical_request(raw):
    """Serialize a submission into compact canonical bytes."""
    return json.dumps(raw, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode(
        "ascii"
    )


def request_digest(raw):
    """Return the lowercase digest of the canonical submission."""
    return hashlib.sha256(canonical_request(raw)).hexdigest()


def mab_profile(policy=DEFAULT_POLICY):
    """Report the vocabulary, the endpoint table and the vlan table."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "default_policy": DEFAULT_POLICY,
        "policies": list(POLICIES),
        "methods": list(METHODS),
        "domains": list(DOMAINS),
        "eap": list(EAP),
        "types": list(TYPES),
        "ouis": dict(OUIS),
        "vlans": {"%s/%s" % pair: number for pair, number in VLANMAP.items()},
        "reserved": list(RESERVED),
        "quarantine": QUARANTINE,
        "stages": list(STAGES),
    }


def parse_request(raw):
    """Check the envelope, the port, the address and the outcome codes."""
    if not isinstance(raw, dict):
        raise ValueError(ERROR)
    if set(raw) != {"port", "mac", "method", "domain", "eap", "endpoint"}:
        raise ValueError(ERROR)
    method = _text(raw["method"], 8)
    if method not in METHODS:
        raise ValueError(ERROR)
    domain = _text(raw["domain"], 8)
    if domain not in DOMAINS:
        raise ValueError(ERROR)
    eap = _text(raw["eap"], 8)
    if eap not in EAP:
        raise ValueError(ERROR)
    return {
        "state": "request",
        "stage": "request",
        "stages": list(STAGES[:1]),
        "source": raw,
        "port": _port(raw["port"]),
        "mac": _mac(raw["mac"]),
        "method": method,
        "domain": domain,
        "eap": eap,
        "endpoint": {},
        "method_used": "",
    }


def check_endpoint(state):
    """Match the declared endpoint against the local oui table."""
    if state.get("state") != "request":
        return state
    out = dict(state)
    out["endpoint"] = _endpoint(state["source"]["endpoint"])
    out["state"] = "endpoint"
    out["stage"] = "endpoint"
    out["stages"] = list(STAGES[:2])
    return out


def choose_method(state):
    """Resolve the effective access method from the eap outcome and the
    declared method.

    success  -> dot1x is accepted only when the declaration is dot1x/both;
    timeout  -> mab is accepted only when the declaration is mab/both;
    identity -> always refused.  Every other combination rolls back here.
    """
    if state.get("state") != "endpoint":
        return state
    method = state["method"]
    eap = state["eap"]
    if eap == "success":
        if method not in ("dot1x", "both"):
            raise ValueError(ERROR)
        effective = "dot1x"
    elif eap == "timeout":
        if method not in ("mab", "both"):
            raise ValueError(ERROR)
        effective = "mab"
    else:  # eap == "identity"
        raise ValueError(ERROR)
    out = dict(state)
    out["method_used"] = effective
    out["state"] = "method"
    out["stage"] = "method"
    out["stages"] = list(STAGES[:3])
    return out


def apply_policy(state, policy=DEFAULT_POLICY):
    """Grant, quarantine or refuse the port according to policy and table."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "method":
        return state
    pair = (state["domain"], state["method_used"])
    if pair in VLANMAP:
        vlan, decision = VLANMAP[pair], "permit"
    elif policy == "open":
        vlan, decision = QUARANTINE, "restricted"
    else:
        raise ValueError(ERROR)
    if not 1 <= vlan <= MAX_VLAN:
        raise ValueError(ERROR)
    if vlan in RESERVED:
        raise ValueError(ERROR)
    out = dict(state)
    out["vlan"] = vlan
    out["decision"] = decision
    out["policy"] = policy
    out["state"] = "granted"
    out["stage"] = "policy"
    out["stages"] = list(STAGES[:4])
    return out


def _reject(stage, reason):
    index = STAGES.index(stage)
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: index + 1]),
        "port": "",
        "mac": "",
        "method": "",
        "domain": "",
        "vlan": 0,
        "decision": "",
        "digest": "",
    }


def run_mab(raw, policy=DEFAULT_POLICY):
    """Walk request, endpoint, method, policy and verdict with rollback."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(raw, dict):
        return _reject("request", "malformed_request")
    try:
        parsed = parse_request(raw)
    except ValueError:
        return _reject("request", "malformed_request")
    try:
        profiled = check_endpoint(parsed)
    except ValueError:
        return _reject("endpoint", "endpoint_refused")
    try:
        settled = choose_method(profiled)
    except ValueError:
        return _reject("method", "method_refused")
    try:
        granted = apply_policy(settled, policy)
    except ValueError:
        return _reject("policy", "policy_refused")
    return {
        "state": "published",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "port": granted["port"],
        "mac": granted["mac"],
        "method": granted["method_used"],
        "domain": granted["domain"],
        "vlan": granted["vlan"],
        "decision": granted["decision"],
        "policy": policy,
        "digest": request_digest(raw),
    }