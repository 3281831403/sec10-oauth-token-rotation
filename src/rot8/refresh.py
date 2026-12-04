"""Refresh token rotation with family reuse detection.

A family keeps one generation counter and one record per token it has issued.
A token names its family, its record id, the generation that produced it and
the stamp it was issued at; its digest is the first sixteen lowercase hex
characters of SHA-256 over the prefix, the family, the id, the generation and
the stamp joined by bars.  Presenting a token from an older generation is
reuse: the whole family is revoked and the answer is ``reused``.  A token stays
usable until its own stamp plus the lifetime plus the grace of its tier, and a
token stamped exactly at that edge is still inside the window.  The pipeline
walks parse, lookup, reuse, window and issue; a refusal keeps the stage list at
the stages already walked, hands back no token and still reports the family as
it now stands.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid refresh grant"
STAGES = ("parse", "lookup", "reuse", "window", "issue")
TIERS = {
    "standard": {"ttl": 300, "grace": 60, "max_generation": 3},
    "legacy": {"ttl": 900, "grace": 0, "max_generation": 2},
}
DEFAULT_TIER = "standard"
DIGEST_LEN = 16
HEX = "0123456789abcdef"
PREFIX = "rt1"


def _tier(tier):
    if tier not in TIERS:
        raise ValueError(ERROR)
    return TIERS[tier]


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _is_hex(text):
    return len(text) == DIGEST_LEN and all(char in HEX + HEX.upper() for char in text)


def _hash(label, parts):
    return hashlib.sha256("|".join([label] + [str(item) for item in parts]).encode("ascii")).hexdigest()


def _token_digest(token):
    return _hash(PREFIX, [token["family"], token["id"], token["generation"], token["issued"]])[:DIGEST_LEN]


def _issue(ledger, generation, now):
    now = int(now)
    ident = _hash("id", [generation, now])[:16]
    token = {
        "family": ledger["family"],
        "id": ident,
        "generation": int(generation),
        "issued": now,
    }
    token["digest"] = _token_digest(token)
    records = [dict(item) for item in ledger["records"]]
    records.append({"id": ident, "generation": int(generation), "issued": now, "used": False})
    return dict(ledger, generation=int(generation), records=records), token


def _reject(result, stage, reason, ledger):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["token"] = None
    result["ledger"] = ledger
    return result


def rotation_policy(tier=DEFAULT_TIER):
    """Report the window a tier gives its refresh tokens."""
    entry = _tier(tier)
    return {
        "tier": tier,
        "ttl": entry["ttl"],
        "grace": entry["grace"],
        "max_generation": entry["max_generation"],
    }


def mint(family, tier=DEFAULT_TIER, now=0):
    """Start a family and hand out its very first token."""
    _tier(tier)
    fam = _text(family, 32)
    ledger = {
        "family": fam,
        "tier": tier,
        "generation": 0,
        "issued": int(now),
        "revoked": False,
        "reason": "",
        "records": [],
    }
    fresh, token = _issue(ledger, 0, now)
    return {"ledger": fresh, "token": token}


def inspect(ledger, token):
    """Report what the family already knows about one token."""
    record = None
    for item in ledger["records"]:
        if item["id"] == token.get("id") and item["generation"] == token.get("generation"):
            record = item
            break
    generation = int(ledger["generation"])
    return {
        "family": ledger["family"],
        "generation": generation,
        "recorded": record is not None,
        "used": bool(record["used"]) if record else False,
        "revoked": bool(ledger["revoked"]),
        "reused": int(token.get("generation", 0)) < generation,
    }


def family_state(ledger):
    """Summarise a family: how many tokens are still live."""
    live = 0
    for item in ledger["records"]:
        if not item["used"] and item["generation"] == ledger["generation"]:
            live += 1
    return {
        "family": ledger["family"],
        "generation": int(ledger["generation"]),
        "live": live,
        "records": len(ledger["records"]),
        "revoked": bool(ledger["revoked"]),
    }


def revoke(ledger, reason="manual"):
    """Close a family so that no generation can be spent again."""
    return dict(ledger, revoked=True, reason=_text(reason, 32))


def rotate(ledger, token, now):
    """Spend one token and answer with the next generation."""
    out = {"status": "unknown", "ledger": dict(ledger), "token": None}
    try:
        presented = _token_digest(token)
        digest = _text(token["digest"], DIGEST_LEN)
    except (KeyError, TypeError, ValueError):
        return out
    if digest != presented:
        return out
    if token["family"] != ledger["family"]:
        return out
    record = None
    for item in ledger["records"]:
        if item["id"] == token["id"]:
            record = item
            break
    if record is None or record["generation"] != int(token["generation"]):
        return out
    if int(token["generation"]) < int(ledger["generation"]):
        out["status"] = "reused"
        out["ledger"] = dict(ledger, revoked=True, reason="reuse")
        return out
    if ledger["revoked"]:
        out["status"] = "revoked"
        return out
    entry = _tier(ledger["tier"])
    if int(now) - int(token["issued"]) > entry["ttl"] + entry["grace"]:
        out["status"] = "expired"
        return out
    if int(ledger["generation"]) + 1 >= entry["max_generation"]:
        out["status"] = "exhausted"
        return out
    records = [
        dict(item, used=True) if item is record else dict(item)
        for item in ledger["records"]
    ]
    fresh, nxt = _issue(dict(ledger, records=records), int(ledger["generation"]) + 1, now)
    out["status"] = "rotated"
    out["ledger"] = fresh
    out["token"] = nxt
    return out


def run_rotation(ledger, token, now):
    """Walk parse, lookup, reuse, window and issue over one refresh token."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "token": None,
        "ledger": None,
        "generation": 0,
    }
    try:
        family = _text(token["family"], 32)
        _text(token["id"], 16)
        generation = int(token["generation"])
        int(token["issued"])
        digest = _text(token["digest"], DIGEST_LEN)
    except (KeyError, TypeError, ValueError):
        return _reject(result, "parse", "malformed_token", None)
    if not _is_hex(digest):
        return _reject(result, "parse", "malformed_token", None)
    verdict = rotate(ledger, token, now)
    status = verdict["status"]
    if status == "unknown":
        return _reject(result, "lookup", "unknown_token", ledger)
    if status == "reused":
        return _reject(result, "reuse", "reused", verdict["ledger"])
    if status == "revoked":
        return _reject(result, "window", "revoked", ledger)
    if status == "expired":
        return _reject(result, "window", "expired", ledger)
    if status == "exhausted":
        return _reject(result, "window", "exhausted", ledger)
    result["state"] = "rotated"
    result["stage"] = "issue"
    result["reason"] = ""
    result["stages"] = list(STAGES)
    result["token"] = dict(verdict["token"])
    result["ledger"] = dict(verdict["ledger"])
    result["generation"] = int(verdict["ledger"]["generation"])
    return result