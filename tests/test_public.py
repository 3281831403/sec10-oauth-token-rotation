"""Public smoke tests for refresh token rotation."""

from __future__ import annotations

import hashlib

import pytest

from rot8 import (
    STAGES,
    family_state,
    inspect,
    mint,
    rotate,
    rotation_policy,
    run_rotation,
)


def test_rotation_policy_reports_both_tiers() -> None:
    standard = rotation_policy()
    assert (standard["tier"], standard["ttl"], standard["grace"]) == ("standard", 300, 60)
    assert standard["max_generation"] == 3
    legacy = rotation_policy("legacy")
    assert (legacy["ttl"], legacy["grace"], legacy["max_generation"]) == (900, 0, 2)
    with pytest.raises(ValueError):
        rotation_policy("trial")


def test_token_digest_binds_the_family_it_belongs_to() -> None:
    minted = mint("f1", now=100)
    token = minted["token"]
    canonical = "rt1|f1|%s|0|100" % token["id"]
    assert token["digest"] == hashlib.sha256(canonical.encode("ascii")).hexdigest()[:16]
    assert len(token["digest"]) == 16
    assert token["digest"] == token["digest"].lower()
    other = mint("f2", now=100)["token"]
    assert other["id"] == token["id"]
    assert other["digest"] != token["digest"]


def test_rotation_moves_to_the_next_generation_and_marks_the_old_one() -> None:
    minted = mint("f1", now=100)
    done = rotate(minted["ledger"], minted["token"], 150)
    assert done["status"] == "rotated"
    assert done["ledger"]["generation"] == 1
    assert done["token"]["generation"] == 1
    assert done["token"]["digest"] != minted["token"]["digest"]
    view = inspect(done["ledger"], minted["token"])
    assert view["used"] is True
    assert view["reused"] is True
    assert view["generation"] == 1
    summary = family_state(done["ledger"])
    assert summary["live"] == 1
    assert summary["records"] == 2


def test_replaying_an_old_generation_revokes_the_family() -> None:
    minted = mint("f1", now=100)
    done = rotate(minted["ledger"], minted["token"], 150)
    replay = rotate(done["ledger"], minted["token"], 160)
    assert replay["status"] == "reused"
    assert replay["ledger"]["revoked"] is True
    assert replay["ledger"]["reason"] == "reuse"
    assert replay["token"] is None
    blocked = rotate(replay["ledger"], done["token"], 170)
    assert blocked["status"] == "revoked"
    assert blocked["token"] is None


def test_window_runs_from_the_stamp_of_the_token_itself() -> None:
    minted = mint("f1", now=100)
    first = rotate(minted["ledger"], minted["token"], 200)
    fresh = first["token"]
    ledger = first["ledger"]
    assert fresh["issued"] == 200
    assert rotate(ledger, fresh, 560)["status"] == "rotated"
    assert rotate(ledger, fresh, 561)["status"] == "expired"
    legacy = mint("f2", tier="legacy", now=100)
    assert rotate(legacy["ledger"], legacy["token"], 1000)["status"] == "rotated"
    assert rotate(legacy["ledger"], legacy["token"], 1001)["status"] == "expired"
    done = run_rotation(ledger, fresh, 560)
    assert done["state"] == "rotated"
    assert done["stage"] == "issue"
    assert done["stages"] == list(STAGES)