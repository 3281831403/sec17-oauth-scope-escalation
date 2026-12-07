"""Contract tests covering every clause of the post-fix specification."""

from __future__ import annotations

from scopegate import (
    STAGES,
    check_audience,
    check_subset,
    compile_server,
    issue,
    parse_scopes,
    read_request,
    run_exchange,
)

ISSUER = "https://as.example"
NOW = 1700000000


def server(**over):
    raw = {
        "issuer": ISSUER,
        "scopes": ["read", "write", "admin"],
        "audiences": ["api://orders", "api://billing"],
        "clients": [
            {"client_id": "web-app", "allowed": ["read", "write"], "public": True},
            {"client_id": "worker", "allowed": ["read", "admin"], "public": False},
        ],
        "max_ttl": 3600,
        "clock": NOW,
    }
    raw.update(over)
    return {"authorization_server": raw}


def request(**over):
    raw = {
        "grant_type": "refresh_token",
        "client_id": "web-app",
        "scope": "read",
        "granted": ["read", "write"],
        "audience": "api://orders",
        "now": NOW,
        "ttl": 900,
    }
    raw.update(over)
    return raw


# ---------- policy stage ----------


def test_policy_requires_https_issuer():
    state = run_exchange(server(issuer="http://as.example"), request())
    assert state["state"] == "rejected"
    assert state["stage"] == "policy"


def test_policy_scope_count_bounds():
    state = run_exchange(server(scopes=[]), request())
    assert state["stage"] == "policy" and state["state"] == "rejected"
    too_many = [f"scope{i}" for i in range(9)]
    state = run_exchange(server(scopes=too_many), request())
    assert state["stage"] == "policy" and state["state"] == "rejected"


def test_policy_duplicate_scopes_rejected():
    state = run_exchange(server(scopes=["read", "read", "write"]), request())
    assert state["stage"] == "policy" and state["state"] == "rejected"


def test_policy_audience_and_client_bounds():
    assert run_exchange(server(audiences=[]), request())["stage"] == "policy"
    assert run_exchange(server(clients=[]), request())["stage"] == "policy"
    dup = [
        {"client_id": "web-app", "allowed": ["read"], "public": True},
        {"client_id": "web-app", "allowed": ["read"], "public": False},
    ]
    assert run_exchange(server(clients=dup), request())["stage"] == "policy"


def test_policy_client_allowed_must_be_subset_and_nonempty():
    bad = [{"client_id": "web-app", "allowed": ["ghost"], "public": True}]
    assert run_exchange(server(clients=bad), request())["stage"] == "policy"
    empty = [{"client_id": "web-app", "allowed": [], "public": True}]
    assert run_exchange(server(clients=empty), request())["stage"] == "policy"


def test_policy_ttl_bounds():
    assert run_exchange(server(max_ttl=59), request())["stage"] == "policy"
    assert run_exchange(server(max_ttl=3601), request())["stage"] == "policy"
    assert compile_server(server(max_ttl=60))["max_ttl"] == 60
    assert compile_server(server(max_ttl=3600))["max_ttl"] == 3600


# ---------- request stage ----------


def test_grant_type_must_be_allowed():
    state = run_exchange(server(), request(grant_type="password"))
    assert state["state"] == "rejected"
    assert state["stage"] == "request"


def test_unknown_client_is_skipped_at_request_stage():
    state = run_exchange(server(), request(client_id="ghost-app"))
    assert state["state"] == "skipped"
    assert state["stage"] == "request"
    assert state["reason"] == "unknown_client"
    assert state["stages"] == ["policy", "request"]


def test_scope_string_length_limit_enforced():
    state = run_exchange(server(), request(scope="read " + "x" * 130))
    assert state["stage"] == "request"


# ---------- scope stage ----------


def test_empty_scope_string_is_refused():
    state = run_exchange(server(), request(scope=""))
    assert state["state"] == "skipped"
    assert state["stage"] == "scope"
    assert state["reason"] == "empty_scope"


def test_empty_segment_from_double_space_is_refused():
    state = run_exchange(server(), request(scope="read  write", granted=["read", "write"]))
    assert state["state"] == "skipped"
    assert state["stage"] == "scope"
    assert state["reason"] == "empty_scope"


def test_leading_or_trailing_space_is_an_empty_segment():
    assert run_exchange(server(), request(scope=" read", granted=["read"]))["reason"] == "empty_scope"
    assert run_exchange(server(), request(scope="read ", granted=["read"]))["reason"] == "empty_scope"


def test_wildcard_anywhere_is_refused():
    state = run_exchange(server(), request(scope="read*", granted=["read"]))
    assert state["state"] == "skipped"
    assert state["stage"] == "scope"
    assert state["reason"] == "wildcard_scope"


def test_uppercase_scope_is_refused_without_case_folding():
    state = run_exchange(server(), request(scope="READ", granted=["READ", "read"]))
    assert state["state"] == "skipped"
    assert state["stage"] == "scope"
    assert state["reason"] == "bad_scope"


def test_scope_bad_grammar_is_refused():
    state = run_exchange(server(), request(scope="1read", granted=["1read", "read"]))
    assert state["state"] == "skipped"
    assert state["reason"] == "bad_scope"


def test_unknown_scope_is_refused_not_dropped():
    state = run_exchange(server(), request(scope="read ghost", granted=["read", "ghost"]))
    assert state["state"] == "skipped"
    assert state["stage"] == "scope"
    assert state["reason"] == "unknown_scope"


def test_repeated_scopes_collapse_and_sort():
    state = run_exchange(server(), request(scope="write read write", granted=["read", "write"]))
    assert state["state"] == "issued"
    assert state["scope"] == ["read", "write"]


# ---------- subset stage: the two ceilings ----------


def test_client_allowlist_caps_the_request():
    # web-app may only read/write; admin is in the server table but not allowed.
    state = run_exchange(server(), request(scope="admin", granted=["read", "admin"]))
    assert state["state"] == "skipped"
    assert state["stage"] == "subset"
    assert state["reason"] == "client_scope"
    assert state["stages"] == ["policy", "request", "scope", "subset"]


def test_refresh_cannot_widen_original_grant():
    state = run_exchange(server(), request(scope="read write", granted=["read"]))
    assert state["state"] == "skipped"
    assert state["stage"] == "subset"
    assert state["reason"] == "scope_escalation"


def test_refresh_narrowing_is_allowed():
    state = run_exchange(server(), request(scope="read", granted=["read", "write"]))
    assert state["state"] == "issued"
    assert state["scope"] == ["read"]


def test_client_credentials_ignores_granted_but_respects_allowlist():
    ok = run_exchange(
        server(),
        request(
            grant_type="client_credentials",
            client_id="web-app",
            scope="read write",
            granted=None,
        ),
    )
    assert ok["state"] == "issued"
    assert ok["scope"] == ["read", "write"]

    denied = run_exchange(
        server(),
        request(
            grant_type="client_credentials",
            client_id="web-app",
            scope="admin",
            granted=None,
        ),
    )
    assert denied["state"] == "skipped"
    assert denied["stage"] == "subset"
    assert denied["reason"] == "client_scope"


def test_client_credentials_does_not_treat_missing_grant_as_escalation():
    state = run_exchange(
        server(),
        request(grant_type="client_credentials", scope="read", granted=None),
    )
    assert state["state"] == "issued"


# ---------- audience stage ----------


def test_refresh_audience_must_match_table():
    state = run_exchange(server(), request(audience="api://evil"))
    assert state["state"] == "skipped"
    assert state["stage"] == "audience"
    assert state["reason"] == "unknown_audience"


def test_client_credentials_audience_is_checked_too():
    state = run_exchange(
        server(),
        request(
            grant_type="client_credentials",
            scope="read",
            granted=None,
            audience="api://evil",
        ),
    )
    assert state["state"] == "skipped"
    assert state["stage"] == "audience"
    assert state["reason"] == "unknown_audience"


def test_ttl_above_maximum_is_refused_not_truncated():
    state = run_exchange(server(), request(ttl=3601))
    assert state["state"] == "skipped"
    assert state["stage"] == "audience"
    assert state["reason"] == "ttl_too_long"
    assert "access_id" not in state


def test_ttl_at_maximum_is_issued_unchanged():
    state = run_exchange(server(), request(ttl=3600))
    assert state["state"] == "issued"
    assert state["ttl"] == 3600


# ---------- issue stage: determinism ----------


def test_same_set_different_order_same_handle_and_sorted_scope():
    a = run_exchange(server(), request(scope="read write", granted=["read", "write"]))
    b = run_exchange(server(), request(scope="write read", granted=["read", "write"]))
    assert a["state"] == b["state"] == "issued"
    assert a["scope"] == b["scope"] == ["read", "write"]
    assert a["access_id"] == b["access_id"]


def test_repeated_identical_request_is_idempotent():
    a = run_exchange(server(), request())
    b = run_exchange(server(), request())
    assert a == b


def test_rejections_never_carry_an_access_identifier():
    cases = [
        request(scope="ghost", granted=["ghost"]),
        request(scope="*"),
        request(scope="admin", granted=["admin"]),
        request(scope="write", granted=["read"]),
        request(audience="api://evil"),
        request(ttl=99999),
    ]
    for case in cases:
        state = run_exchange(server(), case)
        assert state["state"] in ("skipped", "rejected")
        assert "access_id" not in state
        assert state["allowed"] is False
        # stage marker is truncated exactly at the failing stage
        assert state["stages"] == list(STAGES[: STAGES.index(state["stage"]) + 1])


# ---------- stage functions remain usable directly ----------


def test_stage_functions_skip_through_on_nonmatching_state():
    rejected = {"state": "skipped", "stage": "scope"}
    assert parse_scopes(rejected) is rejected
    assert check_subset(rejected) is rejected
    assert check_audience(rejected) is rejected
    assert issue(rejected) is rejected


def test_full_pipeline_stages_on_success():
    state = run_exchange(server(), request())
    assert state["state"] == "issued"
    assert state["stages"] == list(STAGES)
    assert state["allowed"] is True
    assert set(state) == {
        "state",
        "stage",
        "stages",
        "allowed",
        "client_id",
        "scope",
        "audience",
        "ttl",
        "access_id",
    }
