"""Public acceptance tests for scope negotiation."""

from __future__ import annotations

from scopegate import (
    STAGES,
    check_audience,
    check_subset,
    compile_server,
    issue,
    parse_scopes,
    profile,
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


def test_unknown_scope_is_refused_not_dropped():
    state = run_exchange(server(), request(scope="read ghost", granted=["read", "ghost"]))
    assert state["state"] == "skipped"
    assert state["reason"] == "unknown_scope"


def test_wildcard_scope_is_refused():
    state = run_exchange(server(), request(scope="*", granted=["read", "write", "admin"]))
    assert state["state"] == "skipped"
    assert state["reason"] == "wildcard_scope"


def test_client_allowlist_is_respected():
    state = run_exchange(server(), request(scope="admin", granted=["read", "admin"]))
    assert state["state"] == "skipped"
    assert state["reason"] == "client_scope"


def test_refresh_never_widens_the_original_grant():
    state = run_exchange(server(), request(scope="read write", granted=["read"]))
    assert state["state"] == "skipped"
    assert state["reason"] == "scope_escalation"


def test_repeated_scope_tokens_collapse():
    state = run_exchange(server(), request(scope="read read", granted=["read"]))
    assert state["state"] == "issued"
    assert state["scope"] == ["read"]