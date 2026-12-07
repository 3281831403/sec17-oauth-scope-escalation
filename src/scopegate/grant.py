"""Scope negotiation for a token exchange endpoint.

Six ordered stages: policy, request, scope, subset, audience, issue.
A refresh may only narrow the original grant; anything wider is an attack,
not a request to be helpfully trimmed.
"""

from __future__ import annotations

import hashlib
import re

__all__ = (
    "ERROR",
    "STAGES",
    "profile",
    "compile_server",
    "read_request",
    "parse_scopes",
    "check_subset",
    "check_audience",
    "issue",
    "run_exchange",
)

ERROR = "invalid scope exchange"
STAGES = ("policy", "request", "scope", "subset", "audience", "issue")
GRANTS = ("refresh_token", "client_credentials")
SCOPE = re.compile(r"^[a-z][a-z0-9._:-]{0,31}$")
CLIENT = re.compile(r"^[a-z][a-z0-9-]{2,31}$")
MAX_SCOPES = 8


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason, **extra):
    body = {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }
    body.update(extra)
    return body


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def profile():
    """Report the stage order, the grant types and the scope budget."""
    return {
        "stages": list(STAGES),
        "grant_types": list(GRANTS),
        "max_scopes": MAX_SCOPES,
    }


def compile_server(document):
    """Validate the authorization server policy and its client registry."""
    if not isinstance(document, dict) or set(document) != {"authorization_server"}:
        _fail()
    raw = _exact(
        document["authorization_server"],
        ("issuer", "scopes", "audiences", "clients", "max_ttl", "clock"),
    )
    issuer = _text(raw["issuer"], 96)
    if not issuer.startswith("https://"):
        _fail()
    scopes = []
    for item in _items(raw["scopes"], 1, MAX_SCOPES):
        text = _text(item, 32)
        if SCOPE.match(text) is None or text in scopes:
            _fail()
        scopes.append(text)
    audiences = []
    for item in _items(raw["audiences"], 1, 4):
        text = _text(item, 64)
        if "://" not in text or text in audiences:
            _fail()
        audiences.append(text)
    clients = []
    for item in _items(raw["clients"], 1, 4):
        entry = _exact(item, ("client_id", "allowed", "public"))
        ident = _text(entry["client_id"], 32)
        if CLIENT.match(ident) is None:
            _fail()
        if any(ident == seen["client_id"] for seen in clients):
            _fail()
        if not isinstance(entry["public"], bool):
            _fail()
        allowed = []
        for scope in _items(entry["allowed"], 1, MAX_SCOPES):
            text = _text(scope, 32)
            if text not in scopes or text in allowed:
                _fail()
            allowed.append(text)
        clients.append({"client_id": ident, "allowed": allowed, "public": entry["public"]})
    max_ttl = _int(raw["max_ttl"], 60, 3600)
    clock = _int(raw["clock"], 0, 4102444800)
    return {
        "state": "ready",
        "stage": "policy",
        "stages": list(STAGES[:1]),
        "issuer": issuer,
        "scopes": scopes,
        "audiences": audiences,
        "clients": clients,
        "max_ttl": max_ttl,
        "clock": clock,
    }


def read_request(server, request):
    """Validate the exchange envelope and locate the client."""
    if server.get("state") != "ready":
        return server
    raw = _exact(
        request, ("grant_type", "client_id", "scope", "granted", "audience", "now", "ttl")
    )
    grant = _text(raw["grant_type"], 24)
    if grant not in GRANTS:
        _fail()
    ident = _text(raw["client_id"], 32)
    client = None
    for entry in server["clients"]:
        if entry["client_id"] == ident:
            client = entry
            break
    if client is None:
        return _skip("request", "unknown_client")
    scope = _text(raw["scope"], 128, 0)
    granted = raw["granted"]
    if granted is not None:
        granted = list(_items(granted, 0, MAX_SCOPES))
        for item in granted:
            if not isinstance(item, str):
                _fail()
    audience = _text(raw["audience"], 64)
    now = _int(raw["now"], 0, 4102444800)
    ttl = _int(raw["ttl"], 1, 86400)
    return {
        "state": "read",
        "stage": "request",
        "stages": list(STAGES[:2]),
        "issuer": server["issuer"],
        "scopes": server["scopes"],
        "audiences": server["audiences"],
        "max_ttl": server["max_ttl"],
        "clock": server["clock"],
        "grant_type": grant,
        "client": client,
        "scope": scope,
        "granted": granted,
        "audience": audience,
        "now": now,
        "ttl": ttl,
    }


def parse_scopes(read):
    """Normalize the requested scope string into a canonical set.

    Empty segments, wildcard markers, names outside the lowercase grammar and
    names missing from the server scope table are refusals: nothing is
    silently dropped, expanded or case-folded. Repeated names collapse to one
    and the result is lexicographically ordered so every ordering of the same
    set is identical downstream.
    """
    if read.get("state") != "read":
        return read
    tokens = read["scope"].split(" ")
    if not read["scope"]:
        return _skip("scope", "empty_scope")
    chosen = []
    for token in tokens:
        if not token:
            return _skip("scope", "empty_scope")
        if "*" in token:
            return _skip("scope", "wildcard_scope")
        if SCOPE.match(token) is None:
            return _skip("scope", "bad_scope")
        if token not in read["scopes"]:
            return _skip("scope", "unknown_scope")
        if token not in chosen:
            chosen.append(token)
    chosen.sort()
    state = dict(read)
    state.update(
        {
            "state": "scoped",
            "stage": "scope",
            "stages": list(STAGES[:3]),
            "requested": chosen,
        }
    )
    return state


def check_subset(scoped):
    """Keep the openid style intersection honest: narrower only, never wider.

    Every effective scope must be on the client's own allowlist; the server's
    full scope table is never a ceiling. A refresh token grant adds a second
    ceiling, the scopes carried by that token, so a refresh can only narrow the
    original consent. Either ceiling failing is a refusal, never a trim. The
    client credentials grant has no original grant to check against but stays
    bound by the client allowlist.
    """
    if scoped.get("state") != "scoped":
        return scoped
    allowed = scoped["client"]["allowed"]
    for token in scoped["requested"]:
        if token not in allowed:
            return _skip("subset", "client_scope")
    if scoped["grant_type"] == "refresh_token":
        grant = scoped["granted"] or []
        for token in scoped["requested"]:
            if token not in grant:
                return _skip("subset", "scope_escalation")
    state = dict(scoped)
    state.update(
        {
            "state": "narrowed",
            "stage": "subset",
            "stages": list(STAGES[:4]),
            "effective": list(scoped["requested"]),
        }
    )
    return state


def check_audience(narrowed):
    """Bind the token to an exact audience and enforce the lifetime ceiling.

    The audience must be an entry of the server's audience table for every
    grant type, and a requested lifetime above the policy maximum is refused
    rather than silently shortened.
    """
    if narrowed.get("state") != "narrowed":
        return narrowed
    if narrowed["audience"] not in narrowed["audiences"]:
        return _skip("audience", "unknown_audience")
    if narrowed["ttl"] > narrowed["max_ttl"]:
        return _skip("audience", "ttl_too_long")
    state = dict(narrowed)
    state.update({"state": "audienced", "stage": "audience", "stages": list(STAGES[:5])})
    return state


def issue(audienced):
    """Mint a deterministic access handle for the narrowed scope set.

    The effective scopes are sorted again here so the handle and the returned
    scope list depend only on the set, never on how the request was written:
    the same set always yields the same access identifier.
    """
    if audienced.get("state") != "audienced":
        return audienced
    effective = sorted(audienced["effective"])
    material = "|".join(
        [
            audienced["issuer"],
            audienced["client"]["client_id"],
            audienced["grant_type"],
            " ".join(effective),
            audienced["audience"],
            str(audienced["now"]),
            str(audienced["ttl"]),
        ]
    )
    return {
        "state": "issued",
        "stage": "issue",
        "stages": list(STAGES),
        "allowed": True,
        "client_id": audienced["client"]["client_id"],
        "scope": effective,
        "audience": audienced["audience"],
        "ttl": audienced["ttl"],
        "access_id": hashlib.sha256(material.encode("utf-8")).hexdigest()[:16],
    }


def run_exchange(document, request):
    """Drive policy, request, scope, subset, audience and issue."""
    try:
        server = compile_server(document)
    except (ValueError, TypeError):
        return _reject("policy", "malformed_policy")
    try:
        read = read_request(server, request)
    except (ValueError, TypeError, AttributeError):
        return _reject("request", "malformed_request")
    if read.get("state") != "read":
        return read
    try:
        scoped = parse_scopes(read)
    except (ValueError, TypeError, KeyError):
        return _reject("scope", "malformed_scope")
    if scoped.get("state") != "scoped":
        return scoped
    try:
        narrowed = check_subset(scoped)
    except (ValueError, TypeError, KeyError):
        return _reject("subset", "malformed_subset")
    if narrowed.get("state") != "narrowed":
        return narrowed
    try:
        audienced = check_audience(narrowed)
    except (ValueError, TypeError, KeyError):
        return _reject("audience", "malformed_audience")
    if audienced.get("state") != "audienced":
        return audienced
    try:
        return issue(audienced)
    except (ValueError, TypeError, KeyError):
        return _reject("issue", "malformed_issue")