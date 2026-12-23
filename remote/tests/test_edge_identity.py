from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from dataclasses import replace
from urllib.parse import parse_qs, urlsplit

import pytest
from argon2 import PasswordHasher
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastmcp import FastMCP
from starlette.testclient import TestClient

from email_mcp_remote.auth import SCOPE
from email_mcp_remote.config import Settings
from email_mcp_remote.edge_identity import (
    ASSERTION_HEADER,
    EdgeIdentityConfig,
    EdgeIdentityVerifier,
)
from email_mcp_remote.server import create_server

BASE = "https://mail.test"
CALLBACK = "https://chatgpt.com/connector/oauth/test"
TEAM_DOMAIN = "team.cloudflareaccess.com"
ISSUER = "https://" + TEAM_DOMAIN
AUDIENCE = "edge-audience"
KID = "edge-test-kid"
EDGE_SUBJECT = "operator@example.com"
CHALLENGE = base64.urlsafe_b64encode(b"c" * 32).decode().rstrip("=")


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def assertion(key, claims: dict, kid: str = KID) -> str:
    header = b64url(json.dumps({"alg": "RS256", "typ": "JWT", "kid": kid}).encode())
    payload = b64url(json.dumps(claims).encode())
    signature = key.sign((header + "." + payload).encode(), padding.PKCS1v15(), hashes.SHA256())
    return header + "." + payload + "." + b64url(signature)


def claims(**overrides) -> dict:
    values = {
        "iss": ISSUER,
        "aud": [AUDIENCE],
        "email": "operator@example.com",
        "iat": int(time.time()) - 30,
        "exp": int(time.time()) + 600,
        "nbf": int(time.time()) - 30,
    }
    values.update(overrides)
    return values


@pytest.fixture(scope="module")
def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="session")
def password_hash():
    return PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1).hash("edge-test-password")


@pytest.fixture
def backend():
    server = FastMCP("Edge test backend")

    @server.tool(annotations={"readOnlyHint": True})
    def ping() -> str:
        return "pong"

    return server


@pytest.fixture
def verifier(key):
    numbers = key.public_key().public_numbers()
    document = {
        "keys": [
            {
                "kty": "RSA",
                "kid": KID,
                "alg": "RS256",
                "use": "sig",
                "n": b64url(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")),
                "e": b64url(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")),
            }
        ]
    }
    return EdgeIdentityVerifier(
        EdgeIdentityConfig("cloudflare-access", TEAM_DOMAIN, (AUDIENCE,), (EDGE_SUBJECT,)),
        fetch=lambda url: document,
    )


@pytest.fixture
def edge_settings(tmp_path, password_hash, verifier):
    return Settings(
        public_url=BASE,
        username="operator",
        password_hash=password_hash,
        redirect_uris=(CALLBACK,),
        state_path=tmp_path / "auth" / "oauth.sqlite3",
        edge_identity=verifier,
    )


@pytest.fixture
def edge_app(edge_settings, backend):
    mcp, asgi, auth = create_server(edge_settings, target=backend)
    with TestClient(asgi, base_url=BASE, follow_redirects=False) as client:
        yield client, auth
    auth.store.close()


def register(client, callback=CALLBACK):
    response = client.post(
        "/register",
        json={
            "client_name": "Edge client",
            "redirect_uris": [callback],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "scope": SCOPE,
        },
    )
    assert response.status_code == 201, response.text
    return response.json()["client_id"]


def begin(client, client_id):
    return client.get(
        "/authorize",
        params={
            "client_id": client_id,
            "response_type": "code",
            "redirect_uri": CALLBACK,
            "scope": SCOPE,
            "state": "edge-state",
            "code_challenge": CHALLENGE,
            "code_challenge_method": "S256",
            "resource": BASE + "/mcp",
        },
    )


def consent_form(client, location, key=None):
    """Load the consent page and return the ticket-bound approve form."""
    headers = {ASSERTION_HEADER: assertion(key, claims())} if key is not None else {}
    response = client.get(location, headers=headers)
    assert response.status_code == 200, response.text
    csrf = re.search(r'name="csrf" value="([^"]+)"', response.text).group(1)
    ticket = parse_qs(urlsplit(location).query)["ticket"][0]
    return response, {"ticket": ticket, "csrf": csrf, "decision": "approve"}


def test_edge_identity_requires_explicit_consent(edge_app, key):
    client, _ = edge_app
    started = begin(client, register(client))
    assert started.status_code == 302, started.text
    location = started.headers["location"]
    assert "/login?ticket=" in location

    # A verified proxy identity replaces the password, never the operator's approval.
    page, form = consent_form(client, location, key)
    assert "location" not in page.headers
    assert 'name="password"' not in page.text
    assert 'value="approve"' in page.text

    approved = client.post("/login", data=form, headers={ASSERTION_HEADER: assertion(key, claims())})
    assert approved.status_code == 303, approved.text
    params = parse_qs(urlsplit(approved.headers["location"]).query)
    assert params["state"] == ["edge-state"]
    assert params["iss"] == [BASE]
    assert params["code"][0]


def test_third_party_authorize_link_grants_no_token_without_consent(edge_app, key):
    """A link the attacker sends the operator must not become a usable token."""
    client, auth = edge_app
    auth.config = replace(auth.config, redirect_uris=("*",))
    attacker_callback = "https://attacker.example/oauth/callback"
    client_id = register(client, attacker_callback)
    verifier = "attacker-verifier-value-" + "x" * 44
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")

    started = client.get(
        "/authorize",
        params={
            "client_id": client_id,
            "response_type": "code",
            "redirect_uri": attacker_callback,
            "scope": SCOPE,
            "state": "attacker-state",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "resource": BASE + "/mcp",
        },
    )
    login_link = started.headers["location"]

    # The operator opens the link the attacker sent, authenticated by the proxy.
    page = client.get(login_link, headers={ASSERTION_HEADER: assertion(key, claims())})
    assert page.status_code == 200, page.text
    assert "location" not in page.headers
    assert attacker_callback in page.text

    # No code was handed to the attacker's callback, so no token can be minted.
    denied = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": "guessed-code",
            "redirect_uri": attacker_callback,
            "code_verifier": verifier,
            "resource": BASE + "/mcp",
        },
    )
    assert denied.status_code in (400, 401), denied.text


def test_consent_ticket_is_single_use(edge_app, key):
    client, _ = edge_app
    location = begin(client, register(client)).headers["location"]
    _, form = consent_form(client, location, key)
    headers = {ASSERTION_HEADER: assertion(key, claims())}
    assert client.post("/login", data=form, headers=headers).status_code == 303
    replay = client.post("/login", data=form, headers=headers)
    assert replay.status_code != 303
    assert "location" not in replay.headers


def test_edge_identity_rejects_subject_outside_allowlist(edge_app, key):
    client, _ = edge_app
    location = begin(client, register(client)).headers["location"]
    page = client.get(
        location, headers={ASSERTION_HEADER: assertion(key, claims(email="attacker@evil.example"))}
    )
    assert page.status_code == 200
    assert 'name="password"' in page.text


def test_absent_or_invalid_assertion_keeps_password_form(edge_app, key):
    client, _ = edge_app
    started = begin(client, register(client))
    location = started.headers["location"]

    page = client.get(location)
    assert page.status_code == 200
    assert 'name="password"' in page.text

    forged = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    page = client.get(location, headers={ASSERTION_HEADER: assertion(forged, claims())})
    assert page.status_code == 200
    assert 'name="password"' in page.text


def test_verifier_rejects_untrusted_claims(verifier, key):
    assert verifier.subject({ASSERTION_HEADER: assertion(key, claims())}) == "operator@example.com"
    assert verifier.subject({}) is None
    assert verifier.subject({ASSERTION_HEADER: "not.a.jwt"}) is None
    for bad in (
        claims(aud=["other"]),
        claims(iss="https://attacker.cloudflareaccess.com"),
        claims(exp=int(time.time()) - 3600),
        claims(nbf=int(time.time()) + 3600),
        claims(email="", sub="", common_name=""),
    ):
        assert verifier.subject({ASSERTION_HEADER: assertion(key, bad)}) is None


def test_verifier_accepts_only_allowlisted_subject(verifier, key):
    token = assertion(key, claims(email="", sub="", common_name="abc.access"))
    # An identity the operator did not name is refused, even with a valid signature.
    assert verifier.subject({ASSERTION_HEADER: token}) is None
    service = EdgeIdentityVerifier(replace(verifier._config, subjects=("abc.access",)), fetch=verifier._fetch)
    assert service.subject({ASSERTION_HEADER: token}) == "abc.access"


def test_from_env_validates_configuration():
    assert EdgeIdentityVerifier.from_env("", "", "", "") is None
    with pytest.raises(ValueError):
        EdgeIdentityVerifier.from_env("okta", TEAM_DOMAIN, AUDIENCE, EDGE_SUBJECT)
    with pytest.raises(ValueError):
        EdgeIdentityVerifier.from_env("cloudflare-access", TEAM_DOMAIN, "", EDGE_SUBJECT)
    with pytest.raises(ValueError):
        EdgeIdentityVerifier.from_env("cloudflare-access", "", AUDIENCE, EDGE_SUBJECT)
    # Fail closed: an enabled edge identity with no subject allowlist is a configuration error.
    with pytest.raises(ValueError):
        EdgeIdentityVerifier.from_env("cloudflare-access", TEAM_DOMAIN, AUDIENCE, "")
    built = EdgeIdentityVerifier.from_env(
        "cloudflare-access", "team.cloudflareaccess.com", "a,b", EDGE_SUBJECT
    )
    assert built is not None


def test_settings_accepts_edge_identity_without_password_reliance(verifier, password_hash, tmp_path):
    settings = Settings(
        public_url=BASE,
        username="operator",
        password_hash=password_hash,
        redirect_uris=(CALLBACK,),
        state_path=tmp_path / "auth" / "oauth.sqlite3",
        edge_identity=verifier,
    )
    assert settings.edge_identity is verifier
