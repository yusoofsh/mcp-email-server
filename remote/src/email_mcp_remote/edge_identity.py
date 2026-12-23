"""Verified upstream identity for the browser consent step.

When an authentication proxy already authenticated the browser, the OAuth
consent can trust the proxy's signed assertion instead of the local password
form. Only Cloudflare Access is supported: the assertion is an RS256 JWT whose
signature is checked against the team's published JWKS, and whose ``iss``,
``aud``, ``exp`` and ``nbf`` claims are validated before its identity is used.

The proxy must be the only route to this server. A request without a valid
assertion keeps the existing password login unchanged.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from hmac import compare_digest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

ASSERTION_HEADER = "cf-access-jwt-assertion"
SUPPORTED_PROVIDER = "cloudflare-access"
JWKS_TTL = 3600.0
JWKS_MIN_REFETCH = 60.0
CLOCK_SKEW = 30.0
MAX_TOKEN_BYTES = 8192
MAX_JWKS_BYTES = 1 << 20
TEAM_DOMAIN_RE = re.compile(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+\Z")


def _b64d(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError):
        return None


@dataclass(frozen=True)
class EdgeIdentityConfig:
    """Deployment configuration for a supported edge identity provider."""

    provider: str
    team_domain: str
    audience: tuple[str, ...]
    subjects: tuple[str, ...]

    def __post_init__(self) -> None:
        if self.provider != SUPPORTED_PROVIDER:
            raise ValueError(f"Unsupported edge identity provider {self.provider!r}")
        if not TEAM_DOMAIN_RE.fullmatch(self.team_domain or ""):
            raise ValueError("Edge identity team domain must be a bare hostname")
        if not self.audience or any(not value for value in self.audience):
            raise ValueError("Edge identity audience is required")
        if not self.subjects or any(not value.strip() for value in self.subjects):
            raise ValueError("Edge identity subject allowlist is required")


class EdgeIdentityVerifier:
    """Verify a proxy assertion and resolve the identity it vouches for."""

    def __init__(self, config: EdgeIdentityConfig, fetch=None) -> None:
        self._config = config
        self._issuer = "https://" + config.team_domain
        self._certs_url = self._issuer + "/cdn-cgi/access/certs"
        self._fetch = fetch or self._download
        self._lock = threading.Lock()
        self._keys: dict[str, rsa.RSAPublicKey] = {}
        self._fetched_at = 0.0
        self._last_attempt = 0.0

    @classmethod
    def from_env(cls, provider, team_domain, audience, subjects, fetch=None):
        """Build a verifier, or None when no provider is configured."""
        provider = (provider or "").strip()
        team_domain = (team_domain or "").strip().lower().removeprefix("https://").strip("/")
        values = tuple(value.strip() for value in (audience or "").split(",") if value.strip())
        allowed = tuple(value.strip() for value in (subjects or "").split(",") if value.strip())
        if not provider and not team_domain and not values and not allowed:
            return None
        if not provider:
            raise ValueError("MCP_AUTH_EDGE_IDENTITY is required when edge identity values are set")
        if not values:
            raise ValueError("MCP_AUTH_EDGE_AUDIENCE is required for edge identity")
        if not allowed:
            raise ValueError("MCP_AUTH_EDGE_SUBJECTS is required to enable edge identity")
        return cls(EdgeIdentityConfig(provider, team_domain, values, allowed), fetch=fetch)

    def subject(self, headers, now=None):
        """Return the vouched identity, or None when the request carries no valid assertion."""
        token = headers.get(ASSERTION_HEADER) if headers is not None else None
        if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_BYTES:
            return None
        token = token.strip()
        parts = token.split(".")
        if len(parts) != 3:
            return None
        header_bytes, claims_bytes, signature = _b64d(parts[0]), _b64d(parts[1]), _b64d(parts[2])
        if header_bytes is None or claims_bytes is None or signature is None:
            return None
        try:
            header = json.loads(header_bytes)
            claims = json.loads(claims_bytes)
        except (ValueError, UnicodeError):
            return None
        if not isinstance(header, dict) or not isinstance(claims, dict):
            return None
        if header.get("alg") != "RS256":
            return None
        key = self._key(str(header.get("kid") or ""), now)
        if key is None:
            return None
        try:
            key.verify(
                signature,
                (parts[0] + "." + parts[1]).encode("ascii"),
                padding.PKCS1v15(),
                hashes.SHA256(),
            )
        except (InvalidSignature, ValueError, TypeError):
            return None
        return self._trusted_subject(claims, now)

    def _trusted_subject(self, claims, now):
        if claims.get("iss") != self._issuer:
            return None
        audience = claims.get("aud")
        values = [audience] if isinstance(audience, str) else audience
        if not isinstance(values, list) or not any(value in self._config.audience for value in values):
            return None
        now = time.time() if now is None else now
        expires = _numeric_date(claims.get("exp"))
        if expires is None or now > expires + CLOCK_SKEW:
            return None
        not_before = _numeric_date(claims.get("nbf"))
        if not_before is not None and now < not_before - CLOCK_SKEW:
            return None
        for name in ("email", "sub", "common_name"):
            value = claims.get(name)
            if isinstance(value, str) and value.strip():
                identity = value.strip()
                # A valid signature only proves the proxy issued the assertion. The
                # identity must also be one the operator named, or a broader Access
                # policy would hand the mailbox to any admitted user.
                if any(
                    compare_digest(identity.encode(), allowed.encode()) for allowed in self._config.subjects
                ):
                    return identity
                return None
        return None

    def _key(self, kid, now):
        with self._lock:
            key = self._cached_locked(kid, now)
        if key is not None:
            return key
        if not self._refetch_allowed(now):
            return None
        self._refresh(now)
        with self._lock:
            return self._cached_locked(kid, now)

    def _cached_locked(self, kid, now):
        now = time.time() if now is None else now
        if not self._keys or now - self._fetched_at > JWKS_TTL:
            return None
        if kid:
            return self._keys.get(kid)
        return next(iter(self._keys.values())) if len(self._keys) == 1 else None

    def _refetch_allowed(self, now):
        now = time.time() if now is None else now
        with self._lock:
            if self._last_attempt and now - self._last_attempt < JWKS_MIN_REFETCH:
                return False
            self._last_attempt = now
            return True

    def _refresh(self, now):
        try:
            document = self._fetch(self._certs_url)
        except Exception:
            return
        if not isinstance(document, dict):
            return
        keys = {}
        for jwk in document.get("keys") or []:
            if not isinstance(jwk, dict) or (jwk.get("kty") or "RSA") != "RSA":
                continue
            modulus, exponent = _b64d(jwk.get("n")), _b64d(jwk.get("e"))
            if not modulus or not exponent:
                continue
            try:
                key = rsa.RSAPublicNumbers(
                    int.from_bytes(exponent, "big"), int.from_bytes(modulus, "big")
                ).public_key()
            except (ValueError, TypeError):
                continue
            if key.key_size < 2048:
                continue
            keys[str(jwk.get("kid") or "")] = key
        if not keys:
            return
        with self._lock:
            self._keys = keys
            self._fetched_at = time.time() if now is None else now

    @staticmethod
    def _download(url):
        with urllib.request.urlopen(url, timeout=10) as response:  # noqa: S310 - fixed provider URL
            if response.status != 200:
                return None
            return json.loads(response.read(MAX_JWKS_BYTES))


def _numeric_date(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)
