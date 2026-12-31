"""TDD tests for new Python SDK surface: PKCE, JWKS cache, verify_token,
client_credentials, device_flow, magic_link.

Written before implementation — run with:
  .venv/bin/pytest tests/test_new_surface.py -v
"""

from __future__ import annotations

import base64
import hashlib
import json
import time

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _make_ed25519_key() -> tuple:
    """Return (private_key, x_b64url, kid) for test JWT signing."""
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    raw = public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
    x_b64 = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    kid = "test-key-1"
    return private_key, x_b64, kid


def _make_jwks(x_b64: str, kid: str) -> dict:
    return {
        "keys": [
            {
                "kty": "OKP",
                "crv": "Ed25519",
                "x": x_b64,
                "kid": kid,
                "use": "sig",
                "alg": "EdDSA",
            }
        ]
    }


def _sign_jwt(private_key, payload: dict, kid: str) -> str:
    """Sign a JWT with an Ed25519 private key via PyJWT."""
    import jwt as pyjwt

    return pyjwt.encode(
        payload, private_key, algorithm="EdDSA", headers={"typ": "at+jwt", "kid": kid}
    )


def _valid_payload(issuer: str = "http://localhost:8420/realms/realm-1") -> dict:
    now = int(time.time())
    return {
        "sub": "user-abc",
        "iss": issuer,
        "aud": "hearth",
        "exp": now + 3600,
        "iat": now,
    }


# ---------------------------------------------------------------------------
# §7 — PKCE generation helper
# ---------------------------------------------------------------------------


class TestPkce:
    """Tests for generate_pkce_pair() (RFC 7636)."""

    def test_returns_pair_with_verifier_and_challenge(self):
        from hearth.pkce import generate_pkce_pair

        pair = generate_pkce_pair()
        assert pair.code_verifier
        assert pair.code_challenge

    def test_verifier_length_within_rfc_bounds(self):
        from hearth.pkce import generate_pkce_pair

        pair = generate_pkce_pair()
        # RFC 7636 §4.1: 43–128 characters
        assert 43 <= len(pair.code_verifier) <= 128

    def test_verifier_contains_only_unreserved_chars(self):
        import re

        from hearth.pkce import generate_pkce_pair

        pair = generate_pkce_pair()
        # RFC 7636 §4.1: ALPHA / DIGIT / "-" / "." / "_" / "~"
        assert re.fullmatch(r"[A-Za-z0-9\-._~]+", pair.code_verifier)

    def test_challenge_is_s256_of_verifier(self):
        from hearth.pkce import generate_pkce_pair

        pair = generate_pkce_pair()
        digest = hashlib.sha256(pair.code_verifier.encode("ascii")).digest()
        expected = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
        assert pair.code_challenge == expected

    def test_each_call_produces_different_pair(self):
        from hearth.pkce import generate_pkce_pair

        a = generate_pkce_pair()
        b = generate_pkce_pair()
        assert a.code_verifier != b.code_verifier

    def test_challenge_has_no_padding(self):
        from hearth.pkce import generate_pkce_pair

        pair = generate_pkce_pair()
        assert "=" not in pair.code_challenge


# ---------------------------------------------------------------------------
# §2 — JWKS cache with TTL
# ---------------------------------------------------------------------------


class TestJwksCache:
    """Tests for JwksCache: TTL, cache miss re-fetch, skip unknown kty."""

    def test_caches_ed25519_key_by_kid(self, respx_mock):
        from hearth.jwks import JwksCache

        _private_key, x_b64, kid = _make_ed25519_key()
        jwks = _make_jwks(x_b64, kid)
        respx_mock.get(
            "http://localhost:8420/realms/realm-1/.well-known/jwks.json"
        ).mock(return_value=httpx.Response(200, json=jwks))
        cache = JwksCache("http://localhost:8420/realms/realm-1/.well-known/jwks.json")
        key = cache.get_key(kid)
        assert key is not None

    def test_raises_jwks_fetch_error_on_http_failure(self, respx_mock):
        from hearth.errors import JWKSFetchError
        from hearth.jwks import JwksCache

        respx_mock.get(
            "http://localhost:8420/realms/realm-1/.well-known/jwks.json"
        ).mock(return_value=httpx.Response(503, text="down"))
        cache = JwksCache("http://localhost:8420/realms/realm-1/.well-known/jwks.json")
        with pytest.raises(JWKSFetchError):
            cache.get_key("some-kid")

    def test_refuses_an_oversized_jwks_body(self, respx_mock):
        from hearth.errors import JWKSFetchError
        from hearth.jwks import _MAX_BODY, JwksCache

        respx_mock.get(
            "http://localhost:8420/realms/realm-1/.well-known/jwks.json"
        ).mock(return_value=httpx.Response(200, content=b"a" * (_MAX_BODY + 16)))
        cache = JwksCache("http://localhost:8420/realms/realm-1/.well-known/jwks.json")
        # The size guard must fire during streaming, before the body is parsed.
        with pytest.raises(JWKSFetchError, match="exceeds"):
            cache.get_key("some-kid")

    def test_refetches_on_kid_cache_miss(self, respx_mock):
        from hearth.jwks import JwksCache

        _private_key, x_b64, kid = _make_ed25519_key()
        jwks = _make_jwks(x_b64, kid)
        # First call returns empty JWKS, second returns the real one
        call_count = [0]

        def handler(request):
            call_count[0] += 1
            if call_count[0] == 1:
                return httpx.Response(200, json={"keys": []})
            return httpx.Response(200, json=jwks)

        respx_mock.get(
            "http://localhost:8420/realms/realm-1/.well-known/jwks.json"
        ).mock(side_effect=handler)
        cache = JwksCache("http://localhost:8420/realms/realm-1/.well-known/jwks.json")
        key = cache.get_key(kid)
        assert key is not None
        assert call_count[0] == 2  # fetched twice (initial miss + retry)

    def test_raises_on_kid_not_found_after_refetch(self, respx_mock):
        # openspec/specs/sdk-support-contract/spec.md: JWKSFetchError is for an unreachable or invalid JWKS
        # endpoint. A kid the endpoint does not publish is a bad token.
        from hearth.errors import JWKSFetchError, TokenInvalidError
        from hearth.jwks import JwksCache

        respx_mock.get(
            "http://localhost:8420/realms/realm-1/.well-known/jwks.json"
        ).mock(return_value=httpx.Response(200, json={"keys": []}))
        cache = JwksCache("http://localhost:8420/realms/realm-1/.well-known/jwks.json")
        with pytest.raises(TokenInvalidError) as excinfo:
            cache.get_key("missing-kid")
        assert not isinstance(excinfo.value, JWKSFetchError)
        with pytest.raises(TokenInvalidError):
            cache.get_key("missing-kid")

    def test_skips_non_okp_keys_without_error(self, respx_mock):
        from hearth.jwks import JwksCache

        _private_key, x_b64, kid = _make_ed25519_key()
        jwks = {
            "keys": [
                # RSA key (should be skipped)
                {"kty": "RSA", "n": "abc", "e": "AQAB", "kid": "rsa-1"},
                # Valid OKP key
                {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": x_b64,
                    "kid": kid,
                    "use": "sig",
                    "alg": "EdDSA",
                },
            ]
        }
        respx_mock.get(
            "http://localhost:8420/realms/realm-1/.well-known/jwks.json"
        ).mock(return_value=httpx.Response(200, json=jwks))
        cache = JwksCache("http://localhost:8420/realms/realm-1/.well-known/jwks.json")
        # OKP key found; RSA skip didn't raise
        key = cache.get_key(kid)
        assert key is not None

    def test_respects_cache_control_max_age(self, respx_mock):
        from hearth.jwks import JwksCache

        _private_key, x_b64, kid = _make_ed25519_key()
        jwks = _make_jwks(x_b64, kid)
        respx_mock.get(
            "http://localhost:8420/realms/realm-1/.well-known/jwks.json"
        ).mock(
            return_value=httpx.Response(
                200, json=jwks, headers={"Cache-Control": "max-age=120"}
            )
        )
        cache = JwksCache("http://localhost:8420/realms/realm-1/.well-known/jwks.json")
        cache.get_key(kid)
        assert cache._ttl == 120.0

    def test_max_age_capped_at_24h(self, respx_mock):
        from hearth.jwks import JwksCache

        _private_key, x_b64, kid = _make_ed25519_key()
        jwks = _make_jwks(x_b64, kid)
        respx_mock.get(
            "http://localhost:8420/realms/realm-1/.well-known/jwks.json"
        ).mock(
            return_value=httpx.Response(
                200, json=jwks, headers={"Cache-Control": "max-age=999999"}
            )
        )
        cache = JwksCache("http://localhost:8420/realms/realm-1/.well-known/jwks.json")
        cache.get_key(kid)
        assert cache._ttl <= 86400.0


# ---------------------------------------------------------------------------
# §2 — verify_token() with full EdDSA signature verification
# ---------------------------------------------------------------------------


class TestVerifyToken:
    """verify_token must do full Ed25519 signature verification and claim checks."""

    def _client(self, **kw):
        from hearth.client import HearthClient

        return HearthClient("http://localhost:8420", realm_id="realm-1", **kw)

    def _setup_jwks_mock(self, respx_mock, x_b64: str, kid: str):
        jwks = _make_jwks(x_b64, kid)
        respx_mock.get(
            "http://localhost:8420/realms/realm-1/.well-known/jwks.json"
        ).mock(return_value=httpx.Response(200, json=jwks))

    def test_returns_claims_for_valid_token(self, respx_mock):
        private_key, x_b64, kid = _make_ed25519_key()
        self._setup_jwks_mock(respx_mock, x_b64, kid)
        token = _sign_jwt(private_key, _valid_payload(), kid)
        claims = self._client().verify_token(token)
        assert claims.subject() == "user-abc"
        assert claims.issuer() == "http://localhost:8420/realms/realm-1"

    def test_raises_token_invalid_on_bad_signature(self, respx_mock):
        from hearth.errors import TokenInvalidError

        private_key, _x_b64, kid = _make_ed25519_key()
        # Publish a different key than was used to sign
        _, x_b64_wrong, _ = _make_ed25519_key()
        jwks = {
            "keys": [
                {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": x_b64_wrong,
                    "kid": kid,
                    "use": "sig",
                    "alg": "EdDSA",
                }
            ]
        }
        respx_mock.get(
            "http://localhost:8420/realms/realm-1/.well-known/jwks.json"
        ).mock(return_value=httpx.Response(200, json=jwks))
        token = _sign_jwt(private_key, _valid_payload(), kid)
        with pytest.raises(TokenInvalidError):
            self._client().verify_token(token)

    def test_raises_token_expired(self, respx_mock):
        from hearth.errors import TokenExpiredError

        private_key, x_b64, kid = _make_ed25519_key()
        self._setup_jwks_mock(respx_mock, x_b64, kid)
        payload = _valid_payload()
        payload["exp"] = int(time.time()) - 10  # already expired
        token = _sign_jwt(private_key, payload, kid)
        with pytest.raises(TokenExpiredError):
            self._client().verify_token(token)

    def test_raises_token_issuer_error(self, respx_mock):
        from hearth.errors import TokenIssuerError

        private_key, x_b64, kid = _make_ed25519_key()
        self._setup_jwks_mock(respx_mock, x_b64, kid)
        payload = _valid_payload(issuer="https://wrong.example.com")
        token = _sign_jwt(private_key, payload, kid)
        with pytest.raises(TokenIssuerError):
            self._client().verify_token(token)

    def test_raises_token_audience_error(self, respx_mock):
        from hearth.errors import TokenAudienceError

        private_key, x_b64, kid = _make_ed25519_key()
        self._setup_jwks_mock(respx_mock, x_b64, kid)
        token = _sign_jwt(private_key, _valid_payload(), kid)
        with pytest.raises(TokenAudienceError):
            self._client().verify_token(token, audience="wrong-client")

    def test_raises_token_invalid_for_malformed_jwt(self, respx_mock):
        from hearth.errors import TokenInvalidError

        _private_key, x_b64, kid = _make_ed25519_key()
        self._setup_jwks_mock(respx_mock, x_b64, kid)
        with pytest.raises(TokenInvalidError):
            self._client().verify_token("not.a.valid.jwt.at.all")

    def test_raises_token_invalid_for_wrong_algorithm(self, respx_mock):
        from hearth.errors import TokenInvalidError

        _private_key, x_b64, kid = _make_ed25519_key()
        self._setup_jwks_mock(respx_mock, x_b64, kid)
        # Craft JWT with alg=HS256
        header = (
            base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "kid": kid}).encode())
            .rstrip(b"=")
            .decode()
        )
        payload = (
            base64.urlsafe_b64encode(json.dumps(_valid_payload()).encode())
            .rstrip(b"=")
            .decode()
        )
        token = f"{header}.{payload}.fake_signature"
        with pytest.raises(TokenInvalidError):
            self._client().verify_token(token)

    def test_does_not_fallback_to_introspection(self, respx_mock):
        """verify_token MUST use local EdDSA verification, never introspection."""
        private_key, x_b64, kid = _make_ed25519_key()
        self._setup_jwks_mock(respx_mock, x_b64, kid)
        token = _sign_jwt(private_key, _valid_payload(), kid)
        # No introspect endpoint is mocked — if verify_token called it, test would error
        claims = self._client().verify_token(token)
        assert claims.subject() == "user-abc"

    def test_audience_checked_when_not_specified(self, respx_mock):
        """Without an audience param, aud is checked against the default "hearth"."""
        from hearth.errors import TokenAudienceError

        private_key, x_b64, kid = _make_ed25519_key()
        self._setup_jwks_mock(respx_mock, x_b64, kid)
        token = _sign_jwt(private_key, {**_valid_payload(), "aud": "client-1"}, kid)
        with pytest.raises(TokenAudienceError):
            self._client().verify_token(token)

    def test_reuses_jwks_cache_on_second_call(self, respx_mock):
        """JWKS should not be re-fetched when cache is fresh."""
        private_key, x_b64, kid = _make_ed25519_key()
        call_count = [0]
        jwks = _make_jwks(x_b64, kid)

        def handler(request):
            call_count[0] += 1
            return httpx.Response(200, json=jwks)

        respx_mock.get(
            "http://localhost:8420/realms/realm-1/.well-known/jwks.json"
        ).mock(side_effect=handler)
        client = self._client()
        token = _sign_jwt(private_key, _valid_payload(), kid)
        client.verify_token(token)
        client.verify_token(token)
        assert call_count[0] == 1  # only fetched once


# ---------------------------------------------------------------------------
# §4.5.1 — client_credentials()
# ---------------------------------------------------------------------------


class TestClientCredentials:
    def _client(self):
        from hearth.client import HearthClient

        return HearthClient(
            "http://localhost:8420",
            realm_id="realm-1",
            client_id="svc-client",
            client_secret="super-secret",
        )

    def test_returns_token_response(self, respx_mock):
        respx_mock.post("http://localhost:8420/realms/realm-1/token").mock(
            return_value=httpx.Response(
                200,
                json={
                    "access_token": "eyJ...",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "scope": "read:users",
                },
            )
        )
        resp = self._client().client_credentials()
        assert resp.access_token == "eyJ..."
        assert resp.token_type == "Bearer"
        assert resp.expires_in == 3600

    def test_sends_credentials_in_body_not_query_params(self, respx_mock):
        captured = {}

        def handler(request):
            captured["content_type"] = request.headers.get("content-type", "")
            captured["body"] = request.content.decode()
            return httpx.Response(
                200,
                json={"access_token": "t", "token_type": "Bearer", "expires_in": 3600},
            )

        respx_mock.post("http://localhost:8420/realms/realm-1/token").mock(
            side_effect=handler
        )
        self._client().client_credentials()
        assert "application/x-www-form-urlencoded" in captured["content_type"]
        assert "client_id=svc-client" in captured["body"]
        assert "client_secret=super-secret" in captured["body"]
        assert "client_secret" not in str(
            respx_mock.calls[-1].request.url
        )  # not in query string

    def test_sends_grant_type_client_credentials(self, respx_mock):
        captured = {}

        def handler(request):
            captured["body"] = request.content.decode()
            return httpx.Response(
                200,
                json={"access_token": "t", "token_type": "Bearer", "expires_in": 3600},
            )

        respx_mock.post("http://localhost:8420/realms/realm-1/token").mock(
            side_effect=handler
        )
        self._client().client_credentials()
        assert "grant_type=client_credentials" in captured["body"]

    def test_sends_optional_scope(self, respx_mock):
        captured = {}

        def handler(request):
            captured["body"] = request.content.decode()
            return httpx.Response(
                200,
                json={"access_token": "t", "token_type": "Bearer", "expires_in": 3600},
            )

        respx_mock.post("http://localhost:8420/realms/realm-1/token").mock(
            side_effect=handler
        )
        self._client().client_credentials(scope="read:users write:users")
        assert (
            "scope=read%3Ausers+write%3Ausers" in captured["body"]
            or "scope=read" in captured["body"]
        )

    def test_raises_configuration_error_when_no_client_id(self):
        from hearth.client import HearthClient
        from hearth.errors import ConfigurationError

        client = HearthClient("http://localhost:8420", realm_id="realm-1")
        with pytest.raises(ConfigurationError):
            client.client_credentials()

    def test_raises_configuration_error_when_no_client_secret(self):
        from hearth.client import HearthClient
        from hearth.errors import ConfigurationError

        client = HearthClient(
            "http://localhost:8420", realm_id="realm-1", client_id="id"
        )
        with pytest.raises(ConfigurationError):
            client.client_credentials()


# ---------------------------------------------------------------------------
# §4.5.2 — device_authorization() + poll_device_token()
# ---------------------------------------------------------------------------


DISCOVERY_URL = "http://localhost:8420/realms/realm-1/.well-known/openid-configuration"
DISCOVERY_ISSUER = "http://localhost:8420/realms/realm-1"
# The path the server serves (`/realms/{realm}/device_authorization`).
DEVICE_URL = "http://localhost:8420/realms/realm-1/device_authorization"
DEVICE_OK = {
    "device_code": "d",
    "user_code": "u",
    "verification_uri": "v",
    "expires_in": 300,
    "interval": 5,
}


class TestDeviceFlow:
    def _client(self, **kw):
        from hearth.client import HearthClient

        return HearthClient(
            "http://localhost:8420",
            realm_id="realm-1",
            client_id="cli-app",
            **kw,
        )

    @staticmethod
    def _discovery(respx_mock, doc=None):
        doc = (
            {"issuer": DISCOVERY_ISSUER, "device_authorization_endpoint": DEVICE_URL}
            if doc is None
            else doc
        )
        return respx_mock.get(DISCOVERY_URL).mock(
            return_value=httpx.Response(200, json=doc)
        )

    def test_start_device_flow_returns_response(self, respx_mock):
        self._discovery(respx_mock)
        respx_mock.post(DEVICE_URL).mock(
            return_value=httpx.Response(
                200,
                json={
                    "device_code": "DEV123",
                    "user_code": "ABCD-1234",
                    "verification_uri": "https://auth.example.com/activate",
                    "expires_in": 300,
                    "interval": 5,
                },
            )
        )
        resp = self._client().start_device_flow()
        assert resp.device_code == "DEV123"
        assert resp.user_code == "ABCD-1234"
        assert resp.interval == 5

    def test_start_device_flow_sends_client_id(self, respx_mock):
        captured = {}

        def handler(request):
            captured["body"] = request.content.decode()
            return httpx.Response(
                200,
                json={
                    "device_code": "d",
                    "user_code": "u",
                    "verification_uri": "v",
                    "expires_in": 300,
                    "interval": 5,
                },
            )

        self._discovery(respx_mock)
        respx_mock.post(DEVICE_URL).mock(side_effect=handler)
        self._client().start_device_flow()
        assert "client_id=cli-app" in captured["body"]

    def test_start_device_flow_posts_to_the_discovered_endpoint(self, respx_mock):
        """The endpoint comes from discovery, not from a path the SDK builds (#634)."""
        elsewhere = "http://localhost:8420/realms/realm-1/somewhere/else"
        self._discovery(
            respx_mock,
            {"issuer": DISCOVERY_ISSUER, "device_authorization_endpoint": elsewhere},
        )
        route = respx_mock.post(elsewhere).mock(
            return_value=httpx.Response(200, json=DEVICE_OK)
        )
        self._client().start_device_flow()
        assert route.called

    def test_discovery_is_fetched_once(self, respx_mock):
        discovery = self._discovery(respx_mock)
        respx_mock.post(DEVICE_URL).mock(
            return_value=httpx.Response(200, json=DEVICE_OK)
        )
        client = self._client()
        client.start_device_flow()
        client.start_device_flow()
        assert discovery.call_count == 1

    def test_start_device_flow_without_a_discovered_endpoint_raises(self, respx_mock):
        """No device endpoint in discovery: raise, never guess a path."""
        from hearth.errors import DiscoveryError

        self._discovery(respx_mock, {"issuer": "http://localhost:8420/realms/realm-1"})
        with pytest.raises(DiscoveryError):
            self._client().start_device_flow()

    def test_start_device_flow_raises_when_discovery_fails(self, respx_mock):
        from hearth.errors import DiscoveryError

        respx_mock.get(DISCOVERY_URL).mock(return_value=httpx.Response(503))
        with pytest.raises(DiscoveryError):
            self._client().start_device_flow()

    def test_discovery_with_a_mismatched_issuer_is_refused(self, respx_mock):
        """RFC 8414 §3.3: the issuer must equal the address it was fetched for."""
        from hearth.errors import DiscoveryError

        self._discovery(
            respx_mock,
            {
                "issuer": "http://localhost:8420/realms/other",
                "device_authorization_endpoint": DEVICE_URL,
            },
        )
        with pytest.raises(DiscoveryError):
            self._client().start_device_flow()

    def test_discovery_with_no_issuer_is_refused(self, respx_mock):
        from hearth.errors import DiscoveryError

        self._discovery(respx_mock, {"device_authorization_endpoint": DEVICE_URL})
        with pytest.raises(DiscoveryError):
            self._client().start_device_flow()

    def test_poll_device_token_returns_token_on_success(self, respx_mock):
        respx_mock.post("http://localhost:8420/realms/realm-1/token").mock(
            return_value=httpx.Response(
                200,
                json={
                    "access_token": "eyJ...",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                },
            )
        )
        resp = self._client().poll_device_token("DEV123")
        assert resp is not None
        assert resp.access_token == "eyJ..."

    def test_poll_device_token_keeps_the_secret_from_another_client(self, respx_mock):
        from hearth.client import HearthClient

        route = respx_mock.post("http://localhost:8420/realms/realm-1/token").mock(
            return_value=httpx.Response(400, json={"error": "authorization_pending"})
        )
        client = HearthClient(
            "http://localhost:8420",
            realm_id="realm-1",
            client_id="own",
            client_secret="s3cret",
        )
        client.poll_device_token("DEV123", client_id="other")
        assert b"s3cret" not in route.calls[0].request.content
        client.poll_device_token("DEV123", client_id="own")
        assert b"s3cret" in route.calls[1].request.content

    def test_poll_device_token_returns_none_on_authorization_pending(self, respx_mock):
        respx_mock.post("http://localhost:8420/realms/realm-1/token").mock(
            return_value=httpx.Response(400, json={"error": "authorization_pending"})
        )
        result = self._client().poll_device_token("DEV123")
        assert result is None

    def test_poll_device_token_returns_none_on_slow_down(self, respx_mock):
        respx_mock.post("http://localhost:8420/realms/realm-1/token").mock(
            return_value=httpx.Response(400, json={"error": "slow_down"})
        )
        result = self._client().poll_device_token("DEV123")
        assert result is None

    def test_poll_device_token_raises_token_expired_on_expired_token(self, respx_mock):
        from hearth.errors import TokenExpiredError

        respx_mock.post("http://localhost:8420/realms/realm-1/token").mock(
            return_value=httpx.Response(400, json={"error": "expired_token"})
        )
        with pytest.raises(TokenExpiredError):
            self._client().poll_device_token("DEV123")

    def test_poll_device_token_raises_on_other_errors(self, respx_mock):
        from hearth.errors import HearthError

        respx_mock.post("http://localhost:8420/realms/realm-1/token").mock(
            return_value=httpx.Response(400, json={"error": "access_denied"})
        )
        with pytest.raises(HearthError):
            self._client().poll_device_token("DEV123")

    def test_start_device_flow_raises_configuration_error_when_no_client_id(self):
        from hearth.client import HearthClient
        from hearth.errors import ConfigurationError

        client = HearthClient("http://localhost:8420", realm_id="realm-1")
        with pytest.raises(ConfigurationError):
            client.start_device_flow()


# ---------------------------------------------------------------------------
# §4.5.3 — request_magic_link()
# ---------------------------------------------------------------------------


class TestMagicLink:
    def _client(self):
        from hearth.client import HearthClient

        return HearthClient("http://localhost:8420", realm_id="realm-1")

    def test_posts_to_correct_endpoint(self, respx_mock):
        respx_mock.post("http://localhost:8420/v1/realm-1/auth/magic-link").mock(
            return_value=httpx.Response(
                202,
                json={"message": "If an account exists, a magic link has been sent"},
            )
        )
        self._client().request_magic_link("user@example.com")

    def test_sends_email_in_json_body(self, respx_mock):
        captured = {}

        def handler(request):
            captured["json"] = json.loads(request.content)
            return httpx.Response(202, json={"message": "ok"})

        respx_mock.post("http://localhost:8420/v1/realm-1/auth/magic-link").mock(
            side_effect=handler
        )
        self._client().request_magic_link("user@example.com")
        assert captured["json"] == {"email": "user@example.com"}

        page = "http://localhost:8420/realms/realm-1/authorize?client_id=shop"
        self._client().request_magic_link("user@example.com", return_to=page)
        assert captured["json"] == {"email": "user@example.com", "return_to": page}

    def test_does_not_raise_on_202(self, respx_mock):
        """202 Accepted must not raise (enumeration resistance — always 202)."""
        respx_mock.post("http://localhost:8420/v1/realm-1/auth/magic-link").mock(
            return_value=httpx.Response(202, json={"message": "ok"})
        )
        self._client().request_magic_link("nobody@example.com")

    def test_raises_hearth_error_on_429(self, respx_mock):
        from hearth.errors import HearthError

        respx_mock.post("http://localhost:8420/v1/realm-1/auth/magic-link").mock(
            return_value=httpx.Response(429, text="too many requests")
        )
        with pytest.raises(HearthError) as exc_info:
            self._client().request_magic_link("user@example.com")
        assert exc_info.value.status_code == 429

    def test_exchange_returns_token_response(self, respx_mock):
        respx_mock.post("http://localhost:8420/realms/realm-1/token").mock(
            return_value=httpx.Response(
                200,
                json={
                    "access_token": "at",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                },
            )
        )
        result = self._client().exchange_magic_link("magic-token-xyz")
        assert result.access_token == "at"
        assert result.token_type == "Bearer"

    def test_exchange_sends_magic_link_grant_with_token_in_body(self, respx_mock):
        captured = {}

        def handler(request):
            captured["body"] = request.content.decode()
            return httpx.Response(
                200,
                json={
                    "access_token": "at",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                },
            )

        respx_mock.post("http://localhost:8420/realms/realm-1/token").mock(
            side_effect=handler
        )
        from hearth.client import HearthClient

        HearthClient(
            "http://localhost:8420",
            realm_id="realm-1",
            client_id="cid",
            client_secret="sec",
        ).exchange_magic_link("magic-token-xyz")
        assert "grant_type=urn%3Ahearth%3Agrant-type%3Amagic-link" in captured["body"]
        assert "token=magic-token-xyz" in captured["body"]
        assert "client_id=cid" in captured["body"]
        assert "client_secret=sec" in captured["body"]

    def test_exchange_raises_hearth_error_on_invalid_token(self, respx_mock):
        from hearth.errors import HearthError

        respx_mock.post("http://localhost:8420/realms/realm-1/token").mock(
            return_value=httpx.Response(400, json={"error": "invalid_grant"})
        )
        with pytest.raises(HearthError):
            self._client().exchange_magic_link("expired")


# ---------------------------------------------------------------------------
# New types exposed via hearth package
# ---------------------------------------------------------------------------


class TestNewPublicTypes:
    """Smoke-test that new types are importable from the top-level package."""

    def test_pkce_pair_importable(self):
        from hearth import PkcePair

        assert PkcePair

    def test_device_authorization_response_importable(self):
        from hearth import DeviceAuthorizationResponse

        p = DeviceAuthorizationResponse(
            device_code="d",
            user_code="u",
            verification_uri="v",
            expires_in=300,
            interval=5,
        )
        assert p.device_code == "d"

    def test_no_session_version_feed(self):
        import hearth

        names = [*dir(hearth), *dir(hearth.HearthClient)]
        assert [n for n in names if n.lower().startswith("sv")] == []


def test_validate_discovery_endpoints():
    import pytest

    from hearth.client import _validate_discovery_endpoints
    from hearth.errors import DiscoveryError

    base = "https://auth.example.com"
    good = {
        "issuer": base + "/realms/acme",
        "jwks_uri": base + "/realms/acme/.well-known/jwks.json",
        "token_endpoint": base + "/realms/acme/token",
    }
    _validate_discovery_endpoints(good, base, base)

    _validate_discovery_endpoints(
        {"issuer": "https://auth.example.com:443", "token_endpoint": base + "/token"},
        base,
        base,
    )

    with pytest.raises(DiscoveryError):
        _validate_discovery_endpoints(
            {"issuer": base, "token_endpoint": "https://evil.example.com/token"},
            base,
            base,
        )

    insecure = "http://auth.example.com"
    with pytest.raises(DiscoveryError):
        _validate_discovery_endpoints(
            {"issuer": insecure, "token_endpoint": insecure + "/token"},
            insecure,
            insecure,
        )

    loop = "http://127.0.0.1:8420"
    _validate_discovery_endpoints(
        {"issuer": "http://localhost:8420", "token_endpoint": loop + "/token"},
        "http://localhost:8420",
        loop,
    )


def test_http_clients_refuse_redirects():
    from hearth import HearthClient
    from hearth.jwks import JwksCache

    c = HearthClient(base_url="https://auth.example.com/realms/acme", realm_id="acme")
    assert c._http.follow_redirects is False

    cache = JwksCache("https://auth.example.com/realms/acme/.well-known/jwks.json")
    assert cache._http.follow_redirects is False


def test_client_refuses_plaintext_non_loopback_base():
    from hearth.admin import AdminClient
    from hearth.client import HearthClient
    from hearth.errors import ConfigurationError

    for build in (
        lambda u: HearthClient(u, "acme"),
        lambda u: AdminClient(u, "token", "acme"),
    ):
        with pytest.raises(ConfigurationError):
            build("http://auth.example.com")
    # loopback http and https are accepted at construction
    HearthClient("http://127.0.0.1:8420", "acme")
    HearthClient("https://auth.example.com", "acme")


def test_bootstrap_and_jwks_cache_refuse_unsafe_urls():
    from hearth.client import HearthClient
    from hearth.errors import ConfigurationError
    from hearth.jwks import JwksCache

    for bad in (
        "http://auth.example.com",  # plaintext, non-loopback
        "ftp://localhost",  # non-http(s) scheme, even on loopback
        "https://",  # no host
    ):
        with pytest.raises(ConfigurationError):
            HearthClient.bootstrap(bad)
        with pytest.raises(ConfigurationError):
            JwksCache(f"{bad}/.well-known/jwks.json" if bad != "https://" else bad)
    # loopback http and https are accepted
    JwksCache("http://127.0.0.1:8420/.well-known/jwks.json")
    JwksCache("https://auth.example.com/.well-known/jwks.json")


@pytest.mark.parametrize(
    "base, setting, root, realm",
    [
        ("https://h.example.com", "acme", "https://h.example.com", "acme"),
        ("https://h.example.com/realms/acme", "", "https://h.example.com", "acme"),
        ("https://h.example.com/realms/acme", "acme", "https://h.example.com", "acme"),
        (
            "https://h.example.com/auth/realms/acme",
            "acme",
            "https://h.example.com/auth",
            "acme",
        ),
        ("https://h.example.com/realms/acme/", "", "https://h.example.com", "acme"),
        (
            "https://h.example.com/realms/11111111-1111-1111-1111-111111111111",
            "",
            "https://h.example.com",
            "11111111-1111-1111-1111-111111111111",
        ),
    ],
)
def test_split_base_table(base, setting, root, realm):
    from hearth.client import _split_base

    r, rl, iss = _split_base(base, setting)
    assert (r, rl) == (root, realm)
    assert iss == f"{root}/realms/{realm}"


@pytest.mark.parametrize(
    "base, setting",
    [
        ("https://h.example.com/realms/acme", "other"),
        ("https://h.example.com", "11111111-1111-1111-1111-111111111111"),
        (
            "https://h.example.com/realms/11111111-1111-1111-1111-111111111111",
            "11111111-1111-1111-1111-111111111111",
        ),
        ("https://h.example.com?x=1", "acme"),
        ("https://h.example.com#frag", "acme"),
        # Not a realm name: each would send the request to another address.
        ("https://h.example.com", "../x?y="),
        ("https://h.example.com", ".."),
        ("https://h.example.com", "acme/../other"),
        ("https://h.example.com", "acme#"),
        ("https://h.example.com", "acme\n"),
        ("https://h.example.com/realms/acme%2F..%2Fother", ""),
    ],
)
def test_split_base_rejects(base, setting):
    from hearth.client import _split_base
    from hearth.errors import ConfigurationError

    with pytest.raises(ConfigurationError):
        _split_base(base, setting)
