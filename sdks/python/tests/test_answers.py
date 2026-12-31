"""What the client accepts from a server, and what it shows of it in errors and logs."""

from __future__ import annotations

import gzip
import time

import httpx
import pytest

from hearth import HearthClient
from hearth.claims import Claims
from hearth.errors import (
    ConfigurationError,
    HearthError,
    HearthSdkError,
    RequiredActionError,
    TokenInvalidError,
)
from hearth.fastapi import HearthSettings, VerifiedClaims
from hearth.pkce import generate_pkce_pair
from hearth.types import (
    BootstrapResponse,
    DeviceAuthorizationResponse,
    IntrospectRequest,
    Jwk,
    JwksDocument,
    LoginBeginResult,
    PkcePair,
    TokenResponse,
)

ISSUER = "http://localhost:8420/realms/realm-1"
JWKS_URL = f"{ISSUER}/.well-known/jwks.json"
JWT = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ1MSJ9.c2lnbmF0dXJl"

ED25519 = {
    "kty": "OKP",
    "crv": "Ed25519",
    "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
    "kid": "ed",
    "use": "sig",
    "alg": "EdDSA",
}
RSA = {"kty": "RSA", "n": "AQAB", "e": "AQAB", "kid": "rs", "use": "sig"}


def _client(**kwargs) -> HearthClient:
    return HearthClient(ISSUER, realm_id="realm-1", **kwargs)


class TestJwks:
    def test_keys_of_another_kind_are_skipped(self, respx_mock):
        later = {"kty": "AKP", "alg": "ML-DSA-65", "pub": "AQAB"}
        x25519 = {**ED25519, "crv": "X25519", "kid": "dh"}
        keys = [RSA, ED25519, later, x25519, {}, "text", None]
        respx_mock.get(JWKS_URL).mock(
            return_value=httpx.Response(200, json={"keys": keys})
        )

        assert _client().jwks().keys == [Jwk(**ED25519)]

    def test_a_document_can_be_built_from_jwk_objects(self):
        assert JwksDocument(keys=[Jwk(**ED25519)]).keys[0].kid == "ed"


class TestAnswerSize:
    @pytest.mark.parametrize("encoding", ["identity", "gzip"])
    def test_an_answer_over_the_limit_is_refused(self, respx_mock, encoding):
        body = b'{"keys": []' + b" " * (1 << 20) + b"}"
        if encoding == "gzip":
            body = gzip.compress(body)
        respx_mock.route().mock(
            return_value=httpx.Response(
                200, content=body, headers={"content-encoding": encoding}
            )
        )
        client = _client(client_id="c", client_secret="s")

        for call in (client.jwks, client.discovery, client.client_credentials):
            with pytest.raises(httpx.RequestError, match="exceeds"):
                call()
        # The decision check stays a deny.
        assert client.check_permission(JWT, "docs.write").allowed is False

    def test_a_large_error_answer_keeps_its_status(self, respx_mock):
        respx_mock.route().mock(
            return_value=httpx.Response(502, content=b"x" * (2 << 20))
        )
        with pytest.raises(HearthError) as raised:
            _client().jwks()
        assert raised.value.status_code == 502
        assert len(raised.value.message) == 1 << 20

    def test_a_compressed_answer_is_read(self, respx_mock):
        respx_mock.get(JWKS_URL).mock(
            return_value=httpx.Response(
                200,
                content=gzip.compress(b'{"keys": []}'),
                headers={"content-encoding": "gzip"},
            )
        )
        assert _client().jwks().keys == []


class TestNothingSecretIsShown:
    @pytest.mark.parametrize(
        "obj",
        [
            TokenResponse(
                access_token="s3cr3t",
                refresh_token="s3cr3t",
                id_token="s3cr3t",
                token_type="Bearer",
                expires_in=60,
            ),
            BootstrapResponse(
                admin_token="s3cr3t",
                access_token="s3cr3t",
                refresh_token="s3cr3t",
                realm_id="r",
                user_id="u",
            ),
            LoginBeginResult(
                authorization_url="https://h/authorize",
                state="st",
                code_verifier="s3cr3t",
            ),
            DeviceAuthorizationResponse(
                device_code="s3cr3t",
                user_code="AB-CD",
                verification_uri="https://h/device",
                expires_in=60,
            ),
            IntrospectRequest(token="s3cr3t", client_id="c", client_secret="s3cr3t"),
            PkcePair(code_verifier="s3cr3t", code_challenge="ch"),
            HearthSettings(client_secret="s3cr3t"),
        ],
        ids=lambda obj: type(obj).__name__,
    )
    def test_repr_and_str_leave_secrets_out(self, obj):
        assert "s3cr3t" not in repr(obj) + str(obj)
        assert "s3cr3t" in obj.model_dump_json()

    def test_a_generated_pkce_pair_leaves_the_verifier_out(self):
        pair = generate_pkce_pair()
        assert pair.code_verifier not in repr(pair)

    def test_a_malformed_token_answer_does_not_show_its_token(self, respx_mock):
        respx_mock.route().mock(
            return_value=httpx.Response(200, json={"access_token": "s3cr3t"})
        )
        with pytest.raises(ValueError) as err:
            _client(client_id="c", client_secret="s").client_credentials()
        assert "expires_in" in str(err.value)
        assert "s3cr3t" not in str(err.value)

    @pytest.mark.parametrize(
        "error",
        [
            HearthError(400, f'{{"error":"bad","token":"{JWT}"}}'),
            TokenInvalidError(f"no key for {JWT}"),
            ConfigurationError(f"line\\n{JWT}"),
        ],
        ids=lambda error: type(error).__name__,
    )
    def test_errors_redact_tokens(self, error):
        assert JWT not in str(error) + repr(error)
        assert "[redacted]" in str(error)

    def test_the_message_of_a_server_error_is_redacted_and_keeps_the_rest(self):
        error = HearthError(400, f'{{"error":"bad","token":"{JWT}"}}')
        assert error.message == '{"error":"bad","token":"[redacted]"}'

    @pytest.mark.parametrize("text", ["eyJ", "eyJhbGci", "eyJhbGci.eyJz", "a.b.c", ""])
    def test_other_text_is_kept(self, text):
        assert HearthError(400, text).message == text

    def test_redaction_is_linear(self):
        started = time.monotonic()
        HearthError(400, "eyJ" * 300_000)
        HearthError(400, "eyJ." * 200_000)
        assert time.monotonic() - started < 5


class TestClaimLists:
    @pytest.mark.parametrize("held", ["docs.write", {"docs.write": 1}, 7, True, None])
    def test_a_claim_that_is_not_a_list_grants_nothing(self, held):
        claims = Claims(
            {
                "sub": "u1",
                "iss": ISSUER,
                "permissions": held,
                "roles": held,
                "groups": held,
                "org_groups": held,
            }
        )
        assert claims.org_groups() == []
        verified = VerifiedClaims.from_claims(claims)
        assert (verified.permissions, verified.roles, verified.groups) == ([], [], [])
        assert not claims.hasPermission("docs.write")

    def test_only_strings_count_in_a_list(self):
        claims = Claims({"sub": "u1", "permissions": [1, None, "docs.write"]})
        assert VerifiedClaims.from_claims(claims).permissions == ["docs.write"]

    def test_a_scope_that_is_not_a_string_grants_nothing(self):
        claims = Claims({"scope": ["openid admin email"]})
        assert claims.scopes() == []
        assert not claims.hasScope("admin")


def test_one_except_catches_a_refusal_of_the_token_endpoint(respx_mock):
    respx_mock.route().mock(
        return_value=httpx.Response(401, json={"error": "invalid_client"})
    )
    with pytest.raises(HearthSdkError) as err:
        _client(client_id="c", client_secret="s").client_credentials()
    assert isinstance(err.value, HearthError)
    assert err.value.status_code == 401
    assert "invalid_client" in err.value.message


@pytest.mark.parametrize(
    ("actions", "expected"),
    [
        (["VERIFY_EMAIL", "UPDATE_PASSWORD"], ["VERIFY_EMAIL", "UPDATE_PASSWORD"]),
        (None, []),
    ],
)
@pytest.mark.parametrize(
    "call",
    [
        lambda c: c.complete_login("code", "verifier", "http://localhost/callback"),
        lambda c: c.refresh_tokens("refresh", "app"),
        lambda c: c.poll_device_token("device"),
        lambda c: c.exchange_magic_link("link"),
    ],
)
def test_pending_actions_are_named(respx_mock, call, actions, expected):
    respx_mock.post(f"{ISSUER}/token").mock(
        return_value=httpx.Response(
            400, json={"error": "required_actions_pending", "actions": actions}
        )
    )

    with pytest.raises(RequiredActionError) as raised:
        call(_client(client_id="app"))

    assert raised.value.required_actions == expected
