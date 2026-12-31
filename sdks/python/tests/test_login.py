"""Tests for HearthClient.begin_login and complete_login (HEA-1592)."""

from __future__ import annotations

import base64
import hashlib
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

import pytest
import respx

from hearth import HearthClient, LoginBeginResult
from hearth.errors import ConfigurationError
from hearth.types import TokenResponse


def make_client(**kwargs) -> HearthClient:
    defaults = {
        "base_url": "https://auth.example.com",
        "realm_id": "test-realm",
        "client_id": "test-client",
        "client_secret": "s3cr3t",
    }
    defaults.update(kwargs)
    return HearthClient(**defaults)


# ── begin_login ───────────────────────────────────────────────────────────────


class TestBeginLogin:
    def test_returns_login_begin_result(self):
        client = make_client()
        result = client.begin_login("https://app.example.com/callback")
        assert isinstance(result, LoginBeginResult)

    def test_authorization_url_contains_code_challenge_derived_from_verifier(self):
        client = make_client()
        result = client.begin_login("https://app.example.com/callback")
        params = parse_qs(urlparse(result.authorization_url).query)
        challenge = params["code_challenge"][0]

        # Recompute challenge from verifier
        digest = hashlib.sha256(result.code_verifier.encode("ascii")).digest()
        expected = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        assert challenge == expected, (
            "code_challenge must be BASE64URL(SHA256(code_verifier))"
        )

    def test_state_is_non_empty_and_present_in_url(self):
        client = make_client()
        result = client.begin_login("https://app.example.com/callback")
        assert result.state, "state must not be empty"
        params = parse_qs(urlparse(result.authorization_url).query)
        assert params["state"][0] == result.state

    def test_required_query_params_are_present(self):
        client = make_client()
        result = client.begin_login(
            "https://app.example.com/callback", "openid profile"
        )
        params = parse_qs(urlparse(result.authorization_url).query)
        assert params["response_type"][0] == "code"
        assert params["client_id"][0] == "test-client"
        assert params["redirect_uri"][0] == "https://app.example.com/callback"
        assert params["scope"][0] == "openid profile"
        assert params["code_challenge_method"][0] == "S256"

    def test_defaults_scope_to_openid(self):
        client = make_client()
        result = client.begin_login("https://app.example.com/callback")
        params = parse_qs(urlparse(result.authorization_url).query)
        assert params["scope"][0] == "openid"

    def test_organization_prompt_and_resource_are_sent(self):
        result = make_client().begin_login(
            "https://app.example.com/callback",
            organization="acme",
            prompt="login",
            resource="https://api.example.com/v1?a=b",
        )
        params = parse_qs(urlparse(result.authorization_url).query)
        assert params["organization"] == ["acme"]
        assert params["prompt"] == ["login"]
        assert params["resource"] == ["https://api.example.com/v1?a=b"]

    def test_options_left_out_are_not_sent(self):
        result = make_client().begin_login("https://app.example.com/callback")
        params = parse_qs(urlparse(result.authorization_url).query)
        assert not params.keys() & {"organization", "prompt", "resource"}

    def test_an_empty_organization_is_not_dropped(self):
        """Dropped, the user would be signed in without any organization."""
        result = make_client().begin_login(
            "https://app.example.com/callback", organization=""
        )
        query = urlparse(result.authorization_url).query
        assert parse_qs(query, keep_blank_values=True)["organization"] == [""]

    def test_raises_configuration_error_when_client_id_missing(self):
        client = make_client(client_id=None)
        with pytest.raises(ConfigurationError):
            client.begin_login("https://app.example.com/callback")


# ── complete_login ────────────────────────────────────────────────────────────


class TestCompleteLogin:
    def test_calls_exchange_code_with_verifier(self):
        client = make_client()
        mock_response = TokenResponse(
            access_token="eyJ.access.token",
            token_type="Bearer",
            expires_in=3600,
        )
        with patch.object(
            client, "exchange_code", return_value=mock_response
        ) as mock_ec:
            result = client.complete_login(
                "auth-code-xyz",
                "my-verifier-abc",
                "https://app.example.com/callback",
            )
        mock_ec.assert_called_once_with(
            "auth-code-xyz",
            "test-client",
            "s3cr3t",
            "https://app.example.com/callback",
            "my-verifier-abc",
        )
        assert result.access_token == "eyJ.access.token"

    @respx.mock
    def test_a_public_client_signs_in_without_a_secret(self):
        client = make_client(client_secret=None)
        route = respx.post(url__regex=r".*/token$").respond(
            json={"access_token": "a", "token_type": "Bearer", "expires_in": 900}
        )
        client.complete_login("code", "verifier", "https://app.example.com/callback")
        client.refresh_tokens("refresh", "test-client")
        for call in route.calls:
            assert b"client_id=test-client" in call.request.content
            assert b"client_secret" not in call.request.content

    def test_raises_configuration_error_when_no_client_credentials(self):
        client = make_client(client_id=None, client_secret=None)
        with pytest.raises(ConfigurationError):
            client.complete_login(
                "code", "verifier", "https://app.example.com/callback"
            )

    def test_an_empty_verifier_is_refused(self):
        with pytest.raises(ConfigurationError, match="code_verifier"):
            make_client().complete_login("code", "", "https://app.example.com/callback")

    @respx.mock
    @pytest.mark.parametrize(
        ("client_id", "given", "sent"),
        [
            ("test-client", None, ["s3cr3t"]),
            ("test-client", "other-secret", ["other-secret"]),
            # The configured secret belongs to the configured client only.
            ("other-client", None, None),
        ],
    )
    def test_the_configured_secret_is_the_default(self, client_id, given, sent):
        route = respx.post(url__regex=r".*/token$").respond(
            json={"access_token": "a", "token_type": "Bearer", "expires_in": 900}
        )
        client = make_client()
        client.exchange_code("code", client_id, given, "https://app.example.com/cb")
        client.refresh_tokens("refresh", client_id, given)
        assert len(route.calls) == 2
        for call in route.calls:
            form = parse_qs(call.request.content.decode())
            assert form.get("client_secret") == sent
