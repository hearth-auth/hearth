"""Calls that Hearth authenticates carry the credentials the client was given."""

import urllib.parse

import httpx
import pytest

from hearth import ConfigurationError, HearthClient

BASE = "http://localhost:8420"
DEVICE_URL = f"{BASE}/realms/r1/device_authorization"

PASSKEY_CALLS = {
    "begin": lambda c, **kw: c.webauthn_register_begin(password="pw", **kw),
    "complete": lambda c, **kw: c.webauthn_register_complete("cd", "ao", "o", **kw),
}


@pytest.mark.parametrize("secret", ["s3cret", None])
def test_start_device_flow_sends_the_client_secret(respx_mock, secret):
    respx_mock.get(f"{BASE}/realms/r1/.well-known/openid-configuration").respond(
        json={
            "issuer": f"{BASE}/realms/r1",
            "device_authorization_endpoint": DEVICE_URL,
        }
    )
    route = respx_mock.post(DEVICE_URL).respond(
        json={
            "device_code": "d",
            "user_code": "u",
            "verification_uri": "v",
            "expires_in": 300,
            "interval": 5,
        }
    )
    HearthClient(BASE, "r1", client_id="tv", client_secret=secret).start_device_flow()
    form = dict(urllib.parse.parse_qsl(route.calls.last.request.content.decode()))
    assert form == {"client_id": "tv"} | ({"client_secret": secret} if secret else {})


@pytest.mark.parametrize("call", PASSKEY_CALLS)
def test_passkey_registration_sends_the_user_token(respx_mock, call):
    route = respx_mock.post(f"{BASE}/realms/r1/webauthn/register/{call}").mock(
        return_value=httpx.Response(200, json={})
    )
    client = HearthClient(BASE, "r1", access_token="own")
    PASSKEY_CALLS[call](client)
    assert route.calls.last.request.headers["Authorization"] == "Bearer own"
    PASSKEY_CALLS[call](client, access_token="user")
    assert route.calls.last.request.headers["Authorization"] == "Bearer user"


@pytest.mark.parametrize("call", PASSKEY_CALLS)
def test_passkey_registration_without_a_token_is_a_setup_error(call):
    with pytest.raises(ConfigurationError, match="access_token"):
        PASSKEY_CALLS[call](HearthClient(BASE, "r1"))
