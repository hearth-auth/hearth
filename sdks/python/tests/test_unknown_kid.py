"""Unknown ``kid`` values share one JWKS re-fetch (sdk-support-contract, "JWKS cache rules")."""

import httpx
import pytest

from hearth import jwks
from hearth.errors import TokenInvalidError
from hearth.jwks import JwksCache


def test_unknown_kids_share_one_refetch(monkeypatch):
    fetches = []
    published = ["k1"]
    now = [1000.0]
    monkeypatch.setattr(jwks.time, "monotonic", lambda: now[0])

    def answer(request: httpx.Request) -> httpx.Response:
        fetches.append(request)
        x = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
        keys = [{"kty": "OKP", "crv": "Ed25519", "kid": k, "x": x} for k in published]
        return httpx.Response(200, json={"keys": keys})

    cache = JwksCache("https://auth.example.com/jwks")
    cache._http = httpx.Client(transport=httpx.MockTransport(answer))
    cache.get_key("k1")
    for i in range(20):
        with pytest.raises(TokenInvalidError):
            cache.get_key(f"junk-{i}")
    assert len(fetches) == 2

    # A rotated key is found when the pause is over.
    published[:] = ["k2"]
    now[0] += 10
    assert cache.get_key("k2").key_id == "k2"
