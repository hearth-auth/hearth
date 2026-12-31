"""HearthClient: OAuth auth flows, RBAC predicates, and API operations."""

from __future__ import annotations

import re
from typing import Any, Self
from urllib.parse import SplitResult, unquote, urlsplit, urlunsplit

import httpx
import jwt

from ._secure_url import is_loopback as _is_loopback
from ._secure_url import require_secure_url as _require_secure_base
from .claims import Claims, _refuse_sender_bound
from .errors import (
    ConfigurationError,
    DiscoveryError,
    HearthError,
    IntrospectionError,
    TokenAudienceError,
    TokenExpiredError,
    TokenInvalidError,
    TokenIssuerError,
    TokenNotYetValidError,
    answer_error,
)
from .jwks import JwksCache
from .types import (
    BootstrapResponse,
    CheckPermissionResponse,
    DeviceAuthorizationResponse,
    IntrospectResponse,
    JwksDocument,
    LoginBeginResult,
    MePermissionsResponse,
    OAuthClient,
    RegisterClientRequest,
    TokenResponse,
    UserInfoResponse,
)

#: The audience Hearth mints in an access token when the client names no
#: resource (RFC 9068 §4). ``verify_token`` checks ``aud`` against it unless the
#: client is configured with another ``audience``.
DEFAULT_AUDIENCE = "hearth"

#: Clock-skew allowance for ``exp``, ``nbf`` and ``iat``, in seconds (SDK spec §2).
_CLOCK_SKEW_SECONDS = 5

#: Cap on one answer (1 MiB), so a misbehaving server cannot exhaust memory.
_MAX_ANSWER_BYTES = 1 << 20


class _CappedHttp(httpx.Client):
    """An HTTP client that refuses an answer over ``_MAX_ANSWER_BYTES``, and cuts an error answer."""

    def send(
        self, request: httpx.Request, *, stream: bool = False, **kwargs: Any
    ) -> httpx.Response:
        resp = super().send(request, stream=True, **kwargs)
        if stream:
            return resp
        body = bytearray()
        try:
            for chunk in resp.iter_bytes():
                body += chunk
                if len(body) > _MAX_ANSWER_BYTES:
                    if resp.is_error:  # the status says enough
                        del body[1024:]
                        break
                    raise httpx.RequestError(
                        f"the answer exceeds {_MAX_ANSWER_BYTES} bytes", request=request
                    )
        finally:
            resp.close()
        # iter_bytes has unpacked the body.
        resp.headers.pop("content-encoding", None)
        return httpx.Response(
            resp.status_code, headers=resp.headers, content=bytes(body), request=request
        )


def _claims_after_decode(token: str) -> dict[str, Any]:
    """Read the claims of a token that ``jwt.decode`` refused on a claim.

    Only the error arms of ``verify_token`` call this, to fill the error's
    fields. PyJWT checks the signature before any claim, so a claim error
    means the signature was good.
    """
    return jwt.decode(token, options={"verify_signature": False})


class HearthClient:
    """Client for Hearth OAuth flows, userinfo, and RBAC predicates.

    RBAC predicate methods (has_permission, has_role, in_group, in_org)
    verify the JWT locally (signature against the cached JWKS, plus the
    registered claims) before they read a claim — no per-call network hop
    once the JWKS is cached. A token that does not verify holds nothing.

    Attributes:
        base_url: The Hearth server base URL (e.g. ``https://auth.example.com``).
        realm_id: The realm identifier for all scoped requests.
        audience: The ``aud`` that :meth:`verify_token` expects: the name of
            this API (RFC 9068 §4), not the client ID. Defaults to
            ``"hearth"``, the audience Hearth mints when a client names no
            resource; an API registered as a protected resource sets its
            resource URI. The check is always on.
    """

    def __init__(
        self,
        base_url: str,
        realm_id: str,
        access_token: str | None = None,
        client_id: str | None = None,
        client_secret: str | None = None,
        jwks_ttl: float | None = None,
        timeout: float | httpx.Timeout | None = 30.0,
        audience: str = DEFAULT_AUDIENCE,
    ):
        if not audience:
            raise ConfigurationError(
                'audience must not be empty; omit it for the default "hearth"'
            )
        self._base = base_url.rstrip("/")
        _require_secure_base(self._base)
        self._base, self._realm, self._issuer = _split_base(self._base, realm_id)
        self._token = access_token
        self._audience = audience
        self._client_id = client_id
        self._client_secret = client_secret
        self._jwks_cache = JwksCache(
            f"{self._issuer}/.well-known/jwks.json", ttl=jwks_ttl, timeout=timeout
        )
        self._realm_metadata: dict[str, Any] | None = None  # realm discovery, cached
        self._http = _CappedHttp(
            timeout=timeout,
            follow_redirects=False,
        )

    def _realm_scoped(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        """Reach a realm endpoint under the issuer.

        Every main-client call goes under ``{root}/realms/{name}``, whose path
        names the realm; no ``X-Realm-ID`` header is sent.
        """
        return self._http.request(method, f"{self._issuer}{path}", **kwargs)

    # ------------------------------------------------------------------
    # Static bootstrap (dev-only)
    # ------------------------------------------------------------------

    @staticmethod
    def bootstrap(base_url: str) -> BootstrapResponse:
        """Bootstrap a dev server, returning admin credentials (dev mode only)."""
        base_url = base_url.rstrip("/")
        _require_secure_base(base_url)
        resp = httpx.post(f"{base_url}/admin/bootstrap")
        if resp.status_code != 200:
            raise answer_error(resp)
        return BootstrapResponse(**resp.json())

    # ------------------------------------------------------------------
    # OAuth flows
    # ------------------------------------------------------------------

    def begin_login(
        self,
        redirect_uri: str,
        scopes: str | None = None,
        *,
        organization: str | None = None,
        prompt: str | None = None,
        resource: str | None = None,
    ) -> LoginBeginResult:
        """Begin an authorization-code login: generate PKCE, build the authorization URL.

        Developer flow:

        1. Call ``begin_login(redirect_uri)`` — receive a :class:`LoginBeginResult`.
        2. Persist ``result.state`` and ``result.code_verifier`` in session storage.
        3. Redirect the browser to ``result.authorization_url``.
        4. On the callback route, compare ``state``, then look for ``error`` (Hearth
           sends ``error=access_denied`` and no ``code`` when the user refuses).
        5. Call ``complete_login(code, code_verifier, redirect_uri)``.

        :param redirect_uri: Callback URL registered with the authorization server.
        :param scopes: Space-delimited scope string (defaults to ``"openid"``).
        :param organization: ID or slug of the organization to sign in to. The tokens
            then carry its ID as ``oid``. Hearth answers ``access_denied`` when the
            user is not a member.
        :param prompt: OIDC ``prompt``: ``"login"`` makes the user sign in again;
            ``"none"`` shows no page, and the callback gets ``error=login_required``
            when the user is not signed in.
        :param resource: RFC 8707 resource URI of the API that the access token is for.
        :raises ConfigurationError: if ``client_id`` is not set.
        """
        import secrets
        import urllib.parse

        from .pkce import generate_pkce_pair

        if not self._client_id:
            raise ConfigurationError("client_id is required for begin_login")

        pkce = generate_pkce_pair()
        state = secrets.token_urlsafe(16)

        params = {
            "response_type": "code",
            "client_id": self._client_id,
            "redirect_uri": redirect_uri,
            "scope": scopes or "openid",
            "state": state,
            "code_challenge": pkce.code_challenge,
            "code_challenge_method": "S256",
        }
        options = {"organization": organization, "prompt": prompt, "resource": resource}
        params.update({k: v for k, v in options.items() if v is not None})
        authorization_url = f"{self._issuer}/authorize?" + urllib.parse.urlencode(
            params
        )
        return LoginBeginResult(
            authorization_url=authorization_url,
            state=state,
            code_verifier=pkce.code_verifier,
        )

    def complete_login(
        self,
        code: str,
        code_verifier: str,
        redirect_uri: str,
    ) -> TokenResponse:
        """Complete an authorization-code login: exchange the callback code for tokens.

        :param code: Authorization code from the callback ``code`` query parameter.
        :param code_verifier: PKCE verifier returned by :meth:`begin_login`.
        :param redirect_uri: Same ``redirect_uri`` used in :meth:`begin_login`.
        :raises ConfigurationError: if ``client_id`` or *code_verifier* is empty.
        :raises HearthError: on non-200 HTTP responses.
        """
        if not self._client_id:
            raise ConfigurationError("client_id is required for complete_login")
        if not code_verifier:
            raise ConfigurationError("code_verifier is required for complete_login")
        return self.exchange_code(
            code, self._client_id, self._client_secret, redirect_uri, code_verifier
        )

    def _secret_of(self, client_id: str) -> str | None:
        """The configured secret, which only the configured client gets."""
        return self._client_secret if client_id == self._client_id else None

    def exchange_code(
        self,
        code: str,
        client_id: str,
        client_secret: str | None,
        redirect_uri: str,
        code_verifier: str | None = None,
    ) -> TokenResponse:
        """Exchange an authorization code for tokens.

        With ``None`` for *client_secret*, the configured secret is sent when
        *client_id* is the configured client. A public client has none.
        """
        body = {
            "grant_type": "authorization_code",
            "code": code,
            "client_id": client_id,
            "redirect_uri": redirect_uri,
        }
        if secret := client_secret or self._secret_of(client_id):
            body["client_secret"] = secret
        if code_verifier:
            body["code_verifier"] = code_verifier

        resp = self._http.post(f"{self._issuer}/token", data=body)
        if resp.status_code != 200:
            raise answer_error(resp)
        return TokenResponse(**resp.json())

    def refresh_tokens(
        self,
        refresh_token: str,
        client_id: str,
        client_secret: str | None = None,
    ) -> TokenResponse:
        """Refresh an access token.

        *client_secret* defaults as in :meth:`exchange_code`.
        """
        body = {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": client_id,
        }
        if secret := client_secret or self._secret_of(client_id):
            body["client_secret"] = secret
        resp = self._http.post(f"{self._issuer}/token", data=body)
        if resp.status_code != 200:
            raise answer_error(resp)
        return TokenResponse(**resp.json())

    def register_client(
        self, req: RegisterClientRequest, access_token: str | None = None
    ) -> OAuthClient:
        """Register a new OAuth client via the admin ``POST /clients`` endpoint.

        This is an admin operation: the bearer token (``access_token``, or the
        one this client was constructed with) must carry
        ``hearth.clients.admin`` (or ``hearth.admin``) in this client's realm.

        Raises:
            HearthError: 401 without any token (no request is sent), or the
                server's status on any non-2xx response.
        """
        token = access_token or self._token
        if not token:
            raise HearthError(401, "no access token provided")
        resp = self._http.post(
            f"{self._issuer}/clients",
            json=req.model_dump(exclude_none=True, by_alias=True),
            headers={"Authorization": f"Bearer {token}"},
        )
        if resp.status_code not in (200, 201):
            raise answer_error(resp)
        return OAuthClient.model_validate(resp.json())

    # ------------------------------------------------------------------
    # Protected endpoints
    # ------------------------------------------------------------------

    def userinfo(self, access_token: str | None = None) -> UserInfoResponse:
        """Retrieve OpenID Connect userinfo."""
        token = access_token or self._token
        if not token:
            raise HearthError(401, "no access token provided")
        resp = self._realm_scoped(
            "GET", "/userinfo", headers={"Authorization": f"Bearer {token}"}
        )
        if resp.status_code != 200:
            raise answer_error(resp)
        return UserInfoResponse(**resp.json())

    def permissions(self, access_token: str | None = None) -> MePermissionsResponse:
        """Retrieve the current user's effective permissions."""
        token = access_token or self._token
        if not token:
            raise HearthError(401, "no access token provided")
        resp = self._realm_scoped(
            "GET", "/v1/me/permissions", headers={"Authorization": f"Bearer {token}"}
        )
        if resp.status_code != 200:
            raise answer_error(resp)
        return MePermissionsResponse(**resp.json())

    def jwks(self) -> JwksDocument:
        """Fetch the realm's Ed25519 keys. Keys of another kind are left out."""
        resp = self._http.get(f"{self._issuer}/.well-known/jwks.json")
        if resp.status_code != 200:
            raise answer_error(resp)
        return JwksDocument(**resp.json())

    def discovery(self) -> dict[str, Any]:
        """Fetch the OIDC discovery document."""
        resp = self._http.get(f"{self._issuer}/.well-known/openid-configuration")
        if resp.status_code != 200:
            raise answer_error(resp)
        return resp.json()

    def _realm_endpoint(self, name: str) -> str:
        """The realm's endpoint *name* from its discovery document.

        The document is fetched once and cached.  A path is never guessed:
        a document that cannot be fetched, or that does not name the
        endpoint, raises :class:`DiscoveryError`.
        """
        url = f"{self._issuer}/.well-known/openid-configuration"
        if self._realm_metadata is None:
            try:
                resp = self._http.get(url)
                if resp.status_code != 200:
                    raise DiscoveryError(
                        f"discovery answered HTTP {resp.status_code}", url=url
                    )
                data = resp.json()
                _validate_discovery_endpoints(data, self._base, url)
                # RFC 8414 section 3.3: the issuer MUST equal the address the
                # document was fetched for, or the data MUST NOT be used.
                doc_issuer = data.get("issuer")
                normalized = (
                    doc_issuer[:-1]
                    if isinstance(doc_issuer, str) and doc_issuer.endswith("/")
                    else doc_issuer
                )
                if normalized != self._issuer:
                    got = (
                        f'"{doc_issuer}"' if isinstance(doc_issuer, str) else "(absent)"
                    )
                    raise DiscoveryError(
                        f'discovery issuer mismatch: expected "{self._issuer}", got {got}; '
                        "set the public issuer URL",
                        url=url,
                    )
                self._realm_metadata = data
            except DiscoveryError:
                raise
            except Exception as exc:  # network or JSON failure
                raise DiscoveryError(
                    "discovery document could not be fetched", url=url, cause=exc
                ) from exc
        endpoint = self._realm_metadata.get(name)
        if not isinstance(endpoint, str) or not endpoint:
            raise DiscoveryError(f"discovery document names no {name}", url=url)
        return endpoint

    # ------------------------------------------------------------------
    # RBAC predicates (local verification, no per-call network hop)
    # ------------------------------------------------------------------

    def _verified(self, token: str) -> Claims | None:
        """Return the verified claims of *token*, or ``None`` when it does not verify."""
        try:
            return self.verify_token(token)
        except Exception:  # noqa: BLE001 -- fail closed: an unverified token holds nothing
            return None

    def has_permission(self, token: str, permission: str) -> bool:
        """Verify *token*, then check whether it carries *permission*.

        Returns ``False`` when the token does not verify (bad signature,
        expired, wrong issuer or audience, JWKS unreachable).
        """
        claims = self._verified(token)
        return claims is not None and claims.hasPermission(permission)

    def has_role(self, token: str, role: str) -> bool:
        """Verify *token*, then check whether it carries *role*.

        Returns ``False`` when the token does not verify.
        """
        claims = self._verified(token)
        return claims is not None and claims.hasRole(role)

    def in_group(self, token: str, group_slug: str) -> bool:
        """Verify *token*, then check whether it names membership in *group_slug*.

        Returns ``False`` when the token does not verify.
        """
        claims = self._verified(token)
        return claims is not None and claims.in_group(group_slug)

    def in_org(self, token: str, org_id: str) -> bool:
        """Verify *token*, then check whether it is scoped to *org_id*.

        Returns ``False`` when the token does not verify.
        """
        claims = self._verified(token)
        return claims is not None and claims.in_org(org_id)

    # ------------------------------------------------------------------
    # Permission delivery (HEA-921 — decision + introspection modes)
    # ------------------------------------------------------------------

    def check_permission(
        self,
        access_token: str,
        permission: str,
        organization_id: str | None = None,
        resource: str | None = None,
    ) -> CheckPermissionResponse:
        """Call POST /oauth/authorize to check a permission (decision mode).

        This is the *decision-mode* counterpart to the local ``has_permission``
        predicate.  The server resolves live RBAC state and returns an explicit
        ``allowed`` / ``denied`` decision.

        Fail-closed per spec §15.3: a network or server error returns
        ``CheckPermissionResponse(allowed=False)`` rather than raising. A ``400``
        is the exception: it means the request is malformed (e.g. a misconfigured
        realm), not a decision, and raises ``ConfigurationError`` so a setup
        mistake is not hidden as a denial.

        :param access_token: Bearer token to check on behalf of.
        :param permission: Permission string to check, e.g. ``"docs.write"``.
        :param organization_id: Optionally scope the check to an organisation.
        :param resource: Optional RFC 8707 resource indicator.
        """
        body: dict[str, Any] = {"permission": permission}
        if organization_id is not None:
            body["organization_id"] = organization_id
        if resource is not None:
            body["resource"] = resource
        try:
            resp = self._realm_scoped(
                "POST",
                "/oauth/authorize",
                json=body,
                headers={"Authorization": f"Bearer {access_token}"},
            )
        except Exception:  # noqa: BLE001 -- fail closed: a network error is a deny
            return CheckPermissionResponse(allowed=False)
        if resp.status_code == 400:
            raise ConfigurationError(
                f"the decision request was rejected (400): {resp.text}"
            )
        if resp.status_code != 200:
            return CheckPermissionResponse(allowed=False)
        return CheckPermissionResponse(**resp.json())

    def introspect(
        self,
        access_token: str,
        client_id: str,
        client_secret: str | None = None,
        token_type_hint: str | None = None,
    ) -> IntrospectResponse:
        """Call POST /realms/{realm_id}/introspect (RFC 7662) to inspect a token.

        The response includes a ``mode`` field echoing the ``access_token_authorization``
        setting of the client that asks.  Callers in introspection mode MUST compare this
        against their configured expected mode and reject on mismatch.

        Introspection serves CONFIDENTIAL clients only: Hearth answers a public
        client (``client_id`` alone) with ``401 invalid_client``, so
        ``client_secret`` is required and a missing one is refused before any
        request is sent.

        :raises ConfigurationError: when ``client_id`` or ``client_secret`` is missing.
        :raises IntrospectionError: when the endpoint is unreachable, answers non-200, or
            its answer is not a valid introspection response.
        """
        if not client_id or not client_secret:
            raise ConfigurationError(
                "introspection requires a confidential client's client_id and client_secret",
                field="client_secret",
            )
        body: dict[str, Any] = {
            "token": access_token,
            "client_id": client_id,
            "client_secret": client_secret,
        }
        if token_type_hint is not None:
            body["token_type_hint"] = token_type_hint
        try:
            resp = self._http.post(
                f"{self._base}/realms/{self._realm}/introspect",
                json=body,
            )
        except httpx.HTTPError as exc:
            raise IntrospectionError("introspection request failed", cause=exc) from exc
        if resp.status_code != 200:
            raise IntrospectionError(
                f"introspection failed: HTTP {resp.status_code}",
                cause=HearthError(resp.status_code, resp.text),
            )
        try:
            return IntrospectResponse(**resp.json())
        except (ValueError, TypeError) as exc:  # not JSON, or not the RFC 7662 shape
            raise IntrospectionError(
                "introspection answer is not valid", cause=exc
            ) from exc

    # ------------------------------------------------------------------
    # WebAuthn
    # ------------------------------------------------------------------

    def _user_token_header(self, access_token: str | None) -> dict[str, str]:
        token = access_token or self._token
        if not token:
            raise ConfigurationError("access_token is required to register a passkey")
        return {"Authorization": f"Bearer {token}"}

    def webauthn_register_begin(
        self,
        rp_id: str = "",
        discoverable: bool = True,
        *,
        password: str | None = None,
        totp_code: str | None = None,
        assertion: dict[str, Any] | None = None,
        access_token: str | None = None,
    ) -> dict:
        """Start a WebAuthn registration ceremony for the user of the token.

        ``access_token`` defaults to the client's own.

        Supply exactly one step-up proof: ``password``, ``totp_code``, or
        ``assertion`` (an assertion from an already-enrolled passkey, with
        base64url ``credential_id``, ``client_data_json``,
        ``authenticator_data`` and ``signature`` fields).

        The server answers ``403 step_up_required`` without one: an access
        token alone is one factor and does not enrol a credential.
        """
        body: dict[str, Any] = {"rp_id": rp_id, "discoverable": discoverable}
        if password is not None:
            body["password"] = password
        if totp_code is not None:
            body["totp_code"] = totp_code
        if assertion is not None:
            body["assertion"] = assertion
        resp = self._http.post(
            f"{self._issuer}/webauthn/register/begin",
            json=body,
            headers=self._user_token_header(access_token),
        )
        if resp.status_code != 200:
            raise answer_error(resp)
        return resp.json()

    def webauthn_register_complete(
        self,
        client_data_json: str,
        attestation_object: str,
        origin: str,
        discoverable: bool = False,
        *,
        access_token: str | None = None,
    ) -> dict:
        """Complete a WebAuthn registration ceremony.

        ``access_token`` is the token that began it; it defaults to the
        client's own.
        """
        body = {
            "client_data_json": client_data_json,
            "attestation_object": attestation_object,
            "origin": origin,
            "discoverable": discoverable,
        }
        resp = self._http.post(
            f"{self._issuer}/webauthn/register/complete",
            json=body,
            headers=self._user_token_header(access_token),
        )
        if resp.status_code != 200:
            raise answer_error(resp)
        return resp.json()

    def webauthn_auth_begin(self, rp_id: str = "", user_id: str | None = None) -> dict:
        """Start a WebAuthn authentication ceremony."""
        body: dict = {"rp_id": rp_id}
        if user_id:
            body["user_id"] = user_id
        resp = self._http.post(f"{self._issuer}/webauthn/auth/begin", json=body)
        if resp.status_code != 200:
            raise answer_error(resp)
        return resp.json()

    def webauthn_auth_complete(
        self,
        credential_id: str,
        client_data_json: str,
        authenticator_data: str,
        signature: str,
        origin: str,
        user_handle: str | None = None,
    ) -> dict:
        """Complete a WebAuthn authentication ceremony.

        The answer holds ``credential_id``, ``user_id`` and ``sign_count``. It carries
        no token and starts no session.
        """
        body = {
            "credential_id": credential_id,
            "client_data_json": client_data_json,
            "authenticator_data": authenticator_data,
            "signature": signature,
            "origin": origin,
        }
        if user_handle:
            body["user_handle"] = user_handle
        resp = self._http.post(f"{self._issuer}/webauthn/auth/complete", json=body)
        if resp.status_code != 200:
            raise answer_error(resp)
        return resp.json()

    # ------------------------------------------------------------------
    # §2 — verify_token: full EdDSA/Ed25519 local signature verification
    # ------------------------------------------------------------------

    def verify_token(
        self,
        token: str,
        audience: str | None = None,
        issuer_url: str | None = None,
    ) -> Claims:
        """Verify a JWT locally using JWKS-based Ed25519 signature verification.

        Performs all mandatory validation steps (spec §2) in order:

        1. Verify Ed25519 signature against cached JWKS keys.
        2. Verify ``exp`` claim (reject if expired).
        3. Verify ``iss`` matches the configured ``base_url`` (or *issuer_url*).
        4. Verify ``aud`` contains the expected audience: *audience* when given,
           else the client's ``audience`` (default ``"hearth"``). Always on.
        5. Verify ``nbf`` is not more than 5 s in the future.
        6. Verify ``iat`` is not more than 5 s in the future.
        7. Refuse a sender-bound token (``cnf``): the SDK checks no DPoP proofs.

        :param token: Raw JWT string.
        :param audience: Expected ``aud`` value for this call.  When ``None`` or
            empty, the client's configured ``audience`` is used.
        :param issuer_url: Expected ``iss`` value.  Defaults to ``base_url``.
        :returns: :class:`~hearth.claims.Claims` on success.
        :raises TokenInvalidError: Structural failure, bad signature, or a header
            ``typ`` other than ``at+jwt`` (not an access token).
        :raises TokenExpiredError: ``exp`` is in the past.
        :raises TokenIssuerError: ``iss`` does not match.
        :raises TokenAudienceError: ``aud`` does not include the expected value.
        :raises TokenNotYetValidError: ``nbf`` or ``iat`` is more than 5 s in the future.
        :raises TokenInvalidError: also when the token has no ``kid``, or an unpublished one.
        :raises JWKSFetchError: JWKS endpoint unreachable or invalid.
        """
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise TokenInvalidError(f"failed to decode JWT header: {exc}") from exc

        # Access tokens are EdDSA only. Refuse any other alg (``none``, an
        # RS256 ID token, HS256) before a JWKS fetch; ``jwt.decode`` below
        # enforces the same allow-list.
        alg = header.get("alg")
        if alg != "EdDSA":
            raise TokenInvalidError(f"unsupported algorithm: {alg!r}")

        # RFC 9068 §4: a refresh or ID token is signed with a key of the same realm.
        typ = header.get("typ")
        if str(typ).lower() not in ("at+jwt", "application/at+jwt"):
            raise TokenInvalidError(
                f'not an access token: the header typ is {typ!r}, not "at+jwt" '
                "(Hearth before v5.0.0 does not send it)"
            )

        kid = header.get("kid")
        if not kid:
            raise TokenInvalidError("header has no kid")

        key = self._jwks_cache.get_key(kid)
        expected_iss = (issuer_url or self._issuer).rstrip("/")
        expected_aud = audience or self._audience

        # PyJWT checks the signature first, then exp, iss, aud, nbf and iat,
        # with the spec's clock-skew allowance. The except arms only map its
        # errors onto the SDK taxonomy.
        try:
            payload: dict[str, Any] = jwt.decode(
                token,
                key=key,
                algorithms=["EdDSA"],
                issuer=expected_iss,
                audience=expected_aud,
                leeway=_CLOCK_SKEW_SECONDS,
                options={"require": ["exp"]},
            )
        except jwt.ExpiredSignatureError as exc:
            raise TokenExpiredError(
                int(_claims_after_decode(token).get("exp", 0))
            ) from exc
        except jwt.ImmatureSignatureError as exc:
            claims = _claims_after_decode(token)
            raise TokenNotYetValidError(
                int(claims.get("nbf") or claims.get("iat") or 0)
            ) from exc
        except jwt.MissingRequiredClaimError as exc:
            if exc.claim == "aud":
                raise TokenAudienceError(expected=expected_aud, actual=[]) from exc
            if exc.claim == "iss":
                raise TokenIssuerError(expected=expected_iss, actual="") from exc
            raise TokenInvalidError(str(exc)) from exc
        except jwt.InvalidIssuerError as exc:
            actual_iss = str(_claims_after_decode(token).get("iss", ""))
            raise TokenIssuerError(expected=expected_iss, actual=actual_iss) from exc
        except jwt.InvalidAudienceError as exc:
            aud = _claims_after_decode(token).get("aud", [])
            raise TokenAudienceError(
                expected=expected_aud,
                actual=[aud] if isinstance(aud, str) else list(aud),
            ) from exc
        except jwt.PyJWTError as exc:
            raise TokenInvalidError(str(exc) or type(exc).__name__) from exc

        claims = Claims(payload)
        _refuse_sender_bound(claims)
        return claims

    # ------------------------------------------------------------------
    # §4.5.1 — client_credentials (M2M)
    # ------------------------------------------------------------------

    def client_credentials(self, scope: str | None = None) -> TokenResponse:
        """Obtain a token using the Client Credentials grant (RFC 6749 §4.4).

        :param scope: Optional space-delimited scope string.
        :raises ConfigurationError: if ``client_id`` or ``client_secret`` are missing.
        :raises HearthError: on non-200 responses.
        """
        if not self._client_id:
            raise ConfigurationError(
                "client_id is required for client_credentials flow"
            )
        if not self._client_secret:
            raise ConfigurationError(
                "client_secret is required for client_credentials flow"
            )

        body: dict[str, str] = {
            "grant_type": "client_credentials",
            "client_id": self._client_id,
            "client_secret": self._client_secret,
        }
        if scope is not None:
            body["scope"] = scope

        resp = self._http.post(
            f"{self._base}/realms/{self._realm}/token",
            data=body,
        )
        if resp.status_code != 200:
            raise answer_error(resp)
        return TokenResponse(**resp.json())

    # ------------------------------------------------------------------
    # §4.5.2 — Device Authorization Flow
    # ------------------------------------------------------------------

    def start_device_flow(
        self, scope: str | None = None
    ) -> DeviceAuthorizationResponse:
        """Initiate the Device Authorization Flow (RFC 8628).

        Posts to the ``device_authorization_endpoint`` of the realm's
        discovery document.

        :param scope: Optional scope string.
        :raises ConfigurationError: if ``client_id`` is missing.
        :raises DiscoveryError: if discovery names no device endpoint.
        :raises HearthError: on non-200 responses.
        """
        if not self._client_id:
            raise ConfigurationError(
                "client_id is required for device authorization flow"
            )

        body: dict[str, str] = {"client_id": self._client_id}
        if self._client_secret:
            body["client_secret"] = self._client_secret
        if scope is not None:
            body["scope"] = scope

        resp = self._http.post(
            self._realm_endpoint("device_authorization_endpoint"),
            data=body,
        )
        if resp.status_code != 200:
            raise answer_error(resp)
        return DeviceAuthorizationResponse(**resp.json())

    def poll_device_token(
        self,
        device_code: str,
        client_id: str | None = None,
    ) -> TokenResponse | None:
        """Poll the token endpoint for Device Flow completion (RFC 8628 §3.4).

        Returns ``None`` when authorization is still pending (``authorization_pending``
        or ``slow_down``).  The caller owns the sleep loop.

        :param device_code: The ``device_code`` from :meth:`start_device_flow`.
        :param client_id: Override client ID (falls back to constructor value). Another
            client than the configured one is sent without the configured secret.
        :raises TokenExpiredError: when the device code has expired.
        :raises HearthError: on other fatal errors (e.g. ``access_denied``).
        """
        cid = client_id or self._client_id
        if not cid:
            raise ConfigurationError("client_id is required for device flow polling")

        body: dict[str, str] = {
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "device_code": device_code,
            "client_id": cid,
        }
        if secret := self._secret_of(cid):
            body["client_secret"] = secret

        resp = self._http.post(
            f"{self._base}/realms/{self._realm}/token",
            data=body,
        )

        if resp.status_code == 200:
            return TokenResponse(**resp.json())

        # Parse error body.
        try:
            error_body = resp.json()
            error = error_body.get("error", "")
        except Exception:  # noqa: BLE001 -- any unparseable error body is "no error code"
            error = ""

        if error in ("authorization_pending", "slow_down"):
            return None

        if error == "expired_token":
            raise TokenExpiredError(0, "device code expired")

        raise answer_error(resp)

    # ------------------------------------------------------------------
    # §4.5.3 — Magic Link initiation (passwordless)
    # ------------------------------------------------------------------

    def request_magic_link(self, email: str, return_to: str | None = None) -> None:
        """Request a magic-link email for passwordless sign-in (§4.5.3).

        Always silently succeeds on 202 (enumeration resistance).

        :param email: The email address to send the magic link to.
        :param return_to: An authorization URL of the realm. After the link is
            opened, the browser continues there and the sign-in ends in your
            application.
        :raises HearthError: on non-202 responses (e.g. HTTP 429 rate limit).
        """
        resp = self._http.post(
            f"{self._base}/v1/{self._realm}/auth/magic-link",
            json={"email": email}
            if return_to is None
            else {"email": email, "return_to": return_to},
        )
        if resp.status_code == 202:
            return
        raise answer_error(resp)

    def exchange_magic_link(self, token: str) -> TokenResponse:
        """Exchange a magic-link token for tokens (§4.5.3 / §7.2 C-12).

        Completes the passwordless flow started by :meth:`request_magic_link`:
        posts ``grant_type=urn:hearth:grant-type:magic-link`` with the opaque
        ``token`` from the magic-link URL to the token endpoint. The token is
        sent in the form body, never the URL.

        :param token: The opaque magic-link token from the email/redirect URL.
        :raises HearthError: on a non-200 response (e.g. expired/used token).
        """
        body: dict[str, str] = {
            "grant_type": "urn:hearth:grant-type:magic-link",
            "token": token,
        }
        if self._client_id:
            body["client_id"] = self._client_id
        if self._client_secret:
            body["client_secret"] = self._client_secret

        resp = self._http.post(
            f"{self._base}/realms/{self._realm}/token",
            data=body,
        )
        if resp.status_code != 200:
            raise answer_error(resp)
        return TokenResponse(**resp.json())

    def close(self) -> None:
        """Close the underlying HTTP client."""
        self._http.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


#: What Hearth accepts as a realm name.
_REALM_NAME = re.compile(r"[A-Za-z0-9_-]+")

_HYPHENATED_UUID = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def _is_uuid(value: str) -> bool:
    return bool(_HYPHENATED_UUID.match(value))


def _split_base(base: str, realm_setting: str) -> tuple[str, str, str]:
    """Derive ``(root, realm, issuer)`` from the configured address.

    The realm is given by its NAME: an address ending in ``/realms/{name}`` (a
    trailing slash is already stripped, any path before it stays part of the
    root, ``{name}`` is decoded once), or the root address plus the realm name.
    A ``realm_setting`` in the form of a UUID is refused — the server knows no
    UUID in the path — as is a setting that is a different name from the one in
    the address, a name that Hearth does not allow, or an address carrying a query
    or fragment. ``issuer`` is ``{root}/realms/{realm}``; every realm call goes under it.
    """
    if _is_uuid(realm_setting):
        raise ConfigurationError(
            f'realm "{realm_setting}" is a UUID; use the realm\'s name or its address'
        )
    base = base.rstrip("/")
    parts = urlsplit(base)
    if parts.query or parts.fragment:
        raise ConfigurationError("the base URL must not carry a query or fragment")
    segs = parts.path.split("/")
    url_realm: str | None = None
    root = base
    if len(segs) >= 2 and segs[-2] == "realms" and segs[-1]:
        url_realm = unquote(segs[-1])
        root = urlunsplit(
            (parts.scheme, parts.netloc, "/".join(segs[:-2]), "", "")
        ).rstrip("/")
    if url_realm is not None:
        if realm_setting and realm_setting != url_realm:
            raise ConfigurationError(
                f'realm "{realm_setting}" does not match the realm "{url_realm}" in the base URL'
            )
        realm = url_realm
    else:
        realm = realm_setting
    if realm and not _REALM_NAME.fullmatch(realm):
        raise ConfigurationError(
            f"{realm!r} is not a realm name: use letters, digits, - and _ only"
        )
    issuer = f"{root}/realms/{realm}" if realm else root
    return root, realm, issuer


def _effective_port(u: SplitResult) -> int | None:
    if u.port is not None:
        return u.port
    return {"https": 443, "http": 80}.get(u.scheme)


def _same_origin(u: SplitResult, base: SplitResult) -> bool:
    if (u.scheme, u.hostname, _effective_port(u)) == (
        base.scheme,
        base.hostname,
        _effective_port(base),
    ):
        return True
    return (
        _is_loopback(u.hostname)
        and _is_loopback(base.hostname)
        and _effective_port(u) == _effective_port(base)
    )


def _validate_discovery_endpoints(
    doc: dict[str, Any], base_url: str, disc_url: str
) -> None:
    """Refuse a discovery document that points an endpoint off the base URL origin.

    Endpoint paths may differ from the base URL (a realm issuer sits under it);
    only scheme, host and port must match, and a non-loopback host must use
    https. ``localhost`` and ``127.0.0.1`` are treated as one loopback origin.
    """
    base = urlsplit(base_url)
    for name in (
        "issuer",
        "jwks_uri",
        "token_endpoint",
        "device_authorization_endpoint",
        "introspection_endpoint",
        "userinfo_endpoint",
    ):
        raw = doc.get(name)
        if not isinstance(raw, str) or not raw:
            continue
        u = urlsplit(raw)
        if not _same_origin(u, base):
            raise DiscoveryError(
                f"discovery {name} {raw!r} is not on the base URL origin",
                url=disc_url,
            )
        if u.scheme != "https" and not _is_loopback(u.hostname):
            raise DiscoveryError(
                f"discovery {name} {raw!r} must use https (or http on a loopback address)",
                url=disc_url,
            )
