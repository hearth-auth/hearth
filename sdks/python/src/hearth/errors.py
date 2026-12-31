"""Hearth SDK error hierarchy — spec §5."""

import re

import httpx

# Takes a whole run of base64url characters at a time (``*+``), so that the scan
# stays linear on text such as "eyJeyJeyJ...".
_JWT_SHAPE = re.compile(r"eyJ[A-Za-z0-9_-]*+(\.[A-Za-z0-9_-]++\.[A-Za-z0-9_-]*+)?+")


def _redact_tokens(text: str) -> str:
    """Replace JWT-shaped parts, so that a logged error does not log a token."""
    return _JWT_SHAPE.sub(lambda m: "[redacted]" if m[1] else m[0], text)


class HearthSdkError(Exception):
    """Base class for all Hearth SDK errors (spec §5).

    A JWT-shaped part of the message is replaced with ``[redacted]``.
    """

    def __init__(self, message: str = "") -> None:
        super().__init__(_redact_tokens(message))


class HearthError(HearthSdkError):
    """Raised when the Hearth API returns an error response."""

    def __init__(self, status_code: int, message: str, details: dict | None = None):
        self.status_code = status_code
        self.message = _redact_tokens(message)
        self.details = details
        super().__init__(f"HTTP {status_code}: {message}")


class ConfigurationError(HearthSdkError):
    """Raised when the client is misconfigured (missing base_url, realm_id, etc.)."""

    def __init__(self, message: str, field: str | None = None):
        self.field = field
        prefix = (
            f"configuration error ({field}): " if field else "configuration error: "
        )
        super().__init__(prefix + message)


class DiscoveryError(HearthSdkError):
    """Raised when the OIDC discovery document cannot be fetched or parsed.

    This SDK reads the JWKS address from its configuration, so the token check
    does not fetch a discovery document; a misconfigured issuer surfaces as
    :class:`TokenIssuerError`, not here.
    """

    def __init__(
        self, message: str, url: str | None = None, cause: Exception | None = None
    ):
        self.url = url
        self.cause = cause
        super().__init__(message)


class JWKSFetchError(HearthSdkError):
    """Raised when the JWKS document cannot be retrieved or parsed."""

    def __init__(
        self, message: str, url: str | None = None, cause: Exception | None = None
    ):
        self.url = url
        self.cause = cause
        super().__init__(message)


class TokenExpiredError(HearthSdkError):
    """Raised when a token's exp claim is in the past."""

    def __init__(self, expired_at: int, message: str | None = None):
        self.expired_at = expired_at
        super().__init__(message or f"Token expired at unix={expired_at}")


class TokenNotYetValidError(HearthSdkError):
    """Raised when a token's nbf claim is in the future."""

    def __init__(self, not_before: int, message: str | None = None):
        self.not_before = not_before
        super().__init__(message or f"Token not yet valid until unix={not_before}")


class TokenInvalidError(HearthSdkError):
    """Raised when a token fails structural or signature validation."""

    def __init__(self, reason: str):
        self.reason = _redact_tokens(reason)
        super().__init__("Token invalid: " + reason)


class TokenIssuerError(HearthSdkError):
    """Raised when the token's iss claim does not match the expected issuer.

    Because this SDK reads the key address from its configuration and does no
    discovery in the token check, a misconfigured issuer surfaces here.
    """

    def __init__(self, expected: str, actual: str):
        self.expected = expected
        self.actual = actual
        super().__init__(
            f'Token issuer mismatch: expected "{expected}", got "{actual}"'
        )


class TokenAudienceError(HearthSdkError):
    """Raised when the token's aud claim does not include the expected audience."""

    def __init__(self, expected: str, actual: list[str]):
        self.expected = expected
        self.actual = actual
        super().__init__(
            f'Token audience mismatch: expected "{expected}", got {actual}'
        )


class IntrospectionError(HearthSdkError):
    """Raised when a token introspection request fails or returns inactive."""

    def __init__(self, message: str, cause: Exception | None = None):
        self.cause = cause
        super().__init__(message)


class RequiredActionError(HearthSdkError):
    """Raised when the user has pending actions (spec §5, §6).

    Either Hearth issued no tokens because of them, or a token has
    token_type == 'required_action'. Such a token is structurally valid but
    scoped only to completing the actions — it MUST NOT be accepted for general
    API access.
    """

    def __init__(
        self,
        required_actions: list[str],
        message: str | None = None,
    ):
        self.required_actions = required_actions
        default_msg = f"Required actions pending: {required_actions}"
        super().__init__(message or default_msg)


class AuthorizationModeMismatchError(HearthSdkError):
    """Raised when the introspection response echoes a mode that does not match the configured mode.

    Per spec §15.3: middleware MUST reject the request rather than silently falling back.
    """

    def __init__(self, expected: str, actual: str):
        self.expected = expected
        self.actual = actual
        super().__init__(
            f'Authorization mode mismatch: expected "{expected}", got "{actual}"'
        )


def answer_error(resp: httpx.Response) -> HearthSdkError:
    """The error for an error answer of the server."""
    try:
        body = resp.json()
    except ValueError:
        body = None
    if isinstance(body, dict) and body.get("error") == "required_actions_pending":
        actions = body.get("actions")
        return RequiredActionError(actions if isinstance(actions, list) else [])
    return HearthError(resp.status_code, resp.text)
