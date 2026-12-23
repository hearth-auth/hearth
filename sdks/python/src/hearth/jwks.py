"""JWKS key cache with TTL (spec §2).

Caches Ed25519/OKP public keys by ``kid`` as PyJWT :class:`jwt.PyJWK` objects, so the
signature check itself is PyJWT's (``jwt.decode``), never SDK code.  Each fetch
replaces the whole key set, so a key that Hearth withdraws stops verifying.
Respects ``Cache-Control: max-age`` from the server, capped at 24 hours.  Re-fetches once on a cache miss before
raising :exc:`~hearth.errors.TokenInvalidError` (an unknown ``kid``);
:exc:`~hearth.errors.JWKSFetchError` is kept for an unreachable or invalid
endpoint.
"""

from __future__ import annotations

import json
import math
import threading
import time

import httpx
import jwt

from ._secure_url import require_secure_url
from .errors import JWKSFetchError, TokenInvalidError

#: Default TTL when the server provides no Cache-Control header (5 minutes).
_DEFAULT_TTL = 300.0
#: Hard maximum cache age regardless of Cache-Control (24 hours, spec §2 rule 5).
_MAX_AGE = 86400.0
#: Hard cap on the JWKS response body read into memory (1 MiB), so a hostile or
#: broken endpoint cannot exhaust memory.
_MAX_BODY = 1 << 20
#: Least time between two re-fetches for a ``kid`` that is not cached (seconds).
#: Anyone can send tokens that name unknown keys.
_UNKNOWN_KID_PAUSE = 10.0


class JwksCache:
    """Thread-safe JWKS cache.  Holds Ed25519 :class:`jwt.PyJWK` keys keyed by ``kid``.

    Threads that need a fetch at the same time share one, and its error.

    :param jwks_url: Full URL of the JWKS endpoint.
    :param ttl: Override cache TTL in seconds (default: respect ``Cache-Control``,
        fall back to 5 minutes).
    :param timeout: HTTP request timeout in seconds (default: 10), or an
        :class:`httpx.Timeout`; ``None`` sets no limit. The read timeout also ends
        an answer that keeps coming slowly.
    """

    def __init__(
        self,
        jwks_url: str,
        ttl: float | None = None,
        timeout: float | httpx.Timeout | None = 10.0,
    ) -> None:
        require_secure_url(jwks_url, "jwks_url")
        self._url = jwks_url
        self._configured_ttl: float = ttl if ttl is not None else _DEFAULT_TTL
        self._ttl: float = self._configured_ttl
        self._keys: dict[str, jwt.PyJWK] = {}
        self._fetched_at: float = 0.0
        self._miss_fetched_at: float | None = None  # re-fetch for an unknown kid
        read = httpx.Timeout(timeout).read
        self._time_limit = math.inf if read is None else read
        self._http = httpx.Client(timeout=timeout, follow_redirects=False)
        self._lock = threading.Lock()
        self._fetches = 0  # finished fetches, failed ones included
        self._error: JWKSFetchError | None = None  # of the latest fetch

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def get_key(self, kid: str) -> jwt.PyJWK:
        """Return the cached Ed25519 key for *kid*.

        Fetches the JWKS endpoint if the cache is stale.  On a cache miss,
        re-fetches once before raising :exc:`~hearth.errors.TokenInvalidError`,
        at most once per 10 seconds for all unknown ``kid`` values together.

        :raises JWKSFetchError: if the JWKS endpoint is unreachable or invalid.
        :raises TokenInvalidError: if *kid* is not published after re-fetching
            (openspec/specs/sdk-support-contract/spec.md: an unknown ``kid`` is a bad token, not a fetch failure).
        """
        seen = self._fetches
        if self._is_stale():
            self._refresh(seen)

        seen = self._fetches
        # Read before the keys: a pause then means that they are the newer set.
        last = self._miss_fetched_at
        paused = last is not None and time.monotonic() - last < _UNKNOWN_KID_PAUSE
        key = self._keys.get(kid)
        if key is None and not paused:
            # Spec §2 rule 3: re-fetch once on cache miss.
            self._refresh(seen)
            self._miss_fetched_at = time.monotonic()
            key = self._keys.get(kid)

        if key is None:
            raise TokenInvalidError(f"no JWKS key for kid={kid!r}")
        return key

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _is_stale(self) -> bool:
        return (time.time() - self._fetched_at) > min(self._ttl, _MAX_AGE)

    def _refresh(self, seen: int) -> None:
        """Fetch, or share the fetch that ended after the caller read *seen*."""
        with self._lock:
            if self._fetches == seen:
                self._error = None
                try:
                    self._fetch()
                except JWKSFetchError as exc:
                    self._error = exc
                    raise
                finally:
                    self._fetches += 1
            elif self._error is not None:
                raise JWKSFetchError(str(self._error), url=self._url, cause=self._error)

    def _fetch(self) -> None:
        deadline = time.monotonic() + self._time_limit
        body = b""
        try:
            with self._http.stream("GET", self._url) as resp:
                for chunk in resp.iter_bytes():
                    body += chunk
                    # httpx limits each read, not the whole answer.
                    if len(body) > _MAX_BODY:
                        raise JWKSFetchError(
                            f"JWKS answer exceeds {_MAX_BODY} bytes", url=self._url
                        )
                    if time.monotonic() > deadline:
                        raise httpx.ReadTimeout("timeout: the answer is too slow")
        except httpx.HTTPError as exc:
            raise JWKSFetchError(
                f"JWKS fetch failed: {exc}", url=self._url, cause=exc
            ) from exc

        if resp.status_code != 200:
            raise JWKSFetchError(
                f"JWKS fetch failed: HTTP {resp.status_code}", url=self._url
            )

        # Honour Cache-Control: max-age, capped at 24 h.
        cc = resp.headers.get("cache-control", "")
        ttl = self._configured_ttl
        for part in cc.split(","):
            part = part.strip()
            if part.startswith("max-age="):
                try:
                    ttl = float(part[8:])
                except ValueError:
                    pass
        self._ttl = min(ttl, _MAX_AGE)

        try:
            data = json.loads(body)
        except Exception as exc:
            raise JWKSFetchError(
                f"JWKS parse failed: {exc}", url=self._url, cause=exc
            ) from exc

        published = data.get("keys") if isinstance(data, dict) else None
        if not isinstance(published, list):
            raise JWKSFetchError("JWKS document has no key list", url=self._url)

        keys: dict[str, jwt.PyJWK] = {}
        for key in published:
            kid = key.get("kid") if isinstance(key, dict) else None
            if not kid or not isinstance(kid, str):
                continue
            if key.get("kty") != "OKP" or key.get("crv") != "Ed25519":
                # Spec §2: skip (do not error on) unrecognised key types.
                continue
            try:
                keys[kid] = jwt.PyJWK(key, algorithm="EdDSA")
            except jwt.PyJWTError:
                # A malformed key entry is skipped, not fatal.
                continue

        self._keys = keys
        self._fetched_at = time.time()
