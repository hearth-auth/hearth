import ipaddress
from urllib.parse import urlsplit

from .errors import ConfigurationError


def is_loopback(host: str | None) -> bool:
    if host is None:
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def require_secure_url(url: str, label: str = "url") -> None:
    """Refuse a URL the SDK would send credentials or tokens to unless it is
    safe: ``https`` to any host, or plaintext ``http`` only to a loopback host.
    Any other scheme (e.g. ``ftp``) or a URL with no host is rejected.
    """
    parsed = urlsplit(url)
    if not parsed.hostname:
        raise ConfigurationError(f'{label} "{url}" has no host')
    if parsed.scheme == "https":
        return
    if parsed.scheme == "http" and is_loopback(parsed.hostname):
        return
    raise ConfigurationError(
        f'{label} "{url}" must use https; '
        "plaintext http is allowed only for a loopback host"
    )
