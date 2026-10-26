"""SSRF guard for scan targets.

A server-side request forgery (SSRF) guard stops the scanner being tricked into
requesting internal addresses. We only allow http/https, resolve the hostname,
and refuse loopback, private, link-local and cloud-metadata addresses unless
`ALLOW_LOCAL_TARGETS` is switched on for local practice apps.
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit, urlunsplit

from flask import current_app

ALLOWED_SCHEMES = {"http", "https"}
MAX_URL_LENGTH = 255


class TargetNotAllowed(Exception):
    """Raised when a URL is not safe or not valid to scan."""


def _allow_local_default() -> bool:
    try:
        return bool(current_app.config.get("ALLOW_LOCAL_TARGETS", True))
    except RuntimeError:
        # No Flask app context (for example a unit test of this module).
        return True


def _is_blocked_ip(ip: ipaddress._BaseAddress) -> bool:
    """Return True for addresses that point inside a private network."""
    return any(
        (
            ip.is_private,
            ip.is_loopback,
            ip.is_link_local,
            ip.is_reserved,
            ip.is_multicast,
            ip.is_unspecified,
        )
    )


def validate_target(url: str, allow_local: bool | None = None) -> str:
    """Validate and normalise a scan target.

    Returns the normalised URL or raises `TargetNotAllowed` with a reason that
    is safe to show to the user.
    """
    if allow_local is None:
        allow_local = _allow_local_default()

    if not isinstance(url, str) or not url.strip():
        raise TargetNotAllowed("Enter a target URL.")
    url = url.strip()
    if len(url) > MAX_URL_LENGTH:
        raise TargetNotAllowed("The target URL is too long (maximum 255 characters).")

    parts = urlsplit(url)
    if parts.scheme.lower() not in ALLOWED_SCHEMES:
        raise TargetNotAllowed("Only http and https URLs can be scanned.")
    if not parts.hostname:
        raise TargetNotAllowed("The URL must include a host name.")
    if parts.username or parts.password:
        raise TargetNotAllowed("URLs containing a username or password are not allowed.")

    try:
        port = parts.port
    except ValueError as exc:
        raise TargetNotAllowed("The URL contains an invalid port.") from exc

    host = parts.hostname
    try:
        infos = socket.getaddrinfo(host, port or (443 if parts.scheme == "https" else 80))
    except socket.gaierror as exc:
        raise TargetNotAllowed(f"Could not resolve the host '{host}'.") from exc

    addresses = {info[4][0] for info in infos}
    if not addresses:
        raise TargetNotAllowed(f"Could not resolve the host '{host}'.")

    if not allow_local:
        for address in addresses:
            try:
                ip = ipaddress.ip_address(address)
            except ValueError:
                continue
            if _is_blocked_ip(ip):
                raise TargetNotAllowed(
                    "This address is on a private or internal network. "
                    "Scanning it is not allowed."
                )

    host_for_netloc = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    netloc = (
        host_for_netloc
        if parts.port is None
        else f"{host_for_netloc}:{parts.port}"
    )
    path = parts.path or "/"
    return urlunsplit((parts.scheme.lower(), netloc, path, parts.query, ""))
