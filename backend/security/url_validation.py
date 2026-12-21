"""URL validation and SSRF defences.

The platform analyses URL *strings* and never fetches a submitted URL itself, so submitting a URL cannot make the
backend connect anywhere. Validation still matters because:
  * submitted URLs are forwarded to third-party threat-intelligence providers - internal / private URLs must never
    leave the network, so non-public hosts are rejected;
  * malformed input must fail with a clear 422 instead of reaching the model or the database.

``resolve_public_addresses`` / ``assert_public_destination`` are the guard rails any FUTURE server-side fetcher must
use (resolve -> validate every address -> connect to the validated IP -> re-validate on every redirect hop), which
defeats private-range targets, localhost, unsafe redirects and DNS rebinding.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

MAX_URL_LENGTH = 2048
ALLOWED_SCHEMES = ("http", "https")
_CONTROL_OR_SPACE = re.compile(r"[\x00-\x20\x7f]")
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".intranet", ".lan", ".home.arpa", ".corp")


class URLValidationError(ValueError):
    """Raised for any URL that must not be analysed. The message is safe to show to the client."""


@dataclass(frozen=True)
class ValidatedURL:
    url: str                # as submitted, with any password component redacted
    normalized: str         # scheme://host[:port]/path?query - no credentials, no fragment, IDNA host
    scheme: str
    host: str
    port: int | None
    has_userinfo: bool
    is_punycode: bool

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.normalized.encode()).hexdigest()


def is_public_ip(ip: ipaddress._BaseAddress) -> bool:
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved
                or ip.is_unspecified or (isinstance(ip, ipaddress.IPv6Address) and (ip.ipv4_mapped is not None and not is_public_ip(ip.ipv4_mapped))))


def _literal_ip(host: str) -> ipaddress._BaseAddress | None:
    """Parse IP literals including obfuscated IPv4 forms (decimal 2130706433, hex 0x7f000001, octal 0177.0.0.1)."""
    try:
        return ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        pass
    if re.fullmatch(r"(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}", host, re.I):
        try:
            return ipaddress.ip_address(socket.inet_ntoa(socket.inet_aton(host)))
        except (OSError, ValueError):
            raise URLValidationError("Host looks like an IP address but is malformed")
    return None


def validate_scan_url(raw: str, max_length: int = MAX_URL_LENGTH) -> ValidatedURL:
    if not isinstance(raw, str):
        raise URLValidationError("URL must be a string")
    url = raw.strip()
    if not url:
        raise URLValidationError("URL must not be empty")
    if len(url) > max_length:
        raise URLValidationError(f"URL is longer than {max_length} characters")
    if _CONTROL_OR_SPACE.search(url):
        raise URLValidationError("URL must not contain spaces or control characters (percent-encode them)")
    if "://" not in url:
        raise URLValidationError("URL must start with http:// or https://")
    try:
        parts = urlsplit(url)
        port = parts.port
        host = (parts.hostname or "")
    except ValueError as exc:
        raise URLValidationError(f"Malformed URL: {exc}") from None
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise URLValidationError("Only http and https URLs can be analysed")
    if not host:
        raise URLValidationError("URL has no host")
    host = host.lower().rstrip(".")
    ip = _literal_ip(host)
    if ip is not None:
        if not is_public_ip(ip):
            raise URLValidationError("Private, loopback, link-local and reserved IP addresses are not analysed")
        host_ascii = str(ip)
    else:
        if host == "localhost" or host.endswith(_BLOCKED_SUFFIXES) or "." not in host:
            raise URLValidationError("Internal or single-label hostnames are not analysed")
        try:
            host_ascii = host.encode("idna").decode("ascii")
        except UnicodeError:
            raise URLValidationError("Hostname is not a valid internationalised domain name") from None
        if len(host_ascii) > 253 or any(not (0 < len(lbl) <= 63) for lbl in host_ascii.split(".")):
            raise URLValidationError("Hostname has an invalid label length")
        if not re.fullmatch(r"[a-z0-9._-]+", host_ascii):
            raise URLValidationError("Hostname contains invalid characters")
    has_userinfo = parts.username is not None or parts.password is not None
    redacted = url
    if parts.password is not None:                       # never persist passwords found in URLs
        netloc = parts.netloc.replace(":" + parts.password + "@", ":***@", 1)
        redacted = urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    netloc_out = host_ascii if ":" not in host_ascii else f"[{host_ascii}]"
    default_port = {"http": 80, "https": 443}[scheme]
    if port and port != default_port:
        netloc_out += f":{port}"
    normalized = urlunsplit((scheme, netloc_out, parts.path or "/", parts.query, ""))
    return ValidatedURL(url=redacted, normalized=normalized, scheme=scheme, host=host_ascii, port=port,
                        has_userinfo=has_userinfo, is_punycode="xn--" in host_ascii)


def resolve_public_addresses(host: str, port: int = 443) -> list[str]:
    """Resolve ``host`` and return its addresses, raising if ANY address is non-public (DNS-rebinding / split-horizon)."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise URLValidationError(f"Could not resolve host: {exc}") from None
    addrs = sorted({info[4][0] for info in infos})
    if not addrs:
        raise URLValidationError("Host did not resolve")
    for a in addrs:
        if not is_public_ip(ipaddress.ip_address(a)):
            raise URLValidationError("Host resolves to a non-public address")
    return addrs


def assert_public_destination(url: str) -> list[str]:
    """Full pre-flight check for a future fetcher: validate the URL, then resolve and vet every address.
    The caller must connect to one of the returned IPs (not re-resolve) and call this again for each redirect."""
    v = validate_scan_url(url)
    return resolve_public_addresses(v.host, v.port or (443 if v.scheme == "https" else 80))
