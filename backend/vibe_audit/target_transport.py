"""Pinned single-hop HTTP(S) target transport and credential redaction.

Standard-library only, with zero imports from vibe_audit, so both the backend
package and the isolated container / supervisor runtime can load it directly.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import threading
import time
from collections.abc import Iterable, Mapping
from typing import Any, TypeVar
from urllib.parse import quote

T = TypeVar("T")

MAX_RESPONSE_BYTES = 256 * 1024
REQUEST_TIMEOUT_SECONDS = 10.0

_CREDENTIAL_ENV = re.compile(r"^VIBEAUDIT_[A-Z0-9_]+$")
# The tool's own settings share the prefix. A profile naming one would send it to a model or target.
RESERVED_ENV = frozenset({
    "VIBEAUDIT_DATABASE_URL", "VIBEAUDIT_SESSION_TOKEN", "VIBEAUDIT_DATA_DIR", "VIBEAUDIT_SOURCE_ROOTS",
    "VIBEAUDIT_UI_ORIGINS", "VIBEAUDIT_RUNTIME_CONFIG", "VIBEAUDIT_FIXTURE_CONFIG", "VIBEAUDIT_CATALOG_ROOT",
    "VIBEAUDIT_PYTHON", "VIBEAUDIT_RELAY_ORIGIN", "VIBEAUDIT_POSTGRES_PASSWORD", "VIBEAUDIT_POSTGRES_IMAGE",
    "VIBEAUDIT_TEST_DATABASE_URL", "VIBEAUDIT_TEST_POSTGRES", "VIBEAUDIT_TEST_RUNTIME_CONFIG",
    "VIBEAUDIT_MODEL_CREDENTIAL_ORIGINS", "VIBEAUDIT_TARGET_CREDENTIAL_ORIGINS", "VIBEAUDIT_BEDROCK_PROFILES",
    "VIBEAUDIT_RUN_RETENTION_DAYS",
})
CREDENTIAL_ORIGINS_ENV = "VIBEAUDIT_MODEL_CREDENTIAL_ORIGINS"
# The vendor keys the workbench pre-fills go to their vendors; the operator's environment can rebind them.
DEFAULT_CREDENTIAL_ORIGINS = {
    "VIBEAUDIT_OPENAI_API_KEY": "https://api.openai.com",
    "VIBEAUDIT_ANTHROPIC_API_KEY": "https://api.anthropic.com",
}


class TransportRefused(Exception):
    """A target address or HTTP(S) exchange broke a deterministic transport rule."""

    def __init__(self, rule: str, *, delivered: bool, status_code: int | None = None) -> None:
        super().__init__(rule)
        self.rule = rule
        self.delivered = delivered
        self.status_code = status_code


# Cloud instance metadata services; the link-local check below covers the rest of 169.254.0.0/16. Azure's WireServer
# (168.63.129.16) and Oracle's legacy metadata (192.0.0.192) sit outside it and serve instance secrets as well, and so do
# the IPv6 endpoints of AWS (fd00:ec2::254) and GCP (fd20:ce::254), which are unique local addresses like any staging host's.
_METADATA_IPS = frozenset(ipaddress.ip_address(item) for item in ("169.254.169.254", "fd00:ec2::254", "fd20:ce::254",
                                                                  "100.100.100.200", "168.63.129.16", "192.0.0.192"))

# RFC 6052 /96 prefixes, which embed the IPv4 address in the last 32 bits; other prefix lengths are not decoded.
_NAT64 = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/96"))


def unmapped_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """The IPv4 address an IPv6 form reaches: mapped, IPv4-compatible, 6to4, a Teredo client or a NAT64 translation."""
    if address.version != 6:
        return address
    if address.ipv4_mapped:
        return address.ipv4_mapped
    # The deprecated IPv4-compatible form (::a.b.c.d); :: and ::1 keep their IPv6 meaning.
    if int(address) >> 32 == 0 and int(address) > 1:
        return ipaddress.IPv4Address(int(address))
    if address.sixtofour:
        return address.sixtofour
    if address.teredo:
        return address.teredo[1]
    if any(address in network for network in _NAT64):
        return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    return address


# RFC 8215's local-use NAT64 block: deployed with a /48, /56, /64 or /96 RFC 6052 prefix, which the address alone does
# not reveal. Only the /96 reading is unmapped_ip's; the others are read too, so that none can reach a refused address.
_LOCAL_NAT64 = ipaddress.ip_network("64:ff9b:1::/48")


def _bits(value: int, start: int, end: int) -> int:
    """Bits start..end-1 of a 128-bit value, bit 0 the most significant."""
    return (value >> (128 - end)) & ((1 << (end - start)) - 1)


def _local_nat64_readings(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> list[ipaddress.IPv4Address]:
    """The IPv4 address under each RFC 6052 prefix length shorter than /96; bits 64-71 must be zero in all of them."""
    if address.version != 6 or address not in _LOCAL_NAT64 or _bits(int(address), 64, 72):
        return []
    value = int(address)
    return [ipaddress.IPv4Address(_bits(value, 48, 64) << 16 | _bits(value, 72, 88)),
            ipaddress.IPv4Address(_bits(value, 56, 64) << 24 | _bits(value, 72, 96)),
            ipaddress.IPv4Address(_bits(value, 72, 104))]


def _refused(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if (address in _METADATA_IPS or address.is_link_local or address.is_unspecified or address.is_multicast
            or (address.version == 6 and address.is_site_local)):
        return True
    # 240.0.0.0/4 and the broadcast address. IPv6 "reserved" would also cover ::1, so it is not used.
    return address.version == 4 and address.is_reserved


def target_ip_refused(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """An address no target may use, whatever the operator lists: metadata, link-local, unspecified or multicast.

    Loopback and private addresses stay allowed, since local and internal staging targets use them.
    """
    address = unmapped_ip(address)
    # A reading of 0.0.0.0 is only the zero bits after a shorter prefix's address, and names no target.
    return _refused(address) or any(_refused(item) and not item.is_unspecified for item in _local_nat64_readings(address))


def resolve_pinned_ip(host: str, port: int, allowed_ips: list[str]) -> str:
    """Validate allowed_ips and resolve host to one numeric IP address."""
    try:
        if not isinstance(allowed_ips, list) or any(not isinstance(item, str) for item in allowed_ips):
            raise ValueError
        allowed = {ipaddress.ip_address(item) for item in allowed_ips}
    except (ValueError, TypeError):
        raise TransportRefused("invalid_allowed_ips", delivered=False) from None
    if not allowed:
        raise TransportRefused("no_allowed_ips", delivered=False)
    if any(target_ip_refused(item) for item in allowed):
        raise TransportRefused("refused_ip", delivered=False)
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        try:
            resolved = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError:
            raise TransportRefused("dns_failed", delivered=False) from None
        addresses = {ipaddress.ip_address(row[4][0]) for row in resolved}
    else:
        addresses = {literal}
    if not addresses or not addresses.issubset(allowed):
        raise TransportRefused("unlisted_ip", delivered=False)
    # The actual socket is opened with this numeric address, never the DNS name.
    return str(sorted(addresses, key=lambda item: (item.version, int(item)))[0])


def secret_forms(value: str) -> set[str]:
    """The raw secret and the escaped forms a target may reflect it in (JSON, JSON with \\/, URL encoding)."""
    escaped = json.dumps(value)[1:-1]
    quoted = quote(value, safe="")  # pragma: no mutate (letters are always unescaped by quote)
    quoted_lower = re.sub(r"%[0-9A-F]{2}", lambda m: m[0].lower(), quoted)
    return {value, escaped, escaped.replace("/", "\\/"), quoted, quoted_lower} - {""}


def credential_env_allowed(name: object, environ: Mapping[str, str] | None = None) -> bool:
    """A credential reference names an operator secret, never this tool's own configuration."""
    environ = os.environ if environ is None else environ
    if not isinstance(name, str) or not _CREDENTIAL_ENV.fullmatch(name) or name in RESERVED_ENV:
        return False
    value = environ.get(name)
    if not value:
        return True
    # A URL is never an API key or bearer token; database URLs are read under operator-chosen names.
    if "://" in value:
        return False
    return not any(environ.get(key) == value for key in RESERVED_ENV)


def bound_model_credentials(environ: Mapping[str, str] | None = None) -> set[str]:
    """Every variable the operator's environment binds as a model key, whether or not this run's models use it."""
    environ = os.environ if environ is None else environ
    raw = environ.get(CREDENTIAL_ORIGINS_ENV)
    extra = re.findall(r"(VIBEAUDIT_[A-Z0-9_]+)\s*=", raw) if raw else ()
    return set(DEFAULT_CREDENTIAL_ORIGINS) | set(extra)


def redact_credentials(  # noqa: UP047  (kept as is: this module is mutation-tested)
    value: T,
    manifest: Mapping[str, Any] | None = None,
    *,
    extra_secrets: Iterable[str] = (),
    environ: Mapping[str, str] | None = None,
) -> T:
    """Remove every configured target/model credential, bound model key and extra secret from value."""
    environ = os.environ if environ is None else environ
    raw_secrets: set[str] = set()
    profiles = [*(manifest.get("auth_profiles") or []), *(manifest.get("models") or [])] if manifest else []
    names = {p.get("credential_env") for p in profiles if isinstance(p, dict)} | bound_model_credentials(environ)
    for name in names:
        if credential_env_allowed(name, environ):
            secret_val = environ.get(name)  # type: ignore[arg-type]
            if secret_val:
                raw_secrets.add(secret_val)
    for extra in extra_secrets:
        if extra:
            raw_secrets.add(extra)
    forms = sorted({form for item in raw_secrets for form in secret_forms(item)}, key=len, reverse=True)
    if not forms:
        return value
    encoded_forms = [form.encode() for form in forms]

    def _scrub(item: Any) -> Any:
        if isinstance(item, str):
            for form in forms:
                item = item.replace(form, "[REDACTED_CREDENTIAL]")
            return item
        if isinstance(item, bytes):
            for encoded in encoded_forms:
                item = item.replace(encoded, b"[REDACTED_CREDENTIAL]")
            return item
        if isinstance(item, list):
            return [_scrub(entry) for entry in item]
        if isinstance(item, dict):
            return {_scrub(key): _scrub(entry) for key, entry in item.items()}
        return item

    return _scrub(value)


def send_pinned_request(
    scheme: str,
    host: str,
    port: int,
    pinned_ip: str,
    method: str = "GET",
    path: str = "/",
    headers: Mapping[str, str] | None = None,
    body: bytes | None = None,
    *,
    timeout: float = REQUEST_TIMEOUT_SECONDS,
    max_response_bytes: int = MAX_RESPONSE_BYTES,
    deployment_header: str | None = None,
    deployment_id: str | None = None,
    egress: tuple[set[socket.socket], threading.Lock, threading.Event] | None = None,
    trusted_ca: str | None = None,
) -> dict[str, Any]:
    """Send one origin-pinned HTTP(S) request without retries or redirect following.

    trusted_ca is PEM text of a CA the operator trusts for this target, on top of the system's: a target behind a
    private CA is reached only with it. A certificate no trusted CA signs for the host is refused as tls_untrusted."""
    try:
        if not isinstance(pinned_ip, str):
            raise ValueError
        address = ipaddress.ip_address(pinned_ip)
    except (TypeError, ValueError):
        raise TransportRefused("invalid_allowed_ips", delivered=False) from None
    if target_ip_refused(address):
        raise TransportRefused("refused_ip", delivered=False)

    sockets, lock, revoked = egress if egress is not None else (set(), threading.Lock(), threading.Event())
    deadline = time.monotonic() + timeout

    def left() -> float:
        # deadline - now exceeds timeout by a rounding error when the clock has not moved since the deadline was
        # set, and a coarse clock (Windows) often reads the same twice.
        return min(timeout, deadline - time.monotonic())

    sock = socket.socket(socket.AF_INET6 if address.version == 6 else socket.AF_INET)
    with lock:
        if revoked.is_set():
            sock.close()
            raise TransportRefused("revoked", delivered=False)
        sockets.add(sock)
    remaining = left()
    if remaining <= 0:
        with lock:
            sockets.discard(sock)
        sock.close()
        raise TransportRefused("connect_timeout", delivered=False)

    conn: http.client.HTTPConnection | None = None
    expired = threading.Event()

    def _expire() -> None:
        expired.set()
        with lock:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    watchdog = threading.Timer(remaining, _expire)
    watchdog.daemon = True
    watchdog.start()
    try:
        try:
            sock.settimeout(remaining)
            sock.connect((pinned_ip, port))
            if scheme == "https":
                remaining = left()
                if remaining <= 0:
                    raise TimeoutError
                sock.settimeout(remaining)
                context = ssl.create_default_context()
                if trusted_ca:
                    context.load_verify_locations(cadata=trusted_ca)
                secure = context.wrap_socket(
                    sock, server_hostname=host, do_handshake_on_connect=False
                )
                with lock:
                    sockets.discard(sock)
                    sock = secure
                    if revoked.is_set():
                        sock.close()
                        raise TransportRefused("revoked", delivered=False)
                    sockets.add(sock)
                secure.do_handshake()
            if revoked.is_set():
                raise TransportRefused("revoked", delivered=False)
            remaining = left()
            if remaining <= 0 or expired.is_set():
                raise TimeoutError
            sock.settimeout(remaining)
        except TransportRefused:
            raise
        except ssl.SSLCertVerificationError:
            # No trusted CA signs the certificate for this host: nothing was sent, and the operator can supply the
            # target's private CA rather than look for a network fault.
            raise TransportRefused("tls_untrusted", delivered=False) from None
        except OSError as exc:
            if isinstance(exc, TimeoutError) or expired.is_set():
                raise TransportRefused("connect_timeout", delivered=False) from None
            if revoked.is_set():
                raise TransportRefused("revoked", delivered=False) from None
            raise TransportRefused("connect_failed", delivered=False) from None
        conn = http.client.HTTPConnection(host, port)
        conn.default_port = 443 if scheme == "https" else 80
        conn.sock = sock
        try:
            conn.request(method, path, body=body or None, headers=dict(headers) if headers else {})
            response = conn.getresponse()
            if expired.is_set():
                raise TimeoutError
            if deployment_header:
                observed_deployment = response.getheader(deployment_header)
                if observed_deployment is None or observed_deployment != deployment_id:
                    raise TransportRefused("deployment_changed", delivered=True, status_code=response.status)
            if 300 <= response.status < 400:
                raise TransportRefused("redirect", delivered=True, status_code=response.status)
            encoding = response.getheader("Content-Encoding", "identity").lower()  # pragma: no mutate (header names and the default are compared case-insensitively)
            if encoding not in {"", "identity"}:
                raise TransportRefused("compressed", delivered=True, status_code=response.status)
            # A HEAD answer, or a 204, has no body whatever its Content-Length says: for HEAD that is the length a GET
            # would have, so a large download's HEAD is an observation, not a response too large to read.
            bodiless = method == "HEAD" or response.status == 204
            raw_length = None if bodiless else response.getheader("Content-Length")  # pragma: no mutate (header names are case-insensitive)
            expected_length: int | None = None
            if raw_length is not None:
                if raw_length.startswith("-") and raw_length[1:].isascii() and raw_length[1:].isdigit():
                    raise TransportRefused("declared_too_large", delivered=True, status_code=response.status)
                if not (raw_length.isascii() and raw_length.isdigit()):
                    raise TransportRefused("invalid_length", delivered=True, status_code=response.status)
                expected_length = int(raw_length)
                if expected_length > max_response_bytes:
                    raise TransportRefused("declared_too_large", delivered=True, status_code=response.status)
            if bodiless:
                raw = b""
                size = 0
            else:
                chunks: list[bytes] = []
                size = 0
                while True:
                    remaining = left()
                    if remaining <= 0:  # pragma: no mutate (the exact instant cannot be hit; the watchdog ends the transport then)
                        raise TimeoutError
                    if response.fp is not None:
                        sock.settimeout(remaining)
                    chunk = response.read1(min(8192, max_response_bytes + 1 - size))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    size += len(chunk)
                    if size > max_response_bytes:
                        raise TransportRefused("body_too_large", delivered=True, status_code=response.status)
                raw = b"".join(chunks)
                if expired.is_set():
                    raise TimeoutError
                if expected_length is not None and size != expected_length:
                    raise TransportRefused("incomplete_body", delivered=True, status_code=response.status)
            try:
                text = raw.decode()
            except UnicodeDecodeError:
                raise TransportRefused("invalid_utf8", delivered=True, status_code=response.status) from None
            content_type = response.getheader("Content-Type")  # pragma: no mutate (header names are case-insensitive)
            return {
                "status_code": response.status,
                "body": text,
                "bytes": size,
                "peer_ip": pinned_ip,
                "content_type": "application/json" if content_type is None else content_type,
            }
        except TransportRefused:
            raise
        except Exception as exc:
            if isinstance(exc, TimeoutError) or expired.is_set():
                raise TransportRefused("timeout", delivered=True) from None
            raise TransportRefused("protocol_error", delivered=True) from None
    finally:
        watchdog.cancel()
        if conn is not None:
            conn.close()
        with lock:
            sockets.discard(sock)
        sock.close()


