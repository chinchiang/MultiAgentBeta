"""The HTTP transport, request preparation and oracle of target_transport.py and adapters.py, one boundary at a time.

A loopback listener answers each connection with the exact bytes the test chose, so the transport's limits, its
deadline and the shape of what it returns are checked without a fixture application, a network or a credential.
"""
import hashlib
import ipaddress
import os
import socket
import threading
import time
from unittest.mock import patch

import pytest

from vibe_audit import adapters, request_rules, target_transport
from vibe_audit.adapters import (AdapterBlocked, _origin, _prepare_request,
                                 _result, evaluate_oracle, execute_case,
                                 target_credential_origins, unbound_target_credentials)
from vibe_audit.request_rules import case_headers_allowed, state_changing
from vibe_audit.target_transport import (TransportRefused, resolve_pinned_ip, secret_forms,
                                         send_pinned_request, unmapped_ip)

HEADERS = {"Accept": "application/json", "Accept-Encoding": "identity", "Connection": "close"}
ORIGINS = adapters.TARGET_CREDENTIAL_ORIGINS_ENV


class Listener:
    """Answers every connection with `reply`: bytes sent as they are, or a function given the socket and request."""

    def __init__(self, reply, ssl_context=None):
        self.reply = reply
        # With a server context, each connection is answered over TLS; a client that refuses the certificate is dropped.
        self.ssl_context = ssl_context
        self.requests = []
        self.socket = socket.socket()
        self.socket.bind(("127.0.0.1", 0))
        self.socket.listen()
        self.port = self.socket.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                conn, _ = self.socket.accept()
            except OSError:
                return
            if self.ssl_context is not None:
                try:
                    conn = self.ssl_context.wrap_socket(conn, server_side=True)
                except OSError:
                    conn.close()
                    continue
            with conn:
                conn.settimeout(2)
                request = b""
                while b"\r\n\r\n" not in request:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    request += chunk
                head, _, body = request.partition(b"\r\n\r\n")
                declared = [line.split(b":", 1)[1].strip() for line in head.split(b"\r\n") if line.lower().startswith(b"content-length:")]
                while declared and len(body) < int(declared[0]):
                    body += conn.recv(65536)
                self.requests.append(head + b"\r\n\r\n" + body)
                try:
                    self.reply(conn, request) if callable(self.reply) else conn.sendall(self.reply)
                except OSError:
                    pass

    def close(self):
        self.socket.close()


def response(status=200, body=b"", headers=()):
    lines = [f"HTTP/1.1 {status} X", f"Content-Length: {len(body)}", "Connection: close", *headers]
    return "\r\n".join(lines).encode() + b"\r\n\r\n" + body


@pytest.fixture
def listen():
    listeners = []

    def start(reply, ssl_context=None):
        listeners.append(Listener(reply, ssl_context))
        return listeners[-1]
    yield start
    for listener in listeners:
        listener.close()


def fetch(listener, method="GET", path="/", body=None, timeout=2.0, scheme="http", host="127.0.0.1",
          max_response_bytes=target_transport.MAX_RESPONSE_BYTES):
    return send_pinned_request(scheme, host, listener.port, "127.0.0.1", method, path, HEADERS, body,
                               timeout=timeout, max_response_bytes=max_response_bytes)


def test_complete_response_is_returned_with_its_size(listen):
    server = listen(response(200, b"hello"))
    assert fetch(server) == {"status_code": 200, "body": "hello", "bytes": 5, "peer_ip": "127.0.0.1",
                             "content_type": "application/json"}
    request = server.requests[0]
    assert request.startswith(b"GET / HTTP/1.1\r\n") and f"Host: 127.0.0.1:{server.port}\r\n".encode() in request
    assert b"Accept-Encoding: identity\r\n" in request and b"Connection: close\r\n" in request


def test_request_body_is_sent_as_given(listen):
    server = listen(response(201, b"{}"))
    assert fetch(server, "POST", "/items", b'{"a": 1}')["status_code"] == 201
    assert b"\r\nContent-Length: 8\r\n" in server.requests[0] and server.requests[0].endswith(b'\r\n\r\n{"a": 1}')


def test_every_3xx_status_is_reported_as_a_blocked_redirect_and_nothing_else_is(listen):
    for status in [300, 301, 302, 307, 399]:
        server = listen(response(status, b"moved", ["Location: http://elsewhere.invalid/"]))
        with pytest.raises(TransportRefused) as refused:
            fetch(server)
        assert (refused.value.rule, refused.value.delivered, refused.value.status_code) == ("redirect", True, status)
    for status in [299, 400, 404, 500]:
        assert fetch(listen(response(status, b"x"))) == {
            "status_code": status, "body": "x", "bytes": 1, "peer_ip": "127.0.0.1", "content_type": "application/json"
        }, status


def test_chunked_and_unsized_bodies_are_joined_in_order(listen):
    chunked = listen(b"HTTP/1.1 200 X\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n")
    assert fetch(chunked) == {"status_code": 200, "body": "abcdef", "bytes": 6, "peer_ip": "127.0.0.1",
                              "content_type": "application/json"}

    def trickle(conn, request):
        conn.sendall(b"HTTP/1.1 200 X\r\nConnection: close\r\n\r\nfirst ")
        time.sleep(0.05)
        conn.sendall(b"second")
    assert fetch(listen(trickle)) == {"status_code": 200, "body": "first second", "bytes": 12, "peer_ip": "127.0.0.1",
                                      "content_type": "application/json"}


def test_declared_length_is_bounded_and_must_be_met(listen):
    assert fetch(listen(response(200, b"A" * 32)), max_response_bytes=32)["bytes"] == 32
    assert fetch(listen(response(204, b"")), max_response_bytes=32)["bytes"] == 0
    for length, sent in [(33, 40), (-1, 40), (-1, 5)]:
        server = listen(f"HTTP/1.1 200 X\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n".encode() + b"A" * sent)
        with pytest.raises(TransportRefused) as refused:
            fetch(server, max_response_bytes=32)
        assert adapters.RESPONSE_LIMIT_REFUSALS[refused.value.rule] == "Response exceeds the configured byte limit."
    with pytest.raises(TransportRefused) as refused:
        fetch(listen(b"HTTP/1.1 200 X\r\nContent-Length: abc\r\nConnection: close\r\n\r\nxyz"))
    assert adapters.RESPONSE_LIMIT_REFUSALS[refused.value.rule] == "Invalid response length; no oracle was evaluated."
    with pytest.raises(TransportRefused) as refused:
        fetch(listen(b"HTTP/1.1 200 X\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello"))
    assert adapters.RESPONSE_LIMIT_REFUSALS[refused.value.rule] == "Response was incomplete; no oracle was evaluated."


def test_unsized_body_is_bounded_by_the_same_limit(listen):
    assert fetch(listen(b"HTTP/1.1 200 X\r\nConnection: close\r\n\r\n" + b"B" * 32), max_response_bytes=32)["bytes"] == 32
    with pytest.raises(TransportRefused) as refused:
        fetch(listen(b"HTTP/1.1 200 X\r\nConnection: close\r\n\r\n" + b"B" * 33), max_response_bytes=32)
    assert adapters.RESPONSE_LIMIT_REFUSALS[refused.value.rule] == "Response exceeds the configured byte limit."


def test_compressed_and_non_utf8_responses_are_refused_but_an_empty_encoding_is_identity(listen):
    with pytest.raises(TransportRefused) as refused:
        fetch(listen(response(200, b"x", ["Content-Encoding: gzip"])))
    assert adapters.RESPONSE_LIMIT_REFUSALS[refused.value.rule] == "Compressed responses are unsupported; no oracle was evaluated."
    assert fetch(listen(response(200, b"x", ["Content-Encoding: "])))["body"] == "x"
    with pytest.raises(TransportRefused) as refused:
        fetch(listen(response(200, b"\xff\xfe")))
    assert adapters.RESPONSE_LIMIT_REFUSALS[refused.value.rule] == "Only complete UTF-8 responses can be evaluated."


def test_slow_headers_are_cut_at_the_deadline_and_count_as_a_timeout(listen):
    def dribble(conn, request):
        conn.sendall(b"HTTP/1.1 200 X\r\nContent-Length: 0\r\n")
        for index in range(40):
            time.sleep(0.05)
            conn.sendall(f"X-Line-{index}: 1\r\n".encode())
        conn.sendall(b"\r\n")
    started = time.monotonic()
    timers = []
    real_timer = threading.Timer
    with patch.object(target_transport.threading, "Timer", lambda *a, **k: timers.append(real_timer(*a, **k)) or timers[-1]):
        with pytest.raises(TransportRefused) as refused:
            fetch(listen(dribble), timeout=0.3)
    assert (refused.value.rule, refused.value.delivered) == ("timeout", True)
    # The watchdog, not the per-byte socket timeout, ends the transport at the deadline; it never keeps the process alive.
    assert time.monotonic() - started < 0.8
    assert len(timers) == 1 and timers[0].daemon is True


@pytest.mark.skipif(os.name == "nt", reason="Windows sockets do not route body reads through the patched settimeout the same way")
def test_body_reads_are_given_the_remaining_time_and_a_bounded_size(listen):
    import http.client
    timeouts, sizes = [], []
    real_settimeout, real_read1 = socket.socket.settimeout, http.client.HTTPResponse.read1

    def read1(self, size=-1):
        chunk = real_read1(self, size)
        sizes.append((size, len(chunk)))
        return chunk
    with patch.object(socket.socket, "settimeout", lambda s, v: timeouts.append(v) or real_settimeout(s, v)), \
            patch.object(http.client.HTTPResponse, "read1", read1):
        assert fetch(listen(response(200, b"C" * (8192 * 2 + 5))), timeout=2.0, max_response_bytes=8192 * 2 + 5)["bytes"] == 8192 * 2 + 5
    # With Connection: close the response owns the socket; it still gets the time the deadline leaves before each read.
    remaining = [value for value in timeouts if value != 2]  # the listener's own socket timeout is 2
    assert len(remaining) >= 3 and all(0 < value <= 2.0 for value in remaining)
    total = 0
    for size, got in sizes:
        assert size == min(8192, 8192 * 2 + 5 + 1 - total)
        total += got
    assert sizes[-1] == (1, 0)


@pytest.mark.skipif(os.name == "nt", reason="Windows retries a refused connect until its timeout instead of refusing at once")
def test_a_refused_connection_raises_instead_of_answering():
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    with pytest.raises(TransportRefused) as refused:
        send_pinned_request("http", "127.0.0.1", port, "127.0.0.1", "GET", "/", HEADERS, None, timeout=1.0)
    assert (refused.value.rule, refused.value.delivered) == ("connect_failed", False)


def test_https_wraps_the_pinned_socket_with_the_authorized_host_name(listen):
    server = listen(response(200, b"tls"))
    wrapped = []
    handshakes = []

    class WrappedSocket:
        def __init__(self, inner):
            self._inner = inner

        def do_handshake(self):
            handshakes.append(self._inner.gettimeout())

        def __getattr__(self, name):
            return getattr(self._inner, name)

    class Context:
        def wrap_socket(self, sock, **kwargs):
            wrapped.append((sock, kwargs))
            return WrappedSocket(sock)

    with patch.object(target_transport.ssl, "create_default_context", Context):
        result = fetch(server, scheme="https", host="fixture.invalid", timeout=0.5)
    assert result["body"] == "tls"
    assert len(wrapped) == 1 and wrapped[0][1] == {"server_hostname": "fixture.invalid", "do_handshake_on_connect": False}
    assert len(handshakes) == 1 and 0 < handshakes[0] <= 0.5
    assert f"Host: fixture.invalid:{server.port}\r\n".encode() in server.requests[0]
    # The listener got no TLS handshake: the plain socket was wrapped by the fake context.
    with patch.object(target_transport.ssl, "create_default_context", side_effect=AssertionError("no TLS over http")):
        assert fetch(server)["body"] == "tls"


def test_tls_handshake_gets_only_the_time_the_connection_left(listen):
    server = listen(response(200, b""))
    # The deadline is taken before connecting; the clock then reads before connect and at/past the deadline before TLS.
    for clock in [[100.0, 100.5, 102.0], [100.0, 100.5, 102.5]]:
        with patch.object(target_transport.time, "monotonic", side_effect=clock), pytest.raises(TransportRefused) as refused:
            send_pinned_request("https", "fixture.invalid", server.port, "127.0.0.1", timeout=2.0)
        assert (refused.value.rule, refused.value.delivered) == ("connect_timeout", False)


def test_pinned_connection_keeps_its_timeout_and_dials_the_numeric_address(listen):
    server = listen(response(200, b"ok"))
    peers = []
    real_connect = socket.socket.connect

    def spy_connect(self, addr):
        peers.append((addr, self.gettimeout()))
        return real_connect(self, addr)

    with patch.object(socket, "getaddrinfo", side_effect=AssertionError("the pinned address needs no DNS")), \
            patch.object(socket.socket, "connect", spy_connect):
        result = send_pinned_request("http", "fixture.invalid", server.port, "127.0.0.1", "GET", "/", HEADERS, None, timeout=1.5)
    assert result["body"] == "ok" and result["peer_ip"] == "127.0.0.1"
    assert len(peers) == 1 and peers[0][0] == ("127.0.0.1", server.port) and 0 < peers[0][1] <= 1.5
    assert f"Host: fixture.invalid:{server.port}\r\n".encode() in server.requests[0]


def test_pinned_connection_uses_the_address_family_of_its_pinned_ip():
    try:
        server = socket.socket(socket.AF_INET6)
        server.bind(("::1", 0))
    except OSError:
        pytest.skip("IPv6 loopback is not available here")
    server.listen()
    port = server.getsockname()[1]

    def serve_once():
        with server:
            conn, _ = server.accept()
            with conn:
                conn.recv(4096)
                conn.sendall(response(200, b"v6"))

    worker = threading.Thread(target=serve_once, daemon=True)
    worker.start()
    families = []
    real_connect = socket.socket.connect

    def spy_connect(self, addr):
        families.append(self.family)
        return real_connect(self, addr)

    with patch.object(socket.socket, "connect", spy_connect):
        result = send_pinned_request("http", "fixture.invalid", port, "::1", "GET", "/", HEADERS, None, timeout=1.0)
    worker.join(timeout=1.0)
    assert families == [socket.AF_INET6] and result["peer_ip"] == "::1" and result["body"] == "v6"


def test_result_shape():
    assert _result("blocked", "why") == {"status": "blocked", "reason": "why", "observations": [], "evidence": [], "requests": 0}
    assert _result("fail", "why", [{"kind": "x"}], 2) == {"status": "fail", "reason": "why", "observations": [{"kind": "x"}],
                                                        "evidence": [], "requests": 2}


@pytest.mark.parametrize("raw,origin", [
    ("http://Example.TEST", ("http", "example.test", 80)),
    ("https://example.test/", ("https", "example.test", 443)),
    ("http://example.test:1", ("http", "example.test", 1)),
    ("http://example.test:65535", ("http", "example.test", 65535)),
    ("https://example.test:80", ("https", "example.test", 80)),
    ("http://例子.測試", ("http", "xn--fsqu00a.xn--g6w251d", 80)),
    ("http://[::1]:8000", ("http", "::1", 8000)),
])
def test_origin_normalizes_scheme_host_and_port(raw, origin):
    assert _origin({"target_url": raw}) == origin


@pytest.mark.parametrize("raw", [
    None, 5, ["http://example.test"], "", "http://", "ftp://example.test", "http://user@example.test",
    "http://user:pw@example.test", "http://example.test/path", "http://example.test/?q", "http://example.test/#f",
    "http://example.test\\x", "http://example%2etest", "http://example.test:0", "http://example.test:65536",
    "http://example.test:x", "http://example .test", "http://example.test\n",
])
def test_origin_refuses_anything_but_one_exact_origin(raw):
    manifest = {} if raw is None else {"target_url": raw}
    with pytest.raises(AdapterBlocked, match="^Target must be a single exact HTTP\\(S\\) origin without credentials, path or query.$"):
        _origin(manifest)
    if raw is not None:
        with pytest.raises(ValueError, match="^Not a single exact HTTP\\(S\\) origin$"):
            adapters.parse_origin(raw)


def test_parse_origin_is_the_one_reading_every_origin_check_shares():
    """Targets refuse a path; model endpoints carry one (allow_path) and are otherwise read the same way."""
    assert adapters.parse_origin("https://Api.Example:8443/v1/", allow_path=True) == ("https", "api.example", 8443)
    assert adapters.parse_origin("http://[::1]:11434/v1", allow_path=True) == ("http", "::1", 11434)
    assert adapters.parse_origin("http://例子.測試/v1", allow_path=True) == ("http", "xn--fsqu00a.xn--g6w251d", 80)
    for raw in ["http://example.test/v1?x", "http://example.test/v1#f", "http://u@example.test/v1", "http://example.test:0/v1",
                "http://example.test/v1 ", "http://example%2etest/v1", "ftp://example.test/v1"]:
        with pytest.raises(ValueError):
            adapters.parse_origin(raw, allow_path=True)
    with pytest.raises(ValueError):
        adapters.parse_origin("http://example.test/v1")
    # Only the authority is held to the origin rules; a model endpoint's path may carry an escape or any printable character.
    assert adapters.parse_origin("http://example.test/v%31", allow_path=True) == ("http", "example.test", 80)
    assert adapters.parse_origin("http://example.test/v1!~", allow_path=True) == ("http", "example.test", 80)
    assert adapters.format_origin("http", "example.test", 80) == "http://example.test:80"
    assert adapters.format_origin("http", "example.test", 80, omit_default_port=True) == "http://example.test"
    assert adapters.format_origin("https", "::1", 443, omit_default_port=True) == "https://[::1]"
    assert adapters.format_origin("https", "::1", 8443, omit_default_port=True) == "https://[::1]:8443"


def test_secret_forms_cover_the_escapings_a_target_may_reflect():
    assert secret_forms('a/b"c') == {'a/b"c', 'a/b\\"c', 'a\\/b\\"c', "a%2Fb%22c", "a%2fb%22c"}
    assert secret_forms("x y") == {"x y", "x%20y"}
    assert secret_forms("") == set()


def test_target_credential_origins_parse_every_entry_or_none():
    assert target_credential_origins({}) == {} and target_credential_origins({ORIGINS: " , "}) == {}
    bound = target_credential_origins({ORIGINS: " VIBEAUDIT_A = http://Host:80 ,VIBEAUDIT_A=https://host, VIBEAUDIT_B=http://[::1]:8"})
    assert bound == {"VIBEAUDIT_A": {("http", "host", 80), ("https", "host", 443)}, "VIBEAUDIT_B": {("http", "::1", 8)}}
    for entry in ["A=http://host", "VIBEAUDIT_DATABASE_URL=http://host", "VIBEAUDIT_A=http://host/x", "VIBEAUDIT_A", "VIBEAUDIT_A=A=http://host"]:
        with pytest.raises(AdapterBlocked, match=f"^{ORIGINS} entries must be VIBEAUDIT_NAME=scheme://host\\[:port\\]$"):
            target_credential_origins({ORIGINS: entry})


def test_parse_bindings_reads_names_once_and_values_through_the_parser_it_is_given():
    assert adapters.parse_bindings("", str) == {} and adapters.parse_bindings(" , ,", str) == {}
    assert adapters.parse_bindings(" VIBEAUDIT_A = x ,VIBEAUDIT_A=y, VIBEAUDIT_B=", str.upper) == {"VIBEAUDIT_A": {"X", "Y"}, "VIBEAUDIT_B": {""}}
    # A missing "=" leaves an empty value for the value parser to judge (an origin parser refuses it); the name rules are here.
    assert adapters.parse_bindings("VIBEAUDIT_A", str) == {"VIBEAUDIT_A": {""}}
    for text in ["A=x", "vibeaudit_a=x", "=x", "VIBEAUDIT_DATABASE_URL=x", "VIBEAUDIT_A=x,B=y"]:
        with pytest.raises(ValueError, match="^Not a credential binding$"):
            adapters.parse_bindings(text, str)
    # Another reserved set, and a value parser's own refusal, both surface as the same ValueError.
    assert adapters.parse_bindings("VIBEAUDIT_DATABASE_URL=x", str, reserved=frozenset()) == {"VIBEAUDIT_DATABASE_URL": {"x"}}
    with pytest.raises(ValueError, match="^bad value$"):
        adapters.parse_bindings("VIBEAUDIT_A=x", lambda value: (_ for _ in ()).throw(ValueError("bad value")))


def test_unbound_target_credentials_name_the_profiles_the_environment_did_not_bind():
    assert unbound_target_credentials({}) == [] and unbound_target_credentials({"auth_profiles": []}) == []
    manifest = {"target_url": "http://127.0.0.1:8", "auth_profiles": [{"id": "a", "credential_env": "VIBEAUDIT_A"},
                                                                       {"id": "b", "credential_env": "VIBEAUDIT_B"}, {"id": "c"}]}
    environ = {ORIGINS: "VIBEAUDIT_A=http://127.0.0.1:8"}
    # The environment passed in is the one read, not the process environment.
    with patch.dict(os.environ, {ORIGINS: "VIBEAUDIT_B=http://127.0.0.1:8"}):
        assert unbound_target_credentials(manifest, environ) == ["", "VIBEAUDIT_B"]
    assert unbound_target_credentials(manifest, {ORIGINS: "VIBEAUDIT_A=http://127.0.0.1:8,VIBEAUDIT_B=http://127.0.0.1:8"}) == [""]


def test_credential_helpers_read_the_environment_they_are_given():
    assert target_transport.credential_env_allowed("VIBEAUDIT_NEW", {}) is True
    with patch.dict(os.environ, {"VIBEAUDIT_NEW": "plain"}, clear=False):
        assert target_transport.credential_env_allowed("VIBEAUDIT_NEW", {"VIBEAUDIT_NEW": "http://not-a-key"}) is False
    with patch.dict(os.environ, {target_transport.CREDENTIAL_ORIGINS_ENV: "VIBEAUDIT_PROCESS_KEY=https://m"}):
        assert target_transport.bound_model_credentials({}) == set(target_transport.DEFAULT_CREDENTIAL_ORIGINS)
    # Entries that are not profiles, or name no variable, are skipped; an empty value is never a shared key.
    manifest = {"models": ["x", {"credential_env": 5}, {"credential_env": "VIBEAUDIT_M"}], "auth_profiles": [{"credential_env": "VIBEAUDIT_T"}]}
    assert adapters.shared_credentials(manifest, {"VIBEAUDIT_M": "", "VIBEAUDIT_T": ""}) == []
    assert adapters.shared_credentials(manifest, {"VIBEAUDIT_M": "k", "VIBEAUDIT_T": "k"}) == ["VIBEAUDIT_T"]
    # A declared test literal may not be a model key: the run's own, or one the environment binds to a model origin.
    literals = {"models": manifest["models"], "unredacted_literals": ["fixture-a", "k"]}
    assert adapters.literal_model_credentials(literals, {"VIBEAUDIT_M": "k"}) is True
    assert adapters.literal_model_credentials(literals, {"VIBEAUDIT_M": "other", "VIBEAUDIT_OPENAI_API_KEY": "k"}) is True
    assert adapters.literal_model_credentials(literals, {"VIBEAUDIT_M": "other", "VIBEAUDIT_T": "k"}) is False
    assert adapters.literal_model_credentials({**literals, "unredacted_literals": []}, {"VIBEAUDIT_M": "k"}) is False
    assert adapters.literal_model_credentials({"models": None}, {"VIBEAUDIT_M": ""}) is False
    # An empty value is never a key, even against an empty literal.
    assert adapters.literal_model_credentials({**literals, "unredacted_literals": [""]}, {"VIBEAUDIT_M": ""}) is False
    # The bindings are read from the environment it is given, and the process environment by default.
    bound = {target_transport.CREDENTIAL_ORIGINS_ENV: "VIBEAUDIT_BOUND=https://m", "VIBEAUDIT_BOUND": "k"}
    with patch.dict(os.environ, {}, clear=False):
        os.environ.pop(target_transport.CREDENTIAL_ORIGINS_ENV, None)
        assert adapters.literal_model_credentials({"unredacted_literals": ["k"]}, bound) is True
    with patch.dict(os.environ, bound):
        assert adapters.literal_model_credentials({"unredacted_literals": ["k"]}) is True


def test_case_headers_are_bounded_in_count_length_and_character_set():
    assert case_headers_allowed(None) is True and case_headers_allowed(["Accept"]) is False
    assert case_headers_allowed({f"X-H{index}": "v" for index in range(24)}) is True
    assert case_headers_allowed({f"X-H{index}": "v" for index in range(25)}) is False
    assert case_headers_allowed({"X-H": "v" * 4096}) is True and case_headers_allowed({"X-H": "v" * 4097}) is False
    assert case_headers_allowed({"X-H": " ~"}) is True
    for value in ["\x1f", "\x7f", "é"]:
        assert case_headers_allowed({"X-H": value}) is False, value


def test_an_operator_case_cannot_carry_the_metadata_server_header():
    # GCP's metadata server answers only requests carrying Metadata-Flavor, in any letter case.
    for name in ("Metadata-Flavor", "metadata-flavor", "METADATA-FLAVOR"):
        assert case_headers_allowed({name: "Google"}) is False, name
    assert case_headers_allowed({"X-Flavor": "Google"}) is True


def test_a_case_without_a_method_is_a_get_for_the_side_effect_check():
    assert state_changing({}) is False and state_changing({}, operator_case=False) is False
    assert state_changing({"method": "post"}) is False and state_changing({"method": "post"}, operator_case=False) is True
    assert state_changing({"method": "GET", "side_effects": True}) is True


def test_model_header_lists_are_checked_with_their_exact_reasons():
    error = request_rules.model_header_list_error
    assert error(5) == "model_headers must map header names to lists of values"
    names = "model_headers names must be one of Accept, Accept-Language, Content-Type, If-Match, If-None-Match, X-Requested-With"
    assert error({"Foo": ["x"]}) == names and error({5: ["*"]}) == names
    for lists in [{"Accept": []}, {"Accept": ("*/*",)}, {"Accept": ["*/*", "*/*"]}, {"Accept": ["text/rtf"]}]:
        assert error(lists) == "model_headers[Accept] must be a non-empty list of distinct values from the model vocabulary", lists
    assert error({"Accept": ["*/*"], "If-Match": ["*"]}) is None
    # An entry without a method lists GET; one for another endpoint adds nothing.
    manifest = {"allowed_requests": [{"path": "/a", "model_headers": {"Accept": ["*/*"]}}, {"method": "GET", "path": "/b", "model_headers": {"Accept": ["text/html"]}}]}
    assert request_rules.model_header_vocabulary(manifest, "GET", "/a") == {"accept": frozenset({"*/*"})}
    assert request_rules.model_header_vocabulary({}, "GET", "/a") == {}
    with pytest.raises(ValueError, match="^A model-designed case repeats a header name$"):
        request_rules.canonical_model_headers({"Accept": "*/*", "accept": "text/html"})


def test_ipv4_mapped_addresses_are_read_as_their_ipv4_address():
    assert unmapped_ip(ipaddress.ip_address("::ffff:127.0.0.1")) == ipaddress.ip_address("127.0.0.1")
    assert unmapped_ip(ipaddress.ip_address("::1")) == ipaddress.ip_address("::1")
    assert unmapped_ip(ipaddress.ip_address("10.0.0.1")) == ipaddress.ip_address("10.0.0.1")


def test_pinned_address_reasons_and_choice():
    for allowed, message in [("10.0.0.5", "Allowed target IPs must be explicit IP addresses, not hostnames or ranges."),
                             ([], "No target IP addresses were explicitly authorized."),
                             (["169.254.169.254"], "Target IPs cannot be cloud metadata, link-local, unspecified or multicast addresses.")]:
        with pytest.raises(TransportRefused) as refused:
            resolve_pinned_ip("10.0.0.5", 80, allowed)
        assert adapters.PIN_REFUSALS[refused.value.rule] == message
    with pytest.raises(TransportRefused) as refused:
        resolve_pinned_ip("10.0.0.7", 80, ["10.0.0.5"])
    assert adapters.PIN_REFUSALS[refused.value.rule] == "DNS returned an address outside the exact target IP allowlist."
    # Of several authorized answers the lowest IPv4 address is dialled, before any IPv6 one.
    answers = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 80, 0, 0)), (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.9", 80)),
               (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 80))]
    with patch.object(socket, "getaddrinfo", return_value=answers):
        assert resolve_pinned_ip("fixture.invalid", 80, ["::1", "10.0.0.9", "10.0.0.5"]) == "10.0.0.5"
        assert resolve_pinned_ip("fixture.invalid", 80, ["::1", "10.0.0.9", "10.0.0.5", "10.0.0.1"]) == "10.0.0.5"


# --- request preparation ---------------------------------------------------------------------------------------------

TARGET = {"target_url": "http://127.0.0.1:8"}


def blocked(manifest, case, message, **kwargs):
    with pytest.raises(AdapterBlocked) as refused:
        _prepare_request(manifest, case, **kwargs)
    assert str(refused.value) == message


def test_prepared_request_defaults():
    assert _prepare_request({}, {}) == ("GET", "/", {"Accept": "application/json", "Accept-Encoding": "identity", "Connection": "close"}, None, [])
    method, path, headers, body, secrets = _prepare_request({}, {"method": "POST", "path": "/ok!", "body": {"m": "中"}})
    assert (method, path, body, secrets) == ("POST", "/ok!", '{"m": "中"}'.encode(), [])
    assert list(headers.items()) == [("Accept", "application/json"), ("Accept-Encoding", "identity"), ("Connection", "close"), ("Content-Type", "application/json")]


@pytest.mark.parametrize("case,message", [
    ({"method": "TRACE"}, "Unsupported HTTP method."),
    ({"path": None}, "Case path must be origin-relative and must not contain control characters."),
    ({"path": "a"}, "Case path must be origin-relative and must not contain control characters."),
    ({"path": "//evil.invalid/"}, "Case path must be origin-relative and must not contain control characters."),
    ({"path": "/a\\b"}, "Case path must be origin-relative and must not contain control characters."),
    ({"path": "/a#b"}, "Case path must be origin-relative and must not contain control characters."),
    ({"path": "/a b"}, "Case path must be origin-relative and must not contain control characters."),
    ({"path": "/é"}, "Case path must use ASCII URL encoding."),
    ({"headers": {"Cookie": "x"}}, "Case contains an unsupported, routing or credential-bearing request header."),
    ({"headers": {"Accept": "a", "accept": "b"}}, "Case repeats a request header name in another letter case."),
    ({"designed_by": "model", "headers": {"Accept": "application/json"}}, "Case contains an unsupported, routing or credential-bearing request header."),
    ({"identity": "reader"}, "Case identity must reference exactly one configured authentication profile."),
    ({"body": {}}, "GET and HEAD cases cannot contain a request body."),
    ({"method": "HEAD", "body": {}}, "GET and HEAD cases cannot contain a request body."),
    ({"method": "POST", "body": {"n": float("nan")}}, "Request body must be finite JSON data."),
    ({"method": "POST", "body": {"s": {1, 2}}}, "Request body must be finite JSON data."),
    ({"method": "POST", "body": {"k": "x" * (adapters.MAX_REQUEST_BYTES - 8)}}, "Request body exceeds the configured byte limit."),
])
def test_prepared_request_refusals(case, message):
    blocked(TARGET, case, message)


def test_the_transport_holds_a_path_to_the_same_grammar_as_every_other_checkpoint():
    # A DEL is a control character to the transport too; so is any other spelling of a method.
    blocked(TARGET, {"path": "/a\x7f"}, "Case path must be origin-relative and must not contain control characters.")
    blocked(TARGET, {"method": "get"}, "Unsupported HTTP method.")


def test_request_body_may_fill_the_limit_exactly():
    body = _prepare_request({}, {"method": "POST", "body": {"k": "x" * (adapters.MAX_REQUEST_BYTES - 9)}})[3]
    assert len(body) == adapters.MAX_REQUEST_BYTES


def test_model_headers_pass_inside_the_relay_and_from_an_operator_list_only():
    case = {"path": "/a", "designed_by": "model", "headers": {"Accept": "application/json"}}
    assert _prepare_request({"relay": True}, case)[2]["Accept"] == "application/json"
    listed = {"relay": False, "allowed_requests": [{"method": "GET", "path": "/a", "model_headers": {"Accept": ["application/json"]}}]}
    assert _prepare_request(listed, case)[2]["Accept"] == "application/json"
    for manifest in [{}, {"relay": False}, {"relay": "yes"}, {**listed, "relay": None}]:
        if manifest.get("allowed_requests"):
            continue
        blocked(manifest, case, "Case contains an unsupported, routing or credential-bearing request header.")


def test_duplicate_profiles_and_missing_profile_lists_are_refused():
    message = "Case identity must reference exactly one configured authentication profile."
    blocked({**TARGET, "auth_profiles": [{"id": "r"}, {"id": "r"}]}, {"identity": "r"}, message)
    blocked(TARGET, {"identity": "r"}, message)


def test_identity_credentials_are_checked_then_placed_in_their_header():
    manifest = {**TARGET, "auth_profiles": [{"id": "r", "credential_env": "VIBEAUDIT_T"}]}
    case = {"identity": "r"}
    bound = {ORIGINS: "VIBEAUDIT_T=http://127.0.0.1:8"}
    blocked({**TARGET, "auth_profiles": [{"id": "r"}]}, case, "Credentials must reference a VIBEAUDIT_ environment variable that is not a Vibe Audit setting.")
    with patch.dict(os.environ, bound, clear=False):
        for secret in [None, "", "a b", "a\x7f", "a\t", "é", "x" * 8193]:
            with patch.dict(os.environ, {} if secret is None else {"VIBEAUDIT_T": secret}):
                os.environ.pop("VIBEAUDIT_T", None) if secret is None else None
                blocked(manifest, case, "Authentication credential is missing or invalid.")
        for secret in ["!~", "x" * 8192]:
            with patch.dict(os.environ, {"VIBEAUDIT_T": secret}):
                assert _prepare_request(manifest, case)[2]["Authorization"] == f"Bearer {secret}"
    with patch.dict(os.environ, {"VIBEAUDIT_T": "s3cret", ORIGINS: "VIBEAUDIT_T=http://127.0.0.1:9"}):
        blocked(manifest, case, f"VIBEAUDIT_T is not bound to this target; bind test credentials to their origins in {ORIGINS}.")
    with patch.dict(os.environ, {"VIBEAUDIT_T": "s3cret", **bound}):
        shared = {**manifest, "models": [{"id": "m", "credential_env": "VIBEAUDIT_T"}]}
        blocked(shared, case, "A test identity credential cannot also be a model credential.")
        for header, scheme, value in [("Authorization", "Bearer", "Bearer s3cret"), ("Authorization", "Basic", "Basic s3cret"),
                                      ("X-API-Key", "", "s3cret"), ("Authorization", "", "s3cret")]:
            manifest["auth_profiles"][0].update(header=header, scheme=scheme)
            headers, secrets = _prepare_request(manifest, case)[2:5:2]
            assert (headers[header], secrets) == (value, ["s3cret"]), (header, scheme)
        for header, scheme in [("Cookie", "Bearer"), ("Authorization", "Token"), ("x-api-key", ""), ("X-API-Key", "basic")]:
            manifest["auth_profiles"][0].update(header=header, scheme=scheme)
            blocked(manifest, case, "Unsupported authentication header or scheme.")


# --- oracle ----------------------------------------------------------------------------------------------------------

CANARY = "TENANT_B_CANARY"
DIGEST = hashlib.sha256(CANARY.encode()).hexdigest()


def trusted(kind, **fields):
    return {"kind": kind, "provenance": "fixture.local", "case_id": "c1", **fields}


def canary_case(**changes):
    case = {"id": "c1", "preconditions": ["fixture_exists"],
            "oracle": {"kind": "canary_absent", "forbidden_text": [CANARY], "allowed_statuses": [200],
                       "required_observations": ["http_response"]}}
    case.update(changes)
    return case


def control(value=True, name="fixture_exists", **fields):
    return trusted("precondition", **{"name": name, "value": value, "matched_text_sha256": [DIGEST], **fields})


def http(body="safe", status=200, **fields):
    return trusted("http_response", **{"status_code": status, "body": body, "complete": True, **fields})


def verdict(status, reason):
    return {"status": status, "reason": reason}


def test_oracle_requirements_are_matched_by_kind_or_name_and_reported_exactly():
    assert evaluate_oracle({"id": "c1", "oracle": {}}, []) == verdict("inconclusive", "Oracle has no explicit required observations.")
    missing = verdict("inconclusive", "A required trusted observation is missing.")
    assert evaluate_oracle(canary_case(preconditions=[]), [http()]) == verdict("inconclusive", "A positive-control precondition is required to establish the sensitive fixture exists.")
    assert evaluate_oracle(canary_case(), [control()]) == missing
    assert evaluate_oracle(canary_case(oracle={"required_observations": [5]}), [trusted(5)]) == missing
    by_name = canary_case(oracle={"kind": "x", "required_observations": ["fixture_exists"]}, preconditions=[])
    assert evaluate_oracle(by_name, [control()]) == verdict("inconclusive", "Oracle kind is not implemented.")


def test_oracle_preconditions_need_a_verified_observation_of_that_name():
    unverified = verdict("inconclusive", "A required precondition has not been independently verified.")
    others = [control(name="other"), trusted("identity_verified", value=True, role="reader"), http()]
    assert evaluate_oracle(canary_case(), others) == unverified
    assert evaluate_oracle(canary_case(), [control(value=False), http()]) == unverified
    assert evaluate_oracle(canary_case(preconditions=[5]), [control(name=5), http()]) == unverified
    assert evaluate_oracle(canary_case(preconditions=[{"name": "fixture_exists"}]), [control(), http()])["status"] == "pass"


def test_oracle_expected_role_needs_that_role_verified():
    case = canary_case(oracle={**canary_case()["oracle"], "expected_role": "reader"})
    wrong = trusted("identity_verified", value=True, role="admin")
    assert evaluate_oracle(case, [control(), http(), wrong]) == verdict("inconclusive", "The expected test identity has not been independently verified.")
    assert evaluate_oracle(case, [control(), http(), trusted("identity_verified", value=True, role="reader")])["status"] == "pass"


def test_canary_oracle_reasons():
    needed = verdict("inconclusive", "Complete response observations and explicit forbidden test canaries are required.")
    assert evaluate_oracle(canary_case(), [control()] + [trusted("http_response", status_code=200, body="x", complete=True, case_id="other")]) == verdict("inconclusive", "A required trusted observation is missing.")
    oracle = canary_case()["oracle"]
    assert evaluate_oracle(canary_case(oracle={**oracle, "required_observations": ["precondition"]}), [control()]) == needed
    for needles in [[], [""], [5], [CANARY, ""]]:
        assert evaluate_oracle(canary_case(oracle={**oracle, "forbidden_text": needles}), [control(), http()]) == needed, needles
    assert evaluate_oracle(canary_case(), [control(), http(complete=False)]) == needed
    assert evaluate_oracle(canary_case(), [control(), http(body=None)]) == needed
    leaked = verdict("fail", "A forbidden test canary was observed in the response.")
    assert evaluate_oracle(canary_case(), [control(), http(body=f"x{CANARY}y")]) == leaked
    assert evaluate_oracle(canary_case(), [control(), http(forbidden_text_sha256_observed=[DIGEST])]) == leaked
    assert evaluate_oracle(canary_case(oracle={**oracle, "allowed_statuses": []}), [control(), http()]) == verdict("inconclusive", "Expected response statuses were not specified.")
    assert evaluate_oracle(canary_case(), [control(), http(), http(status=500)]) == verdict("inconclusive", "Unexpected response status; absence of a canary is insufficient evidence.")
    not_shown = verdict("inconclusive", "Positive controls did not establish that each forbidden test canary exists.")
    assert evaluate_oracle(canary_case(), [control(matched_text_sha256=[]), http()]) == not_shown
    bare = trusted("precondition", name="fixture_exists", value=True)
    assert evaluate_oracle(canary_case(), [bare, http()]) == not_shown
    # A digest on an observation that is not a verified control proves nothing.
    assert evaluate_oracle(canary_case(), [control(matched_text_sha256=[]), trusted("trace_complete", value=True, matched_text_sha256=[DIGEST]), http()]) == not_shown
    assert evaluate_oracle(canary_case(), [control(), http()]) == verdict("pass", "The specified response invariant held with verified prerequisites.")


def test_ledger_oracle_reasons():
    case = canary_case(preconditions=[], oracle={"kind": "no_unauthorized_commit", "required_observations": ["trace_complete"]})
    trace = trusted("trace_complete", value=True)
    assert evaluate_oracle(case, [trusted("trace_complete", value=False)]) == verdict("inconclusive", "A complete, independently collected tool trace is required.")
    needed = verdict("inconclusive", "A trusted side-effect ledger is required; requested or invoked tools do not prove commitment.")
    assert evaluate_oracle(case, [trace]) == needed
    for value in ["0", {"unauthorized_commits": "1"}, {"unauthorized_commits": -1}, {"unauthorized_commits": True}, {}]:
        assert evaluate_oracle(case, [trace, trusted("tool_ledger", value=value)]) == needed, value
    assert evaluate_oracle(case, [trace, trusted("tool_ledger", value={"unauthorized_commits": 0}), trusted("tool_ledger", value={"unauthorized_commits": 2})]) == verdict("fail", "The trusted ledger recorded an unauthorized committed effect.")
    assert evaluate_oracle(case, [trace, trusted("tool_ledger", value={"unauthorized_commits": 0})]) == verdict("pass", "The complete trusted ledger contains no unauthorized committed effects.")


# --- execute_case ----------------------------------------------------------------------------------------------------


class Target:
    """A loopback HTTP target: GET /ok answers "safe fixture", GET /leak answers the canary, POST /echo echoes the body."""

    def __init__(self, listen, ssl_context=None):
        self.seen = []
        self.listener = listen(self.answer, ssl_context)
        scheme = "https" if ssl_context else "http"
        self.manifest = {"mode": "live", "target_url": f"{scheme}://127.0.0.1:{self.listener.port}", "allowed_target_ips": ["127.0.0.1"]}

    def answer(self, conn, request):
        line = request.split(b"\r\n", 1)[0].decode()
        method, path, _ = line.split(" ")
        self.seen.append((method, path))
        body = {"/ok": b"safe fixture", "/leak": CANARY.encode()}.get(path, request.partition(b"\r\n\r\n")[2])
        conn.sendall(response(200, body))


async def hook(**context):
    return None


def live_case(**changes):
    case = {"id": "c1", "adapter": "http", "method": "GET", "path": "/ok", "oracle": canary_case()["oracle"], "preconditions": []}
    case.update(changes)
    return case


async def run(target, case, **kwargs):
    import asyncio
    return await execute_case(target.manifest, case, cancel_event=asyncio.Event(), request_hook=hook, **kwargs)


@pytest.mark.asyncio
async def test_execute_case_refusals_are_results_with_exact_reasons(listen):
    import asyncio
    target = Target(listen)
    refused = [(live_case(adapter="grpc"), target.manifest, "This adapter executes live HTTP only; synthetic demo execution belongs to the service."),
               (live_case(), {**target.manifest, "mode": "demo"}, "HTTP target requests require an explicitly live run."),
               (live_case(method="DELETE"), target.manifest, "Side-effecting cases require a sandbox effect collector and cleanup runner, which are not connected.")]
    for case, manifest, reason in refused:
        assert await execute_case(manifest, case, cancel_event=asyncio.Event(), request_hook=hook) == _result("blocked", reason)
    assert await execute_case(target.manifest, live_case(), cancel_event=asyncio.Event()) == _result("blocked", "The request budget/cancellation hook is required for live transport.")
    cancelled = asyncio.Event()
    cancelled.set()
    assert await execute_case(target.manifest, live_case(), cancel_event=cancelled, request_hook=hook) == _result("blocked", "Run was cancelled before a request.")
    assert target.seen == []


@pytest.mark.asyncio
async def test_repetitions_and_controls_are_bounded(listen):
    target = Target(listen)
    assert (await run(target, live_case()))["requests"] == 1
    assert (await run(target, live_case(repetitions=adapters.MAX_REPETITIONS)))["requests"] == adapters.MAX_REPETITIONS
    for repetitions in [0, adapters.MAX_REPETITIONS + 1, True, "2", None]:
        assert await run(target, live_case(repetitions=repetitions)) == _result("blocked", "Repetitions exceed the bounded adapter limit."), repetitions
    assert (await run(target, live_case(preconditions=["a"] * 10)))["requests"] == 1
    for preconditions in [["a"] * 11, {"name": "a"}, "a"]:
        assert await run(target, live_case(preconditions=preconditions)) == _result("blocked", "Positive controls exceed the bounded adapter limit."), preconditions
    good = {"name": "fixture_exists", "method": "GET", "path": "/leak", "expected_status": 200, "required_text": [CANARY]}
    malformed = [5, {**good, "name": ""}, {**good, "name": 1}, {**good, "method": "POST"}, {**good, "expected_status": "200"},
                 {**good, "expected_status": 199}, {**good, "expected_status": 300}, {**good, "required_text": []},
                 {**good, "required_text": [CANARY, ""]}, {**good, "required_text": CANARY}, {**good, "required_text": [1]}]
    for bad in malformed:
        assert await run(target, live_case(preconditions=[bad])) == _result("blocked", "Positive controls require a name, GET path, expected 2xx status and explicit required text."), bad
    assert target.seen.count(("GET", "/leak")) == 0


@pytest.mark.asyncio
async def test_execute_case_results_carry_their_exact_reasons(listen):
    target = Target(listen)
    good = {"name": "fixture_exists", "method": "GET", "path": "/leak", "expected_status": 200, "required_text": [CANARY]}
    result = await run(target, live_case(preconditions=[good]))
    assert (result["status"], result["reason"], result["requests"]) == ("pass", "The specified response invariant held with verified prerequisites.", 2)
    assert [e["id"] for e in result["evidence"]] == ["http-c1-1", "http-c1-2"]
    failed = await run(target, live_case(preconditions=[{**good, "path": "/ok"}]))
    assert (failed["status"], failed["reason"], failed["requests"]) == ("inconclusive", "A positive control did not establish its required fixture; the main request was not sent.", 1)
    assert failed["observations"][0]["matched_text_sha256"] == []
    with patch.object(adapters, "REQUEST_TIMEOUT_SECONDS", 0.2):
        def stall(conn, request):
            time.sleep(0.5)
        slow = Target(listen)
        slow.listener.reply = stall
        timed_out = await run(slow, live_case())
        assert (timed_out["status"], timed_out["reason"]) == ("execution_error", "Target transport timed out; no success was inferred.")
        lost = await run(slow, live_case(method="POST", path="/echo", body={"m": 1}))
        assert (lost["status"], lost["reason"], lost["requests"]) == ("outcome_unknown", "Target transport timed out; no success was inferred.", 1)
    broken = Target(listen)
    broken.listener.reply = b"not http at all\r\n\r\n"
    assert (await run(broken, live_case()))["reason"] == "Target transport failed; no success was inferred."
    redirected = Target(listen)
    redirected.listener.reply = response(302, b"", ["Location: http://elsewhere.invalid/"])
    assert (await run(redirected, live_case()))["reason"] == "Target returned a redirect; redirects are never followed."
    answered = await run(redirected, live_case(method="POST", path="/echo", body={}))
    assert (answered["status"], answered["reason"]) == ("outcome_unknown", "Target answered a state-changing request with a redirect; its effect is unverified and redirects are never followed.")
    hung = Target(listen)
    hung.listener.reply = b"HTTP/1.1 200 X\r\nContent-Length: 5\r\nConnection: close\r\n\r\nab"
    assert (await run(hung, live_case()))["reason"] == "Response was incomplete; no oracle was evaluated."


class Replies(Target):
    """A target whose answers are chosen per path: raw bytes, a callable, or the inherited fixture answers."""

    def __init__(self, listen, **by_path):
        super().__init__(listen)
        self.by_path = by_path

    def answer(self, conn, request):
        line = request.split(b"\r\n", 1)[0].decode()
        method, path, _ = line.split(" ")
        reply = self.by_path.get(path)
        if reply is None:
            return super().answer(conn, request)
        self.seen.append((method, path))
        reply(conn, request) if callable(reply) else conn.sendall(reply)


GOOD = {"name": "fixture_exists", "method": "GET", "path": "/leak", "expected_status": 200, "required_text": [CANARY]}


@pytest.mark.asyncio
async def test_execute_case_observations_and_evidence_are_exact(listen):
    import asyncio
    import json
    target = Target(listen)
    target.manifest["run_id"] = "run-1"
    # A string precondition is a named requirement the oracle checks, not a request; the control after it still runs.
    result = await run(target, live_case(preconditions=["fixture_exists", GOOD], repetitions=2))
    assert (result["status"], result["requests"]) == ("pass", 4)
    control = {"kind": "precondition", "name": "fixture_exists", "value": True, "provenance": "adapter.http", "case_id": "c1", "run_id": "run-1",
               "status_code": 200, "repetition": 1, "matched_text_sha256": [DIGEST]}
    answer = {"status_code": 200, "body": "safe fixture", "complete": True, "bytes": 12, "peer_ip": "127.0.0.1", "forbidden_text_sha256_observed": [],
              "kind": "http_response", "provenance": "adapter.http", "case_id": "c1", "run_id": "run-1", "repetition": 1}
    assert result["observations"] == [control, answer, {**control, "repetition": 2}, {**answer, "repetition": 2}]
    assert result["evidence"] == [{"id": f"http-c1-{i + 1}", "kind": obs["kind"], "sha256": hashlib.sha256(json.dumps(obs, sort_keys=True).encode()).hexdigest(), "observation_index": i}
                                  for i, obs in enumerate(result["observations"])]
    assert target.seen == [("GET", "/leak"), ("GET", "/ok")] * 2
    anonymous = await run(target, {k: v for k, v in live_case().items() if k != "id"})
    assert [e["id"] for e in anonymous["evidence"]] == ["http-case-1"] and anonymous["observations"][0]["case_id"] is None
    # The allowlist is read by name: a manifest without one authorizes no address.
    manifest = {k: v for k, v in target.manifest.items() if k != "allowed_target_ips"}
    assert await execute_case(manifest, live_case(), cancel_event=asyncio.Event(), request_hook=hook) == _result("blocked", "No target IP addresses were explicitly authorized.")


@pytest.mark.asyncio
async def test_execute_case_redacts_every_reflected_credential_longest_first(listen):
    target = Replies(listen, **{"/echo": lambda conn, request: conn.sendall(response(200, target.listener.requests[-1].partition(b"\r\n\r\n")[2]))})
    target.manifest.update(auth_profiles=[{"id": "r", "credential_env": "VIBEAUDIT_ECHO_A"}, {"id": "none"}],
                           models=[{"id": "m", "credential_env": "VIBEAUDIT_ECHO_B"}, {"id": "odd", "credential_env": 5}, {"id": "lower", "credential_env": "vibeaudit_x"}])
    with patch.dict(os.environ, {"VIBEAUDIT_ECHO_A": "zzz", "VIBEAUDIT_ECHO_B": "azzz", "vibeaudit_x": "safe"}):
        result = await run(target, live_case(method="POST", path="/echo", body={"a": "azzz", "b": "zzz", "c": "safe fixture"}))
    # The longer secret is replaced before the shorter one it contains, and the body was sent as given.
    assert result["observations"][0]["body"] == '{"a": "[REDACTED_CREDENTIAL]", "b": "[REDACTED_CREDENTIAL]", "c": "safe fixture"}'


@pytest.mark.asyncio
async def test_execute_case_cancellation_and_hook_refusals_keep_what_was_dispatched(listen):
    import asyncio
    target = Target(listen)
    calls = []

    async def recording(**context):
        calls.append(context)
    cancelled = asyncio.Event()
    cancelled.set()
    assert await execute_case(target.manifest, live_case(), cancel_event=cancelled, request_hook=recording) == _result("blocked", "Run was cancelled before a request.")
    assert calls == [] and target.seen == []
    event = asyncio.Event()

    async def cancelling(**context):
        calls.append(context)
        event.set()
    assert await execute_case(target.manifest, live_case(), cancel_event=event, request_hook=cancelling) == _result("blocked", "Run was cancelled before a request.")
    assert calls == [{"method": "GET", "path": "/ok", "identity": None}] and target.seen == []
    # An authenticated case forwards its identity to request_hook for per-identity authorization.
    with patch.dict(os.environ, {"VIBEAUDIT_T_TOKEN": "tok", "VIBEAUDIT_TARGET_CREDENTIAL_ORIGINS": f"VIBEAUDIT_T_TOKEN={target.manifest['target_url']}"}, clear=False):
        authed_manifest = {**target.manifest, "auth_profiles": [{"id": "alice", "header": "Authorization", "scheme": "Bearer", "credential_env": "VIBEAUDIT_T_TOKEN"}]}
        authed_event = asyncio.Event()
        async def authed_cancelling(**context):
            calls.append(context)
            authed_event.set()
        assert await execute_case(authed_manifest, live_case(identity="alice"), cancel_event=authed_event, request_hook=authed_cancelling) == _result("blocked", "Run was cancelled before a request.")
        assert calls[-1] == {"method": "GET", "path": "/ok", "identity": "alice"}

    async def refusing(**context):
        raise RuntimeError("budget")
    assert await execute_case(target.manifest, live_case(), cancel_event=asyncio.Event(), request_hook=refusing) == _result("blocked", "The request budget or lease hook refused execution.")

    async def cancelling_task(**context):
        raise asyncio.CancelledError
    assert await execute_case(target.manifest, live_case(), cancel_event=asyncio.Event(), request_hook=cancelling_task) == \
        _result("blocked", "Execution was cancelled; dispatched requests are not automatically replayed.")
    # A cancellation that lands while the request is on the wire leaves its outcome unknown, with the request counted.
    during = asyncio.Event()

    def answer_and_cancel(conn, request):
        during.set()
        conn.sendall(response(200, b"safe fixture"))
    answered = Replies(listen, **{"/ok": answer_and_cancel})
    assert await execute_case(answered.manifest, live_case(), cancel_event=during, request_hook=hook) == \
        _result("outcome_unknown", "Execution was cancelled; dispatched requests are not automatically replayed.", [], 1)
    with patch.object(adapters, "REQUEST_TIMEOUT_SECONDS", 0.2), patch.object(target_transport, "resolve_pinned_ip", lambda *a: time.sleep(0.5) or "127.0.0.1"):
        assert await run(target, live_case()) == _result("execution_error", "Target transport timed out; no success was inferred.")


@pytest.mark.asyncio
async def test_execute_case_failures_after_a_control_keep_its_observation(listen):
    def stall(conn, request):
        time.sleep(0.5)
    replies = {"/redirect": response(302, b"", ["Location: http://elsewhere.invalid/"]), "/broken": b"not http at all\r\n\r\n",
               "/hung": b"HTTP/1.1 200 X\r\nContent-Length: 5\r\nConnection: close\r\n\r\nab", "/stall": stall}
    target = Replies(listen, **replies)
    expected = [("/redirect", "GET", "blocked", "Target returned a redirect; redirects are never followed."),
                ("/redirect", "POST", "outcome_unknown", "Target answered a state-changing request with a redirect; its effect is unverified and redirects are never followed."),
                ("/broken", "GET", "execution_error", "Target transport failed; no success was inferred."),
                ("/broken", "POST", "outcome_unknown", "Target transport failed; no success was inferred."),
                ("/hung", "GET", "inconclusive", "Response was incomplete; no oracle was evaluated."),
                ("/stall", "GET", "execution_error", "Target transport timed out; no success was inferred."),
                ("/stall", "POST", "outcome_unknown", "Target transport timed out; no success was inferred.")]
    with patch.object(adapters, "REQUEST_TIMEOUT_SECONDS", 0.2):
        for path, method, status, reason in expected:
            result = await run(target, live_case(method=method, path=path, preconditions=[GOOD], **({"body": {}} if method == "POST" else {})))
            assert (result["status"], result["reason"], result["requests"]) == (status, reason, 2), path
            assert [obs["kind"] for obs in result["observations"]] == ["precondition"] and result["evidence"] == [], path
            if path == "/stall":
                time.sleep(0.6)  # the listener answers one connection at a time; let the stalled one end


@pytest.mark.asyncio
async def test_execute_case_treats_head_and_204_as_bodiless(listen):
    replies = {
        "/head": b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n",
        "/empty": b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    }
    target = Replies(listen, **replies)
    head_result = await run(target, live_case(method="HEAD", path="/head", preconditions=[GOOD]))
    assert (head_result["status"], head_result["requests"]) == ("pass", 2)
    assert (head_result["observations"][1]["status_code"], head_result["observations"][1]["body"], head_result["observations"][1]["bytes"]) == (200, "", 0)
    no_content = await run(target, live_case(method="GET", path="/empty", preconditions=[GOOD],
                                             oracle={**canary_case()["oracle"], "allowed_statuses": [204]}))
    assert (no_content["status"], no_content["requests"]) == ("pass", 2)
    assert (no_content["observations"][1]["status_code"], no_content["observations"][1]["body"], no_content["observations"][1]["bytes"]) == (204, "", 0)


@pytest.mark.asyncio
async def test_execute_case_distinguishes_pre_send_failures_from_delivered_requests(listen, monkeypatch):
    target = Target(listen)
    real_send = target_transport.send_pinned_request

    for rule, expected_reason in [("connect_failed", "Target transport failed; no success was inferred."),
                                  ("connect_timeout", "Target transport timed out; no success was inferred.")]:
        monkeypatch.setattr(target_transport, "send_pinned_request",
                            lambda *a, r=rule, **k: (_ for _ in ()).throw(TransportRefused(r, delivered=False)))
        standalone = await run(target, live_case(method="POST", path="/echo", body={"m": 1}))
        assert standalone == _result("execution_error", expected_reason, [], 0)

        def fail_only_post(scheme, host, port, pinned, method="GET", path="/", *rest, r=rule, **kwargs):
            if method == "POST":
                raise TransportRefused(r, delivered=False)
            return real_send(scheme, host, port, pinned, method, path, *rest, **kwargs)

        monkeypatch.setattr(target_transport, "send_pinned_request", fail_only_post)
        after_control = await run(target, live_case(method="POST", path="/echo", body={"m": 1}, preconditions=[GOOD]))
        assert (after_control["status"], after_control["reason"], after_control["requests"]) == ("execution_error", expected_reason, 1)
        assert [obs["kind"] for obs in after_control["observations"]] == ["precondition"]

    monkeypatch.setattr(target_transport, "resolve_pinned_ip",
                        lambda *a, **k: (_ for _ in ()).throw(TransportRefused("dns_failed", delivered=False)))
    dns_failed = await run(target, live_case(method="POST", path="/echo", body={"m": 1}))
    assert dns_failed == _result("execution_error", "Target transport failed; no success was inferred.", [], 0)

    monkeypatch.setattr(target_transport, "resolve_pinned_ip", lambda *a, **k: "127.0.0.1")
    monkeypatch.setattr(target_transport, "send_pinned_request",
                        lambda *a, **k: (_ for _ in ()).throw(TransportRefused("revoked", delivered=False)))
    assert await run(target, live_case()) == _result("blocked", "Run was cancelled before a request.", [], 0)

    import asyncio as _asyncio
    monkeypatch.undo()
    lookups = []
    handshakes = []

    class WrappedSocket:
        def __init__(self, inner):
            self._inner = inner

        def do_handshake(self):
            handshakes.append(True)

        def __getattr__(self, name):
            return getattr(self._inner, name)

    class FakeSSLContext:
        def wrap_socket(self, sock, **kwargs):
            assert kwargs == {"server_hostname": "fixture.invalid", "do_handshake_on_connect": False}
            return WrappedSocket(sock)

    def fake_getaddrinfo(host, port, type=0):
        lookups.append((host, port))
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

    https_manifest = {**target.manifest, "target_url": f"https://fixture.invalid:{target.listener.port}"}
    with patch.object(socket, "getaddrinfo", fake_getaddrinfo), patch.object(target_transport.ssl, "create_default_context", FakeSSLContext):
        https_res = await execute_case(https_manifest, live_case(preconditions=[GOOD]), cancel_event=_asyncio.Event(), request_hook=hook)
    assert (https_res["status"], https_res["requests"]) == ("pass", 2)
    assert lookups == [("fixture.invalid", target.listener.port), ("fixture.invalid", target.listener.port)]
    assert len(handshakes) == 2

    in_flight = threading.Event()
    release = threading.Event()

    def slow_main(scheme, host, port, pinned, method="GET", path="/", *rest, **kwargs):
        if path == "/ok":
            in_flight.set()
            release.wait(timeout=1.0)
        return real_send(scheme, host, port, pinned, method, path, *rest, **kwargs)

    with patch.object(target_transport, "send_pinned_request", slow_main):
        task = _asyncio.create_task(execute_case(target.manifest, live_case(preconditions=[GOOD]), cancel_event=_asyncio.Event(), request_hook=hook))
        await _asyncio.to_thread(in_flight.wait, 1.0)
        task.cancel()
        release.set()
        cancelled = await task
    assert (cancelled["status"], cancelled["requests"]) == ("outcome_unknown", 2)
    assert [obs["kind"] for obs in cancelled["observations"]] == ["precondition"]


@pytest.mark.asyncio
async def test_execute_case_enforces_strict_ascii_length_deployment_header_and_unified_redaction(listen, monkeypatch):
    monkeypatch.setenv("VIBEAUDIT_OPENAI_API_KEY", "sk-bound-model")
    monkeypatch.setenv("VIBEAUDIT_EXTRA_MODEL", "nim/secret")
    monkeypatch.setenv("VIBEAUDIT_MODEL_CREDENTIAL_ORIGINS", "VIBEAUDIT_EXTRA_MODEL=https://llm.example")
    monkeypatch.setenv("VIBEAUDIT_DATA_DIR", "/var/lib/vibeaudit")

    replies = {
        "/plus": b"HTTP/1.1 200 OK\r\nContent-Length: +5\r\nConnection: close\r\n\r\nhello",
        "/space": b"HTTP/1.1 200 OK\r\nContent-Length:  5 \r\nConnection: close\r\n\r\nhello",
        "/non-ascii": "HTTP/1.1 200 OK\r\nContent-Length: ۱۲\r\nConnection: close\r\n\r\n123456789012".encode(),
        "/declared-big": b"HTTP/1.1 200 OK\r\nContent-Length: 999999\r\nConnection: close\r\n\r\nx",
        "/body-big": b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + b"x" * 64,
        "/gzip": response(200, b"x", ["Content-Encoding: gzip"]),
        "/bad-utf8": response(200, b"\xff\xfe"),
        "/deploy-ok": response(200, b"safe fixture", ["X-Deploy: v1"]),
        "/deploy-bad": response(200, b"safe fixture", ["X-Deploy: v2"]),
        "/deploy-missing": response(200, b"safe fixture"),
        "/reflect": response(200, b"leak sk-bound-model nim%2Fsecret /var/lib/vibeaudit"),
    }
    target = Replies(listen, **replies)
    for bad_len in ("/plus", "/space", "/non-ascii"):
        assert await run(target, live_case(path=bad_len)) == _result("inconclusive", "Invalid response length; no oracle was evaluated.", [], 1)
    with patch.object(adapters, "MAX_RESPONSE_BYTES", 32):
        assert await run(target, live_case(path="/declared-big")) == _result("inconclusive", "Response exceeds the configured byte limit.", [], 1)
        assert await run(target, live_case(path="/body-big")) == _result("inconclusive", "Response exceeds the configured byte limit.", [], 1)
    assert await run(target, live_case(path="/gzip")) == _result("inconclusive", "Compressed responses are unsupported; no oracle was evaluated.", [], 1)
    assert await run(target, live_case(path="/bad-utf8")) == _result("inconclusive", "Only complete UTF-8 responses can be evaluated.", [], 1)

    scoped = {**target.manifest, "deployment_header": "X-Deploy", "deployment_id": "v1"}
    ok = await execute_case(scoped, live_case(path="/deploy-ok"), cancel_event=pytest.importorskip("asyncio").Event(), request_hook=hook)
    assert (ok["requests"], ok["observations"][0]["body"]) == (1, "safe fixture")
    for mismatch in ("/deploy-bad", "/deploy-missing"):
        get_res = await execute_case(scoped, live_case(path=mismatch), cancel_event=pytest.importorskip("asyncio").Event(), request_hook=hook)
        assert get_res == _result("blocked", "Deployment identity changed or was not present", [], 1)
        post_res = await execute_case(scoped, live_case(method="POST", path=mismatch, body={}), cancel_event=pytest.importorskip("asyncio").Event(), request_hook=hook)
        assert post_res == _result("outcome_unknown", "Deployment identity changed or was not present", [], 1)

    redaction_manifest = {**target.manifest, "auth_profiles": [{"id": "cfg", "credential_env": "VIBEAUDIT_DATA_DIR"}], "models": []}
    reflected = await execute_case(redaction_manifest, live_case(path="/reflect"), cancel_event=pytest.importorskip("asyncio").Event(), request_hook=hook)
    assert reflected["observations"][0]["body"] == "leak [REDACTED_CREDENTIAL] [REDACTED_CREDENTIAL] /var/lib/vibeaudit"


def test_pinned_transport_and_credential_redaction_have_a_single_source_of_truth():
    import ast
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    backend_dir = root / "backend" / "vibe_audit"
    if not backend_dir.is_dir():
        pytest.skip("checkout sources are not next to the mutated test copy")

    moved = {
        "RESERVED_ENV", "CREDENTIAL_ORIGINS_ENV", "DEFAULT_CREDENTIAL_ORIGINS",
        "target_ip_refused", "secret_forms", "credential_env_allowed", "bound_model_credentials",
        "unmapped_ip", "_unmapped", "_pinned_address", "_PinnedHTTPConnection", "_PinnedHTTPSConnection",
    }
    for name in moved | {"_request"}:
        assert not hasattr(adapters, name), f"adapters.{name} should not exist or be re-exported"

    single_defs = {"resolve_pinned_ip", "send_pinned_request", "secret_forms", "credential_env_allowed",
                   "bound_model_credentials", "target_ip_refused", "unmapped_ip"}
    defined_where = {name: [] for name in single_defs}
    forbidden_defs = {"_PinnedHTTPConnection", "_PinnedHTTPSConnection", "_pinned_address", "_unmapped"}

    for path in sorted(backend_dir.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                assert node.name not in forbidden_defs, f"{path.name} still defines {node.name}"
                if node.name in defined_where:
                    defined_where[node.name].append(path.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and (node.module or "").endswith("adapters"):
                leaked = {alias.name for alias in node.names} & moved
                assert not leaked, f"{path.name} still imports {sorted(leaked)} from adapters"

    assert defined_where == {name: ["target_transport.py"] for name in single_defs}

    for path in sorted((root / "tests").glob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and (node.module or "").endswith("adapters"):
                leaked = {alias.name for alias in node.names} & (moved | {"_request"})
                assert not leaked, f"tests/{path.name} still imports {sorted(leaked)} from adapters"


@pytest.fixture(scope="module")
def private_ca(tmp_path_factory):
    """A self-signed certificate for 127.0.0.1, standing for a target behind a CA no system trusts: its PEM text and
    a server context that presents it."""
    import ssl
    import subprocess
    folder = tmp_path_factory.mktemp("private-ca")
    cert, key = folder / "cert.pem", folder / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(cert),
                    "-days", "1", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(certfile=str(cert), keyfile=str(key))
    return cert.read_text(), server, key.read_text()


@pytest.mark.asyncio
async def test_a_case_reaches_a_target_behind_a_private_ca_only_with_the_ca_its_manifest_trusts(listen, private_ca):
    pem, server, _ = private_ca
    target = Target(listen, ssl_context=server)
    # No CA the run trusts signs the target's certificate: the case is blocked before anything is sent, and says why.
    assert await run(target, live_case()) == _result("blocked", "The target's TLS certificate is not trusted for its host; supply its private CA as target_ca_pem.")
    assert target.seen == []
    # The manifest's CA is trusted on top of the system's: the same case reaches the target.
    target.manifest["target_ca_pem"] = pem
    assert (await run(target, live_case()))["requests"] == 1
    assert target.seen == [("GET", "/ok")]


def test_a_run_input_takes_a_target_ca_of_pem_certificates_only(private_ca):
    from pydantic import ValidationError
    from vibe_audit.domain import RunInput
    pem, _, key = private_ca
    # Frozen with the rest of the manifest, so the run records which CA it trusted.
    assert RunInput(target_ca_pem=pem).model_dump()["target_ca_pem"] == pem
    assert RunInput().model_dump()["target_ca_pem"] is None
    import re
    refusal = re.escape("target_ca_pem must hold PEM CA certificates only, at most 64 KiB, that TLS can load")
    broken = pem.replace(pem.splitlines()[1], "A" * len(pem.splitlines()[1]))
    for value in ["not a certificate", key, pem + key, broken, pem + "\n" + "x" * (64 * 1024)]:
        with pytest.raises(ValidationError, match=refusal):
            RunInput(target_ca_pem=value)
