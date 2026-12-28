import asyncio
import hashlib
import json
from types import SimpleNamespace

import httpx
import pytest

from vibe_audit import providers
from vibe_audit.messages import zh
from vibe_audit.snapshot import snapshot_source, redact_text


@pytest.fixture
def profile():
    return {"id": "reviewer-a", "provider": "openai_compatible", "model_id": "test-model", "family": "test", "endpoint": "http://127.0.0.1:11434/v1", "credential_env": "", "max_output_tokens": 256, "temperature": 0}


@pytest.fixture
def policy():
    return {"data_policy": "local_only", "allowed_model_origins": ["http://127.0.0.1:11434"], "max_tokens": 1000, "response_schema": {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"], "additionalProperties": False}}


def response(content='{"ok":true}', *, finish="stop", refusal=None, usage=True):
    return {"model": "test-model", "choices": [{"finish_reason": finish, "message": {"content": content, "refusal": refusal}}], "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15} if usage else None}


async def send(profile, policy):
    """One request through the production port, as ModelAnswers sends it: the port judges sending, cost and finish."""
    messages = [{"role": "system", "content": "Review"}, {"role": "user", "content": "{}"}]
    return await providers.LiteLLMPort().send(profile, messages, schema=policy.get("response_schema", {"type": "object"}),
                                              output_limit=profile.get("max_output_tokens", 3000), timeout=float(policy.get("timeout_seconds", 30)), policy=policy)


@pytest.fixture
def fake_provider(monkeypatch):
    calls = []
    answers = [response()]
    monkeypatch.setattr(providers, "_load_litellm", lambda: SimpleNamespace())
    async def invoke(*args):
        calls.append(args)
        value = answers[min(len(calls) - 1, len(answers) - 1)]
        if isinstance(value, Exception):
            raise value
        return value
    monkeypatch.setattr(providers, "_invoke", invoke)
    return calls, answers


@pytest.mark.asyncio
async def test_generation_uses_explicit_agent_and_metering(profile, policy, fake_provider):
    calls, _ = fake_provider
    result = await send(profile, policy)
    assert json.loads(result.content) == {"ok": True}
    assert result.response_model_id == "test-model"
    assert result.usage["tokens"] == 15
    assert len(calls) == 1
    assert calls[0][1]["id"] == "reviewer-a"
    assert calls[0][7] == 30


@pytest.mark.parametrize("endpoint,allow", [("https://api.example.com/v1", ["https://api.example.com"]), ("http://localhost:11434/v1", ["http://localhost:11434"]), ("http://192.168.1.5/v1", ["http://192.168.1.5"]), ("http://localhost:11434/v1", []), ("http://0.0.0.0:11434/v1", [])])
@pytest.mark.asyncio
async def test_local_only_denies_nonliteral_loopback(profile, policy, fake_provider, endpoint, allow):
    profile["endpoint"] = endpoint
    policy["allowed_model_origins"] = allow
    with pytest.raises(providers.ProviderError, match="literal loopback"):
        await send(profile, policy)
    assert not fake_provider[0]


@pytest.mark.parametrize("endpoint", ["http://user:secret@127.0.0.1:11434/v1", "http://127.0.0.1:11434/v1?key=secret", "http://127.0.0.1:11434/v1#fragment", "http://127.0.0.1:11434\\@evil.test/",
                                      "http://127.0.0.1:0/v1", "http://127.0.0.1:11434/v1\n", "http://127%2e0.0.1:11434/v1"],
                         ids=["userinfo", "query", "fragment", "backslash", "port-zero", "control-character", "percent-escape"])
@pytest.mark.asyncio
async def test_endpoint_ambiguity_rejected(profile, policy, fake_provider, endpoint):
    profile["endpoint"] = endpoint
    with pytest.raises(providers.ProviderError):
        await send(profile, policy)
    assert not fake_provider[0]


@pytest.mark.asyncio
async def test_explicit_origin_and_credential_references(profile, policy, fake_provider, monkeypatch):
    policy["allowed_model_origins"] = ["http://127.0.0.1:9999"]
    with pytest.raises(providers.ProviderError) as err:
        await send(profile, policy)
    assert err.value.code == "origin_denied"
    policy["data_policy"] = "cloud_allowed"
    policy["allowed_model_origins"] = []
    with pytest.raises(providers.ProviderError) as err:
        await send(profile, policy)
    assert err.value.code == "origin_denied"
    policy["data_policy"] = "local_only"
    policy["allowed_model_origins"] = ["http://127.0.0.1:11434"]
    profile["credential_env"] = "OPENAI_API_KEY"
    with pytest.raises(providers.ProviderError) as err:
        await send(profile, policy)
    assert err.value.code == "invalid_credential_reference"
    profile["credential_env"] = "VIBEAUDIT_TEST_KEY"
    monkeypatch.setenv("VIBEAUDIT_TEST_KEY", "synthetic-test-key")
    monkeypatch.setenv("VIBEAUDIT_MODEL_CREDENTIAL_ORIGINS", "VIBEAUDIT_TEST_KEY=http://127.0.0.1:11434")
    await send(profile, policy)
    assert fake_provider[0][0][4] == "synthetic-test-key"


@pytest.mark.asyncio
async def test_model_key_goes_only_to_the_origin_the_operator_bound(profile, policy, fake_provider, monkeypatch):
    # The request body names the endpoint and its allowlist; only the environment binds a key to an origin.
    monkeypatch.setenv("VIBEAUDIT_TEST_KEY", "synthetic-test-key")
    monkeypatch.delenv("VIBEAUDIT_MODEL_CREDENTIAL_ORIGINS", raising=False)
    profile["credential_env"] = "VIBEAUDIT_TEST_KEY"
    for binding in [None, "VIBEAUDIT_TEST_KEY=http://127.0.0.1:11435", "VIBEAUDIT_OTHER_KEY=http://127.0.0.1:11434"]:
        if binding:
            monkeypatch.setenv("VIBEAUDIT_MODEL_CREDENTIAL_ORIGINS", binding)
        with pytest.raises(providers.ProviderError) as err:
            await send(profile, policy)
        assert err.value.code == "credential_origin_denied" and "synthetic-test-key" not in str(err.value)
        assert err.value.usage["model_calls"] == 0
    assert fake_provider[0] == []
    monkeypatch.setenv("VIBEAUDIT_MODEL_CREDENTIAL_ORIGINS", "VIBEAUDIT_OTHER_KEY=https://api.example.com, VIBEAUDIT_TEST_KEY=http://127.0.0.1:11434/")
    await send(profile, policy)
    assert fake_provider[0][0][4] == "synthetic-test-key"
    # A key-less local endpoint needs no binding.
    profile["credential_env"] = ""
    monkeypatch.delenv("VIBEAUDIT_MODEL_CREDENTIAL_ORIGINS")
    await send(profile, policy)
    assert len(fake_provider[0]) == 2


def test_credential_origin_bindings_and_defaults(monkeypatch):
    monkeypatch.delenv("VIBEAUDIT_MODEL_CREDENTIAL_ORIGINS", raising=False)
    assert providers.credential_origins() == {"VIBEAUDIT_OPENAI_API_KEY": {"https://api.openai.com"},
                                              "VIBEAUDIT_ANTHROPIC_API_KEY": {"https://api.anthropic.com"}}
    # The operator can rebind a pre-filled name, e.g. to a gateway, and list several origins for one key.
    bound = providers.credential_origins({"VIBEAUDIT_MODEL_CREDENTIAL_ORIGINS":
        "VIBEAUDIT_OPENAI_API_KEY=https://gateway.example:8443,VIBEAUDIT_LOCAL_KEY=http://[::1]:8001,VIBEAUDIT_LOCAL_KEY=http://127.0.0.1:8001"})
    assert bound["VIBEAUDIT_OPENAI_API_KEY"] == {"https://gateway.example:8443"}
    assert bound["VIBEAUDIT_LOCAL_KEY"] == {"http://[::1]:8001", "http://127.0.0.1:8001"}
    # An origin is read the way targets are read: IDNA for a non-ASCII host, the default port left out of the text.
    assert providers.credential_origins({"VIBEAUDIT_MODEL_CREDENTIAL_ORIGINS": "VIBEAUDIT_KEY=https://模型.例子:443/"}) ["VIBEAUDIT_KEY"] == {"https://xn--xgs754b.xn--fsqu00a"}
    for raw in ["VIBEAUDIT_KEY", "OPENAI_API_KEY=https://api.openai.com", "VIBEAUDIT_KEY=https://api.example.com/v1",
                "VIBEAUDIT_KEY=ftp://api.example.com", "VIBEAUDIT_KEY=https://user:pw@api.example.com", "VIBEAUDIT_KEY=https://api.example.com:0",
                "VIBEAUDIT_KEY=https://api.example.com?x", "VIBEAUDIT_KEY=https://api.example.com#f",
                # The tool's own settings share the prefix; a binding under one of their names is refused like a credential reference.
                "VIBEAUDIT_DATABASE_URL=https://api.example.com", "VIBEAUDIT_SESSION_TOKEN=https://api.example.com"]:
        with pytest.raises(providers.ProviderError) as err:
            providers.credential_origins({"VIBEAUDIT_MODEL_CREDENTIAL_ORIGINS": raw})
        assert err.value.code == "invalid_credential_binding"
    from vibe_audit.target_transport import credential_env_allowed
    assert not credential_env_allowed("VIBEAUDIT_MODEL_CREDENTIAL_ORIGINS", {})


@pytest.mark.parametrize("name,value", [
    ("VIBEAUDIT_DATABASE_URL", "postgresql://vibe:db-secret@127.0.0.1/vibeaudit"),
    ("VIBEAUDIT_SESSION_TOKEN", "s" * 40),
    ("VIBEAUDIT_LEASE_DB", "postgresql://vibe:db-secret@127.0.0.1/leases"),
    ("VIBEAUDIT_COPY", "s" * 40),
], ids=["database-url", "session-token", "lease-db", "copied-value"])
@pytest.mark.asyncio
async def test_credentials_never_name_the_tools_own_settings(profile, policy, fake_provider, monkeypatch, name, value):
    # The probe would send the value as a bearer token; the session token and database URLs never leave.
    monkeypatch.setenv("VIBEAUDIT_SESSION_TOKEN", "s" * 40)
    monkeypatch.setenv(name, value)
    policy["allowed_model_origins"] = ["http://127.0.0.1:11434"]
    profile["credential_env"] = name
    with pytest.raises(providers.ProviderError) as err:
        await send(profile, policy)
    assert err.value.code == "invalid_credential_reference" and err.value.sent is False
    assert fake_provider[0] == []


@pytest.mark.asyncio
async def test_failures_before_dispatch_cost_nothing_and_keep_usage_known(policy, monkeypatch):
    # Real LiteLLM: gpt-5 rejects temperature 0 before any request; nothing listens on port 9 either.
    profile = {"id": "reviewer-a", "provider": "openai", "model_id": "gpt-5", "family": "gpt",
               "endpoint": "http://127.0.0.1:9/v1", "credential_env": "", "max_output_tokens": 256, "temperature": 0}
    policy.update(allowed_model_origins=[], max_model_calls=1)
    with pytest.raises(providers.ProviderError) as err:
        await send(profile, policy)
    assert err.value.code == "unsupported_parameter" and err.value.usage["tokens_known"] is True
    # The port says so outright: a caller counting attempts (the live benchmark, #246) must not count this one.
    assert err.value.sent is False
    assert "temperature" in str(err.value) and "no request was sent" in str(err.value)
    # Leaving temperature empty uses the model default and gets as far as the (closed) endpoint.
    profile["temperature"] = None
    with pytest.raises(providers.ProviderError) as err:
        await send(profile, policy)
    assert err.value.code == "endpoint_unavailable" and err.value.usage["tokens_known"] is True and err.value.sent is False
    # A policy denial of the resolved address is not a billed attempt either.
    monkeypatch.setenv("VIBEAUDIT_TEST_KEY", "synthetic-test-key")
    monkeypatch.setenv("VIBEAUDIT_MODEL_CREDENTIAL_ORIGINS", "VIBEAUDIT_TEST_KEY=https://10.0.0.5")
    profile.update(endpoint="https://10.0.0.5/v1", temperature=0.2, credential_env="VIBEAUDIT_TEST_KEY")
    policy.update(data_policy="cloud_allowed", allowed_model_origins=["https://10.0.0.5"])
    with pytest.raises(providers.ProviderError) as err:
        await send(profile, policy)
    assert err.value.code == "origin_denied" and err.value.usage["tokens_known"] is True and err.value.sent is False


def test_run_input_rejects_reserved_credential_names():
    from vibe_audit.domain import AuthProfile, ModelProfile
    with pytest.raises(ValueError, match="Vibe Audit setting"):
        ModelProfile(id="a", role="reviewer", provider="openai", model_id="m", family="f", credential_env="VIBEAUDIT_DATABASE_URL")
    with pytest.raises(ValueError, match="Vibe Audit setting"):
        AuthProfile(id="alice", credential_env="VIBEAUDIT_SESSION_TOKEN")


def test_run_input_rejects_a_model_key_named_as_a_test_identity():
    from vibe_audit.domain import RunInput
    model = {"id": "a", "role": "reviewer", "provider": "openai", "model_id": "m", "family": "f", "credential_env": "VIBEAUDIT_OPENAI_API_KEY"}
    with pytest.raises(ValueError, match="both a model and a test identity"):
        RunInput(models=[model], auth_profiles=[{"id": "alice", "credential_env": "VIBEAUDIT_OPENAI_API_KEY"}])
    RunInput(models=[model], auth_profiles=[{"id": "alice", "credential_env": "VIBEAUDIT_ALICE_TOKEN"}])


@pytest.mark.parametrize("endpoint", ["http://127.0.0.1:11434/v1", "http://[::1]:11434/v1"])
@pytest.mark.asyncio
async def test_local_only_loopback_needs_no_origin_list(profile, policy, fake_provider, endpoint):
    # The workbench disables the origins field under local_only and sends [].
    profile["endpoint"] = endpoint
    policy["allowed_model_origins"] = []
    await send(profile, policy)
    assert fake_provider[0]


@pytest.mark.parametrize("allow", [[], ["http://127.0.0.1:11434"]])
@pytest.mark.asyncio
async def test_missing_data_policy_is_denied(profile, policy, fake_provider, allow):
    del policy["data_policy"]
    policy["allowed_model_origins"] = allow
    with pytest.raises(providers.ProviderError) as err:
        await send(profile, policy)
    assert err.value.code == "data_policy_denied"
    assert not fake_provider[0]


@pytest.mark.parametrize("answer,code", [(response(finish="length"), "truncated"), (response(refusal="Cannot comply"), "refusal"), (response(finish="tool_calls"), "unexpected_output"), (response(usage=False), "usage_unavailable")])
@pytest.mark.asyncio
async def test_refusal_truncation_usage_fail_closed(profile, policy, fake_provider, answer, code):
    calls, answers = fake_provider
    answers[:] = [answer]
    with pytest.raises(providers.ProviderError) as err:
        await send(profile, policy)
    assert err.value.code == code
    assert len(calls) == 1


@pytest.mark.asyncio
async def test_network_error_not_retried_and_secret_error_not_exposed(profile, policy, fake_provider):
    calls, answers = fake_provider
    answers[:] = [RuntimeError("authorization=synthetic-private-secret body=source-code")]
    with pytest.raises(providers.ProviderError) as err:
        await send(profile, policy)
    assert "synthetic-private-secret" not in str(err.value)
    assert not err.value.usage["tokens_known"]
    assert len(calls) == 1


@pytest.mark.asyncio
async def test_transport_pins_ip_preserves_host_and_blocks_redirect():
    captured = []
    def handler(request):
        captured.append(request)
        return httpx.Response(302, headers={"Location": "https://evil.example"}, stream=httpx.ByteStream(b""))
    transport = providers._OriginTransport("https://api.example.com", "93.184.216.34")
    await transport.inner.aclose()
    transport.inner = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        with pytest.raises(providers.ProviderError) as err:
            await client.post("https://api.example.com/v1/chat/completions", json={})
    assert err.value.code == "redirect_denied"
    assert captured[0].url.host == "93.184.216.34"
    assert captured[0].headers["host"] == "api.example.com"
    assert captured[0].extensions["sni_hostname"] == "api.example.com"


@pytest.mark.asyncio
async def test_transport_denies_wrong_origin_without_sending():
    transport = providers._OriginTransport("https://api.example.com", "93.184.216.34")
    await transport.inner.aclose()
    def never(_):
        pytest.fail("Unapproved origin reached transport")
    transport.inner = httpx.MockTransport(never)
    async with httpx.AsyncClient(transport=transport) as client:
        with pytest.raises(providers.ProviderError):
            await client.post("https://evil.example/v1", json={})


@pytest.mark.asyncio
async def test_dns_rejects_private_results(monkeypatch):
    async def answers(*_, **__):
        return [(2, 1, 6, "", ("127.0.0.1", 443))]
    monkeypatch.setattr(providers.asyncio.get_running_loop(), "getaddrinfo", answers)
    with pytest.raises(providers.ProviderError, match="globally routable"):
        await providers._resolve_model_ip("https://api.example.com/v1")


def test_snapshot_redacts_excludes_secret_files_and_hashes(tmp_path):
    raw = 'password = "literal-test-secret"\n@app.get("/health")\ndef health(): pass\n'
    (tmp_path / "app.py").write_text(raw, encoding="utf-8")
    (tmp_path / ".env").write_text("NEVER_READ=synthetic-secret", encoding="utf-8")
    (tmp_path / "private.key").write_text("NEVER_READ", encoding="utf-8")
    result = snapshot_source(str(tmp_path))
    assert len(result["files"]) == 1
    assert "literal-test-secret" not in result["files"][0]["content"]
    assert result["files"][0]["sha256"] == hashlib.sha256((tmp_path / "app.py").read_bytes()).hexdigest()
    assert result["routes"][0]["path"] == "/health"
    assert result["routes"][0]["confidence"] == "heuristic"
    assert snapshot_source(str(tmp_path))["digest"] == result["digest"]
    assert any("excluded without reading" in item for item in result["limitations"])
    assert all(zh(item) is not None for item in result["gaps"] + result["limitations"]), (result["gaps"], result["limitations"])


def test_snapshot_symlink_is_not_read(tmp_path):
    (tmp_path / "real.py").write_text("print('ok')", encoding="utf-8")
    try:
        (tmp_path / "link.py").symlink_to(tmp_path / "real.py")
        (tmp_path / "logo.png").symlink_to(tmp_path / "real.py")
    except OSError:
        pytest.skip("OS does not permit creating symlinks for this account")
    result = snapshot_source(str(tmp_path))
    assert [f["path"] for f in result["files"]] == ["real.py"]
    # A link named as source is source nobody read, a gap; a link to anything else is left out by design.
    assert result["gaps"] == ["Skipped symlink/reparse path: link.py"]
    assert "Skipped symlink/reparse path: logo.png" in result["limitations"]
    assert all(zh(item) is not None for item in result["gaps"] + result["limitations"]), (result["gaps"], result["limitations"])


def test_snapshot_limits_and_typescript_routes(tmp_path, monkeypatch):
    from vibe_audit import snapshot
    monkeypatch.setattr(snapshot, "MAX_FILE_BYTES", 80)
    (tmp_path / "huge.py").write_text("x" * 100, encoding="utf-8")
    (tmp_path / "web.ts").write_text('// routes\nrouter.post("/api/audit", handler);', encoding="utf-8")
    result = snapshot_source(str(tmp_path))
    assert len(result["files"]) == 1
    assert result["routes"] == [{"method": "POST", "path": "/api/audit", "file": "web.ts", "line": 2, "confidence": "heuristic"}]
    assert "File/byte limit omitted: huge.py" in result["gaps"]
    assert all(zh(gap) is not None for gap in result["gaps"]), result["gaps"]


def test_redaction_known_token_private_key_bearer_and_url():
    content = "-----BEGIN PRIVATE KEY-----\nsynthetic\n-----END PRIVATE KEY-----\nBearer abcdefghijklmnop\nhttps://user:password@host/\nsk-proj-abcdefghijklmnopqrstuvw"
    redacted = redact_text(content)
    assert "synthetic" not in redacted
    assert "abcdefghijklmnop" not in redacted
    assert "user:password" not in redacted


@pytest.mark.asyncio
@pytest.mark.parametrize("response_status", [200, 302, 429, 503])
@pytest.mark.parametrize("provider,model", [("openai", "gpt-4o-mini"), ("openai_compatible", "test-model"), ("nvidia_nim", "nvidia/llama-3.1-nemotron-70b-instruct"), ("anthropic", "claude-3-7-sonnet-latest")])
async def test_installed_litellm_sdk_uses_guarded_http_transport(profile, policy, monkeypatch, provider, model, response_status):
    """Real installed SDK transforms, synthetic HTTP only; no paid/network call."""
    import socket
    captured = []
    stray_connections = []
    def reject_socket(*args, **kwargs):
        stray_connections.append(True)
        raise AssertionError("An unguarded socket connection was attempted")
    monkeypatch.setattr(socket.socket, "connect", reject_socket)
    monkeypatch.setattr(socket.socket, "connect_ex", reject_socket)
    def handler(request):
        captured.append(request)
        if response_status != 200:
            return httpx.Response(response_status, headers={"content-type": "application/json", "location": "https://unapproved.example"}, stream=httpx.ByteStream(b'{"error":{"message":"synthetic failure","type":"test_error"}}'))
        if provider == "anthropic":
            body = {"id": "synthetic", "type": "message", "role": "assistant", "model": model, "content": [{"type": "text", "text": '{"ok":true}'}], "stop_reason": "end_turn", "stop_sequence": None, "usage": {"input_tokens": 10, "output_tokens": 5}}
        else:
            body = {"id": "synthetic", "object": "chat.completion", "created": 1, **response()}
        return httpx.Response(200, headers={"content-type": "application/json"}, stream=httpx.ByteStream(json.dumps(body).encode()))
    def init(transport, origin, pinned_ip):
        transport.origin = origin
        transport.pinned_ip = pinned_ip
        transport.dispatched = False
        transport.status = None
        transport.body = b""
        transport.inner = httpx.MockTransport(handler)
    monkeypatch.setattr(providers._OriginTransport, "__init__", init)
    invoke = providers._invoke
    async def diagnostic_invoke(*args):
        try:
            return await invoke(*args)
        except Exception as exc:
            if response_status != 200:
                raise
            # All inputs in this test are synthetic; expose SDK regressions to
            # pytest while production error responses remain deliberately safe.
            pytest.fail(f"Synthetic SDK integration failed: {type(exc).__name__}: {str(exc)[:1500]}")
    monkeypatch.setattr(providers, "_invoke", diagnostic_invoke)
    profile["provider"] = provider
    profile["model_id"] = model
    if response_status == 200:
        result = await send(profile, policy)
        assert json.loads(result.content) == {"ok": True}
        assert result.usage["tokens"] == 15
    else:
        with pytest.raises(providers.ProviderError) as error:
            await send(profile, policy)
        # Operator policy: a received 429 or 5xx was not served and counts as unbilled; a redirect stays unknown.
        assert error.value.usage["tokens_known"] is (response_status != 302)
    assert len(captured) == 1
    assert not stray_connections
    assert captured[0].url.host == "127.0.0.1"
    assert captured[0].headers["host"] == "127.0.0.1:11434"
    outbound = json.loads(captured[0].content)
    assert outbound["model"] == model
    # Call plumbing must not reach the provider as request fields; strict APIs reject unknown ones.
    assert not set(outbound) & {"input_callback", "success_callback", "failure_callback", "caching", "fallbacks", "num_retries"}


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["refused", "connect_timeout", "dns"])
@pytest.mark.parametrize("provider", ["openai_compatible", "anthropic"])
async def test_unreachable_endpoint_is_known_zero_usage(profile, policy, monkeypatch, provider, failure):
    # Nothing reached the provider, so the run may keep calling instead of latching unknown usage.
    def handler(request):
        if failure == "refused":
            raise httpx.ConnectError("synthetic connection refused", request=request)
        raise httpx.ConnectTimeout("synthetic connect timeout", request=request)
    def init(transport, origin, pinned_ip):
        transport.origin, transport.pinned_ip, transport.dispatched, transport.status, transport.body = origin, pinned_ip, False, None, b""
        transport.inner = httpx.MockTransport(handler)
    monkeypatch.setattr(providers._OriginTransport, "__init__", init)
    if failure == "dns":
        async def no_dns(*args, **kwargs):
            raise OSError("synthetic name resolution failure")
        monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", no_dns)
        monkeypatch.setenv("VIBEAUDIT_TEST_KEY", "synthetic")
        monkeypatch.setenv("VIBEAUDIT_MODEL_CREDENTIAL_ORIGINS", "VIBEAUDIT_TEST_KEY=https://model.example.invalid")
        profile.update(endpoint="https://model.example.invalid/v1", credential_env="VIBEAUDIT_TEST_KEY")
        policy.update(data_policy="cloud_allowed", allowed_model_origins=["https://model.example.invalid"])
    profile["provider"] = provider
    with pytest.raises(providers.ProviderError) as error:
        await send(profile, policy)
    assert error.value.code == "endpoint_unavailable"
    assert error.value.usage["tokens_known"] is True and error.value.usage["tokens"] == 0


@pytest.mark.asyncio
async def test_failure_after_dispatch_keeps_usage_unknown(profile, policy, monkeypatch):
    def handler(request):
        raise httpx.ReadTimeout("synthetic read timeout", request=request)
    def init(transport, origin, pinned_ip):
        transport.origin, transport.pinned_ip, transport.dispatched, transport.status, transport.body = origin, pinned_ip, False, None, b""
        transport.inner = httpx.MockTransport(handler)
    monkeypatch.setattr(providers._OriginTransport, "__init__", init)
    with pytest.raises(providers.ProviderError) as error:
        await send(profile, policy)
    assert error.value.usage["tokens_known"] is False


# Explicit ids keep test receipts (JUnit names) from spelling out a synthetic credential;
# the same applies to every parametrize below and in test_engine.py whose values look like credentials.
SECRET_FORMATS = [
    "DATABASE_URL = postgres://app:synthetic-secret@db:5432/app",
    'uri = "mongodb+srv://app:synthetic-secret@cluster0.example.net/db"',
    "redis://:synthetic-secret@cache:6379/0",
    "export PASSWORD=synthetic-secret",
    "ENV SECRET_KEY=synthetic-secret",
    "export GITLAB_TOKEN=synthetic-secret",
    "define('DB_PASSWORD', 'synthetic-secret');",
    '"Server=db;User Id=sa;Password=synthetic-secret;"',
    'token = "synthetic-secret"',
    "SECRET_KEY = 'synthetic-secret'",
    "secret_key_base: synthetic-secret",
    '{"auths": {"registry.example": {"auth": "synthetic-secret"}}}',
    "-----BEGIN PGP PRIVATE KEY BLOCK-----\nsynthetic-secret\n-----END PGP PRIVATE KEY BLOCK-----",
    "stripe = sk_live_" + "s" * 24, "slack = xoxb-" + "1" * 12, "maps = AIza" + "s" * 35,
    "jwt = eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.c3ludGhldGljLXNpZ25hdHVyZQ",
    # Keys after blank lines or on the line after a separator, and schemes behind a dotted prefix.
    "\n\n   password: synthetic-secret", "Server=db;\r\nPassword=synthetic-secret",
    "url = svc.db.postgres://app:synthetic-secret@db/app", "define('my-secret', 'synthetic-secret')",
    # Short password names, signing keys and cloud connection-string keys.
    "DB_PASS=synthetic-secret", "  smtp_pwd: synthetic-secret", 'GPG_PASSPHRASE = "synthetic-secret"',
    'signing_key = "synthetic-secret"', "export WEBHOOK_KEY=synthetic-secret",
    "DefaultEndpointsProtocol=https;AccountName=demo;AccountKey=synthetic-secret;EndpointSuffix=core.windows.net",
    "hf = hf_" + "s" * 34, "aws = ASIA" + "S" * 16, "mail = SG." + "s" * 22 + "." + "s" * 43, "google = ya29." + "s" * 30,
    "hook = https://hooks.slack.com/services/T0000/B0000/" + "s" * 24,
    # Names that go on past the secret word, compose list items, bare token values and other Authorization schemes.
    'AWS_SECRET_ACCESS_KEY = "synthetic-secret"', "AWS_SECRET_ACCESS_KEY=synthetic-secret", "  secret_access_key: synthetic-secret",
    "environment:\n  - DB_PASSWORD=synthetic-secret", '  - "API_KEY=synthetic-secret"', "token: synthetic-secret-1",
    "  GITHUB_TOKEN=synthetic-secret-1 # ci", '  - "NPM_TOKEN=synthetic-secret-1"',
    "Authorization: Basic synthetic-secret", 'headers = {"Authorization": "Basic synthetic-secret"}',
    'curl -H "Authorization: Token synthetic-secret" https://api.example',
    # The same header under a proxy, CGI/Django META or X- name.
    "Proxy-Authorization: Basic synthetic-secret", "HTTP_AUTHORIZATION: Basic synthetic-secret",
    "request.META = {'HTTP_AUTHORIZATION': 'Basic synthetic-secret'}", "X-Authorization: Token synthetic-secret",
    # Digest's parameters, raw, in a JSON string with escaped quotes, and in a Python string.
    'Authorization: Digest username="synthetic-secret", response="synthetic-secret"',
    '{"Authorization": "Digest username=\\"a\\", response=\\"synthetic-secret\\""}',
    "h = {'Proxy-Authorization': 'Digest username=\"a\", response=\"synthetic-secret\"'}",
    # A triple-quoted value over several lines, closed and unterminated.
    'PASSWORD = """first\nsynthetic-secret\n"""\nnext = 1', "api_key: '''\nsynthetic-secret'''", 'secret = """a\nsynthetic-secret',
    # A user:password pair under a credentials name, and on a curl command line.
    'credentials: "deploy:synthetic-secret"', "registry_credential = deploy:synthetic-secret",
    "curl -u deploy:synthetic-secret https://registry.test/v2/", "RUN curl -fsS --user=deploy:synthetic-secret https://registry.test",
    "curl --user 'deploy:synthetic-secret' https://registry.test", "curl -udeploy:synthetic-secret https://registry.test",
]


@pytest.mark.parametrize("content", SECRET_FORMATS, ids=[f"format-{i}" for i in range(len(SECRET_FORMATS))])
def test_redaction_covers_common_secret_formats(content):
    redacted = redact_text(content)
    assert "synthetic-secret" not in redacted
    assert "REDACTED" in redacted


@pytest.mark.parametrize("content", ["password_hash = bcrypt.hashpw(password, salt)", "login(user, password=password)",
                                     'tokenizer = load("cl100k")', '<input type="password" name="password">',
                                     'bypass = "cache"', "compass: north", "passthrough = True", "for item in items: pass",
                                     "token: string", "  token?: string;", "token = None", "token = req.token", "token = get_token(user)",
                                     "csrf_token = request.form['csrf']", "Basic authentication is required", "- token=${{ secrets.TOKEN }}",
                                     # A word glued to the name makes another name.
                                     "preauthorization: Basic dXNlcjpwYXNz", "xhttp_authorization: Basic dXNlcjpwYXNz",
                                     # Dates, versions and plain numbers under a token key; Markdown lists about passwords.
                                     "token: 2024-01-01", "token: 1.2.3-rc1", "  token: v10.20.30", "token: 123456789012",
                                     # A credentials name with no pair behind it, and -u flags of other commands.
                                     "credentials: include", "credentials = data[1:3]", "credentials: http://localhost:8080/login",
                                     "credentials = std::env::var(name)", 'credentials = load(user="a")', "credentials:\n  user: a",
                                     "sort -u names:list", "curl -o out https://registry.test:8443/v2/", "curl -u deploy https://registry.test",
                                     'doc = """a:b\nc"""',
                                     # A block scalar under a name that holds no secret word, even one that mentions passwords.
                                     "description: |\n  password rules\n  apply here\nport: 1",
                                     "- password: must be 8 chars", "- token: rotated every 90 days", "  - secret: keep it out of logs"])
def test_redaction_keeps_security_relevant_code_readable(content):
    # Reviewers must still see how credentials are handled, not only that they exist.
    assert redact_text(content) == content


@pytest.mark.parametrize("unit", ["a", "token", "secret_", "\n", " \n", "a.", "a+", "define('token", "export token_",
                                  "eyJ-", "sk-a", "xoxb-", "glpat-", "pass", "_pass", "DB_PASS=", "export pwd_",
                                  "SG.", "hf_", "ASIA", "ya29.", "hooks.slack.com/services/", ";AccountKey=",
                                  "- ", "- token=1", "token: 1", "\ntoken=", "authorization: basic ", "Authorization:", "- 'pass=", "- \"pass=a'",
                                  "authorization: digest ", "authorization: \"digest \\", "token: 1.1", "- token=a1",
                                  'password = """', "token='''a", "curl ", "curl -u ", "curl -u a", " -u a:", "credentials:", "credentials: a", "credentials=a:",
                                  "password: |\n", "password: |\n  a\n", "  token: >-\n   \n", " ", "a: |\n  ",
                                  '"password": "\\', 'token="\\"', "secret='\\\\",
                                  "kind: Secret\ndata:\n  a: b\n", "kind: Secret\nstringData:\n  a: |\n    b\n\n", "---\n", "data:\n  \n", "kind: Secret\n"])
def test_redaction_stays_linear_on_hostile_single_token_files(unit):
    # Each of these took minutes at the per-file limit with backtracking name scans.
    import time
    from vibe_audit.snapshot import MAX_FILE_BYTES
    content = (unit * (MAX_FILE_BYTES // len(unit) + 1))[:MAX_FILE_BYTES]
    started = time.perf_counter()
    redact_text(content)
    assert time.perf_counter() - started < 2


def test_snapshot_skips_container_and_cluster_credential_dirs(tmp_path):
    for name in [".docker", ".kube"]:
        (tmp_path / name).mkdir()
        (tmp_path / name / "config.json").write_text('{"note": "NEVER_READ"}', encoding="utf-8")
    (tmp_path / "app.py").write_text("print('ok')", encoding="utf-8")
    result = snapshot_source(str(tmp_path))
    assert [f["path"] for f in result["files"]] == ["app.py"]
    assert {"Excluded directory: .docker", "Excluded directory: .kube"} <= set(result["limitations"])
    assert all(zh(item) is not None for item in result["gaps"] + result["limitations"]), (result["gaps"], result["limitations"])


def test_next_root_route_is_slash():
    from vibe_audit.snapshot import _routes
    assert _routes("app/route.ts", "export async function GET() {};")[0]["path"] == "/"
    assert _routes("src/app/api/items/route.js", "// handlers\nexport function POST() {}") == [
        {"method": "POST", "path": "/api/items", "file": "src/app/api/items/route.js", "line": 2, "confidence": "heuristic"}]
    assert _routes("lib/app/route.py", "export function GET() {}") == []
    assert _routes("api.py", '@router.route("/any")\n@app.delete("/x")')[1] == {"method": "DELETE", "path": "/x", "file": "api.py", "line": 2, "confidence": "heuristic"}
    assert _routes("api.py", '@router.route("/any")')[0]["method"] == "UNKNOWN"


def test_tokenizer_loader_rejects_unknown_network_assets():
    import tiktoken.load
    providers._install_offline_tokenizer_loader()
    with pytest.raises(providers.ProviderError) as error:
        tiktoken.load.read_file_cached("https://unapproved.example/tokenizer", "abc")
    assert error.value.code == "tokenizer_unavailable"


@pytest.mark.parametrize("content,expected", [
    ("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----", "[REDACTED_PRIVATE_KEY]"),
    ('password = "hunter2"', "password = [REDACTED]"),
    ("api_key: abcdef123", "api_key: [REDACTED]"),
    ("export DB_PASSWORD=hunter2", "export DB_PASSWORD=[REDACTED]"),
    ("define('AUTH_TOKEN', 'abc');", "define('AUTH_TOKEN', '[REDACTED]');"),
    ("Server=x;Password=hunter2;Database=y", "Server=x;Password=[REDACTED];Database=y"),
    ('"auth": "dXNlcjpwYXNz"', '"auth": "[REDACTED]"'),
    ("key AKIAABCDEFGHIJKLMNOP end", "key [REDACTED_TOKEN] end"),
    ("Authorization: Bearer abcdefghij1234", "Authorization: Bearer [REDACTED]"),
    ("Authorization: Basic dXNlcjpwYXNz", "Authorization: Basic [REDACTED]"),
    ("Proxy-Authorization: Basic dXNlcjpwYXNz", "Proxy-Authorization: Basic [REDACTED]"),
    ("HTTP_AUTHORIZATION: Basic dXNlcjpwYXNz", "HTTP_AUTHORIZATION: Basic [REDACTED]"),
    ("x_authorization = Token abc123", "x_authorization = Token [REDACTED]"),
    ('Authorization: Digest username="a", response="6629fae4"', "Authorization: Digest [REDACTED]"),
    ('{"Authorization": "Digest username=\\"a\\", nc=00000001", "next": 1}', '{"Authorization": "Digest [REDACTED]", "next": 1}'),
    ("{'Authorization': 'Digest username=\"a\"', 'next': 1}", "{'Authorization': 'Digest [REDACTED]', 'next': 1}"),
    ('AWS_SECRET_ACCESS_KEY = "abc123"', 'AWS_SECRET_ACCESS_KEY = [REDACTED]'),
    ("  - DB_PASSWORD=hunter2", "  - DB_PASSWORD=[REDACTED]"),
    ("  - 'DB_PASSWORD=hunter 2'", "  - 'DB_PASSWORD=[REDACTED]'"),
    ("token: abc123def # rotated", "token: [REDACTED] # rotated"),
    ('- "GH_TOKEN=abc123def"', '- "GH_TOKEN=[REDACTED]"'),
    # Only the quote opened before the name ends the value; a # inside it is not a comment.
    ('- "DB_PASSWORD=ab\'cd#ef"', '- "DB_PASSWORD=[REDACTED]"'),
    ("""- 'API_KEY=a"b' # rotated""", "- 'API_KEY=[REDACTED]' # rotated"),
    ("postgres://user:pw@host/db", "postgres://[REDACTED]@host/db"),
    # Every line of a triple-quoted value goes, and what follows the closing quotes stays.
    ('password = """one\ntwo\n"""\nport = 1', "password = [REDACTED]\nport = 1"),
    ("  api_key: '''a\nb'''\n  port: 1", "  api_key: [REDACTED]\n  port: 1"),
    ('secret = """one\ntwo', "secret = [REDACTED]"),
    # Inside a literal no later form matches the key again, so this marker is the multi-line form's own.
    ('cfg = {"password": """one\ntwo"""}', 'cfg = {"password": [REDACTED]}'),
    # An escaped quote does not end the value; an escaped backslash before the closing quote does not hide it.
    ('{"password": "ab\\"cd-hidden"}', '{"password": "[REDACTED]"}'),
    ('{"password": "a\\"b", "user": "app"}', '{"password": "[REDACTED]", "user": "app"}'),
    ('{"password": "a\\\\", "user": "app"}', '{"password": "[REDACTED]", "user": "app"}'),
    ("api_key = 'it\\'s-hidden'", "api_key = [REDACTED]"),
    # A YAML block scalar: every line indented past the key, blank ones included, goes; the next key stays.
    ("password: |\n  one\n\n  two\nport: 1", "password: [REDACTED]\nport: 1"),
    ("  api_key: >-\n    one\n    two\n  port: 1", "  api_key: [REDACTED]\n  port: 1"),
    ("db:\n  password: |2+\n     one\n  user: app", "db:\n  password: [REDACTED]\n  user: app"),
    # A bare token name takes no unquoted value of this shape otherwise, so the block form alone redacts it.
    ("token: |\n  one\nport: 1", "token: [REDACTED]\nport: 1"),
    # The user name of a pair stays; only the password goes.
    ('credentials: "deploy:hunter2"', 'credentials: "deploy:[REDACTED]"'),
    ("Credential = deploy:hunter2 # ci", "Credential = deploy:[REDACTED] # ci"),
    ("curl -u deploy:hunter2 https://h/", "curl -u deploy:[REDACTED] https://h/"),
    ('  CURL --user="deploy:hunter2" -o x https://h/', '  CURL --user="deploy:[REDACTED]" -o x https://h/'),
    ("curl -udeploy:hunter2 -u other:pw2 h", "curl -udeploy:[REDACTED] -u other:[REDACTED] h"),
    ("echo a:b\ncurl -u a:b h\necho -u a:b", "echo a:b\ncurl -u a:[REDACTED] h\necho -u a:b"),
])
def test_redaction_replaces_each_secret_form_exactly(content, expected):
    # The marker is what reviewers and the report see; a prefix or the value's quotes must survive unchanged.
    assert redact_text(content) == expected


K8S_SECRET = """apiVersion: v1
kind: Secret
metadata:
  name: app-tls
type: kubernetes.io/tls
data:
  tls.key: LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0t
  .dockerconfigjson: eyJhdXRocyI6eyJyZWdpc3RyeSI6e319fQ==

stringData:
  config.yaml: |
    url: https://db.internal
    mode: strict
  plain: hidden-value
"""


def test_a_kubernetes_secret_keeps_its_keys_and_loses_every_value():
    # Base64 data and plain stringData alike: reviewers see which keys exist, not what they hold.
    assert redact_text(K8S_SECRET) == """apiVersion: v1
kind: Secret
metadata:
  name: app-tls
type: kubernetes.io/tls
data:
  tls.key: [REDACTED]
  .dockerconfigjson: [REDACTED]

stringData:
  config.yaml: [REDACTED]
  plain: [REDACTED]
"""


def test_a_kubernetes_secret_section_keeps_its_layout_and_the_operators_declared_literals():
    content = ("kind: Secret\r\ndata:\r\n  a: one\r\n\r\n  b: |\r\n    x\r\n\r\n    y\r\n  - item\r\n"
               "  nested:\r\n    inner: z\r\n  fixture: fixture-literal-1\r\n")
    # Blank lines between keys stay and those inside a block value go with it; a line that is no key: value pair
    # and a key whose value sits below it lose what they hold; line endings stay as they were.
    expected = "kind: Secret\r\ndata:\r\n  a: [REDACTED]\r\n\r\n  b: [REDACTED]\r\n  [REDACTED]\r\n  nested: [REDACTED]\r\n  fixture: {}\r\n"
    assert redact_text(content) == expected.format("[REDACTED]")
    # A value the operator declared a synthetic test literal stays readable, as everywhere else.
    assert redact_text(content, frozenset({"fixture-literal-1"})) == expected.format("fixture-literal-1")


def test_a_declared_literal_in_a_yaml_block_stays_readable():
    # The block marker goes as any unquoted secret value does; the operator's literal below it stays.
    assert redact_text("password: |\n  fixture-literal-1\nport: 1", frozenset({"fixture-literal-1"})) == "password: [REDACTED]\n  fixture-literal-1\nport: 1"


def test_only_the_secret_document_of_a_multi_document_manifest_is_redacted():
    config_map = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app\ndata:\n  LOG_LEVEL: debug\n  region: eu-west-1\n"
    # A ConfigMap's data is configuration for reviewers to read, in its own file or beside a Secret.
    assert redact_text(config_map) == config_map
    combined = config_map + "---\n" + "kind: Secret\ndata:\n  region: ZXUtd2VzdC0x\n"
    assert redact_text(combined) == config_map + "---\n" + "kind: Secret\ndata:\n  region: [REDACTED]\n"


@pytest.mark.parametrize("content", ['password = """hunter2"""', 'credentials: "deploy:hunter2"', "curl -u deploy:hunter2 https://h/"])
def test_redaction_keeps_a_declared_test_literal_in_the_multi_line_pair_and_curl_forms(content):
    assert redact_text(content, frozenset({"hunter2"})) == content
    assert "hunter2" not in redact_text(content, frozenset({"other"}))


@pytest.mark.parametrize("name,secret", [
    (".env", True), (".env.local", True), ("credentials", True), ("credentials.json", True), ("my-credentials.yaml", True),
    ("service-account.json", True), ("gcp_service_account.json", True), ("private-key.txt", True), ("private_key.txt", True),
    ("secret.yaml", True), ("secrets.toml", True), ("SECRET.YAML", True), ("CREDENTIALS.JSON", True), ("app.pem", True),
    ("cert.CRT", True), ("store.jks", True), ("id_rsa", True), (".npmrc", True),
    ("app.py", False), ("secretary.py", False), ("credential.py", False), ("secrets_test.py", False), ("password_policy.md", False), ("env.py", False),
])
def test_secret_designated_names(name, secret):
    from pathlib import Path
    from vibe_audit.snapshot import _secret_path
    assert _secret_path(Path("/repo") / name) is secret


def test_snapshot_refuses_symlinked_ancestors_and_skips_linked_directories(tmp_path):
    real = tmp_path / "real"; real.mkdir()
    (real / "app.py").write_text("print('ok')", encoding="utf-8")
    other = tmp_path / "other"; other.mkdir()
    (other / "hidden.py").write_text("print('never')", encoding="utf-8")
    try:
        (tmp_path / "link").symlink_to(real, target_is_directory=True)
        (real / "linked").symlink_to(other, target_is_directory=True)
    except OSError:
        pytest.skip("OS does not permit creating symlinks for this account")
    with pytest.raises(ValueError, match="symlink/reparse ancestors"):
        snapshot_source(str(tmp_path / "link"))
    with pytest.raises(ValueError, match="symlink/reparse ancestors"):
        snapshot_source(str(tmp_path / "link" / "nested"))
    result = snapshot_source(str(real))
    assert [f["path"] for f in result["files"]] == ["app.py"]
    assert result["gaps"] == [] and "Skipped symlink/reparse path: linked" in result["limitations"]
    assert result["files"][0]["redacted"] is False and result["bytes_read"] == len("print('ok')")
    with pytest.raises(ValueError, match="existing source directory"):
        snapshot_source("")


def bedrock_profile():
    return {"id": "reviewer-c", "provider": "bedrock", "model_id": "global.anthropic.claude-haiku-5-5", "family": "claude",
            "endpoint": "https://bedrock-runtime.ap-southeast-1.amazonaws.com", "credential_env": "", "aws_profile": "synthetic-sso",
            "max_output_tokens": 256, "temperature": None}


def bedrock_policy():
    return {"data_policy": "cloud_allowed", "allowed_model_origins": ["https://bedrock-runtime.ap-southeast-1.amazonaws.com"], "max_tokens": 1000,
            "response_schema": {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"], "additionalProperties": False}}


@pytest.mark.parametrize("change,code", [
    ({"endpoint": "https://bedrock-runtime.ap-southeast-1.amazonaws.com.evil.example"}, "origin_denied"),
    ({"endpoint": "https://evil.example"}, "origin_denied"),
    ({"aws_profile": "other-profile"}, "credential_origin_denied"),
    ({"aws_profile": ""}, "missing_credential"),
    ({"credential_env": "VIBEAUDIT_SOME_KEY"}, "invalid_credential_reference"),
])
def test_bedrock_signs_only_for_a_listed_profile_and_a_bedrock_endpoint(monkeypatch, change, code):
    monkeypatch.setenv("VIBEAUDIT_BEDROCK_PROFILES", "synthetic-sso")
    profile, policy = {**bedrock_profile(), **change}, bedrock_policy()
    # An allowlist entry for the bad host must not be what lets it through.
    if "endpoint" in change:
        policy["allowed_model_origins"].append(change["endpoint"])
    with pytest.raises(providers.ProviderError) as error:
        providers._validate_profile(profile, policy)
    assert error.value.code in {code, "invalid_endpoint"}
    monkeypatch.delenv("VIBEAUDIT_BEDROCK_PROFILES")
    with pytest.raises(providers.ProviderError, match="VIBEAUDIT_BEDROCK_PROFILES"):
        providers._validate_profile(bedrock_profile(), bedrock_policy())


def test_bedrock_profile_contract():
    from vibe_audit.domain import ModelProfile
    base = {**bedrock_profile(), "role": "reviewer"}
    assert ModelProfile.model_validate(base).aws_profile == "synthetic-sso"
    for bad in [{"aws_profile": ""}, {"credential_env": "VIBEAUDIT_KEY"}, {"provider": "openai_compatible"}]:
        with pytest.raises(ValueError):
            ModelProfile.model_validate({**base, **bad})


@pytest.mark.asyncio
async def test_bedrock_converse_through_the_guarded_transport(monkeypatch):
    """The installed LiteLLM Bedrock transform, SigV4-signed, through the pinned transport; synthetic HTTP only."""
    import socket
    monkeypatch.setenv("VIBEAUDIT_BEDROCK_PROFILES", "synthetic-sso")
    monkeypatch.setattr(providers, "_aws_credentials", lambda name: {"aws_access_key_id": "AKIASYNTHETIC0000000", "aws_secret_access_key": "synthetic-secret", "aws_session_token": "synthetic-token"})
    async def resolved(endpoint):
        return "52.0.0.1"
    monkeypatch.setattr(providers, "_resolve_model_ip", resolved)
    def reject_socket(*args, **kwargs):
        raise AssertionError("An unguarded socket connection was attempted")
    monkeypatch.setattr(socket.socket, "connect", reject_socket)
    captured = []
    def handler(request):
        captured.append(request)
        body = {"output": {"message": {"role": "assistant", "content": [{"text": '{"ok":true}'}]}}, "stopReason": "end_turn",
                "usage": {"inputTokens": 10, "outputTokens": 5, "totalTokens": 15}, "metrics": {"latencyMs": 1}}
        return httpx.Response(200, headers={"content-type": "application/json"}, stream=httpx.ByteStream(json.dumps(body).encode()))
    def init(transport, origin, pinned_ip):
        transport.origin, transport.pinned_ip, transport.dispatched, transport.status, transport.body = origin, pinned_ip, False, None, b""
        transport.inner = httpx.MockTransport(handler)
    monkeypatch.setattr(providers._OriginTransport, "__init__", init)
    result = await send(bedrock_profile(), bedrock_policy())
    assert json.loads(result.content) == {"ok": True} and result.usage["tokens"] == 15
    assert len(captured) == 1
    request = captured[0]
    assert request.url.host == "52.0.0.1" and request.headers["host"] == "bedrock-runtime.ap-southeast-1.amazonaws.com"
    assert request.url.path.endswith("/converse") and "global.anthropic.claude-haiku-5-5" in request.url.path
    assert request.headers["authorization"].startswith("AWS4-HMAC-SHA256") and "ap-southeast-1/bedrock" in request.headers["authorization"]
    body = json.loads(request.content)
    assert "temperature" not in body.get("inferenceConfig", {})
    # Nothing of the call's own plumbing may reach the model as a request field.
    assert not set(body.get("additionalModelRequestFields", {})) & {"input_callback", "success_callback", "failure_callback", "caching", "fallbacks"}


@pytest.mark.asyncio
async def test_bedrock_without_a_login_sends_nothing_and_costs_nothing(monkeypatch):
    monkeypatch.setenv("VIBEAUDIT_BEDROCK_PROFILES", "synthetic-sso")
    def no_login(name):
        raise providers._NotSent("AWS credentials for profile synthetic-sso are unavailable; sign in with: aws sso login --profile synthetic-sso", code="missing_credential")
    monkeypatch.setattr(providers, "_aws_credentials", no_login)
    async def resolved(endpoint):
        return "52.0.0.1"
    monkeypatch.setattr(providers, "_resolve_model_ip", resolved)
    with pytest.raises(providers.ProviderError) as error:
        await send(bedrock_profile(), bedrock_policy())
    assert error.value.code == "missing_credential" and error.value.usage["tokens_known"] is True and "aws sso login" in str(error.value)


@pytest.mark.asyncio
@pytest.mark.parametrize("json_mode,expected", [("json_object", {"type": "json_object"}), ("json_schema", "schema")])
async def test_json_mode_asks_for_the_schema_where_a_server_accepts_only_that(profile, policy, monkeypatch, json_mode, expected):
    captured = []
    def handler(request):
        captured.append(json.loads(request.content))
        body = {"id": "synthetic", "object": "chat.completion", "created": 1, **response()}
        return httpx.Response(200, headers={"content-type": "application/json"}, stream=httpx.ByteStream(json.dumps(body).encode()))
    def init(transport, origin, pinned_ip):
        transport.origin, transport.pinned_ip, transport.dispatched, transport.status, transport.body = origin, pinned_ip, False, None, b""
        transport.inner = httpx.MockTransport(handler)
    monkeypatch.setattr(providers._OriginTransport, "__init__", init)
    result = await send({**profile, "json_mode": json_mode}, policy)
    assert json.loads(result.content) == {"ok": True}
    sent = captured[0]["response_format"]
    if expected == "schema":
        assert sent["type"] == "json_schema" and sent["json_schema"]["schema"] == policy["response_schema"]
    else:
        assert sent == expected


@pytest.mark.asyncio
@pytest.mark.parametrize("failure,code,known", [(503, "provider_http_503", True), (500, "provider_http_500", True), (502, "provider_http_502", False), (504, "provider_http_504", False), (429, "provider_http_429", True),
                                                (408, "provider_http_408", False), (400, "provider_http_400", True), (409, "provider_http_409", False), ("timeout", "provider_timeout", False)])
async def test_a_failed_model_call_names_its_status_but_never_its_body(profile, policy, fake_provider, failure, code, known):
    calls, answers = fake_provider
    class StatusError(Exception):
        status_code = failure
        # As _invoke records it: the status the transport really received.
        vibeaudit_http_status = failure
    answers[:] = [TimeoutError() if failure == "timeout" else StatusError("secret body text")]
    with pytest.raises(providers.ProviderError) as error:
        await send(profile, policy)
    assert error.value.code == code and "secret body" not in str(error.value)
    if not known:
        # The exception class names the kind of failure without anything it carried.
        assert ("StatusError" in str(error.value)) or ("TimeoutError" in str(error.value))
    # Operator policy: a rate limit or server error was not served and is unbilled; anything else stays unknown.
    assert error.value.usage["tokens_known"] is known


@pytest.mark.asyncio
async def test_a_content_filtered_reply_is_a_metered_refusal_not_an_unknown_failure(profile, policy, monkeypatch):
    """Gemini's 'content_filter: OTHER' with no message breaks the SDK conversion; its usage still counts."""
    def handler(request):
        body = {"id": "x", "object": "chat.completion", "created": 1, "model": "test-model",
                "choices": [{"index": 0, "finish_reason": "content_filter: OTHER", "message": None}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 0, "total_tokens": 12}}
        return httpx.Response(200, headers={"content-type": "application/json"}, stream=httpx.ByteStream(json.dumps(body).encode()))
    def init(transport, origin, pinned_ip):
        transport.origin, transport.pinned_ip, transport.dispatched, transport.status, transport.body = origin, pinned_ip, False, None, b""
        transport.body = b""
        transport.inner = httpx.MockTransport(handler)
    monkeypatch.setattr(providers._OriginTransport, "__init__", init)
    with pytest.raises(providers.ProviderError) as error:
        await send(profile, policy)
    assert error.value.code == "refusal" and error.value.usage["tokens_known"] is True and error.value.usage["tokens"] == 12


@pytest.mark.asyncio
async def test_a_json_schema_endpoint_is_sent_the_schema_without_maxitems_or_uniqueitems(profile, policy, monkeypatch):
    # Gemini's API refuses maxItems and the internal gateway serving muse refuses uniqueItems, both with HTTP 400 (#268).
    schema = {"type": "object", "additionalProperties": False, "required": ["finding_ids"],
              "properties": {"finding_ids": {"anyOf": [{"type": "array", "maxItems": 200, "uniqueItems": True,
                                                         "items": {"type": "string", "maxLength": 300}},
                                                        {"type": "null"}]}}}
    before = json.dumps(schema)
    captured = []
    def handler(request):
        captured.append(json.loads(request.content))
        body = {"id": "synthetic", "object": "chat.completion", "created": 1, **response()}
        return httpx.Response(200, headers={"content-type": "application/json"}, stream=httpx.ByteStream(json.dumps(body).encode()))
    def init(transport, origin, pinned_ip):
        transport.origin, transport.pinned_ip, transport.dispatched, transport.status, transport.body = origin, pinned_ip, False, None, b""
        transport.inner = httpx.MockTransport(handler)
    monkeypatch.setattr(providers._OriginTransport, "__init__", init)
    await send({**profile, "json_mode": "json_schema"}, {**policy, "response_schema": schema})
    assert captured[0]["response_format"]["json_schema"]["schema"] == {
        "type": "object", "additionalProperties": False, "required": ["finding_ids"],
        "properties": {"finding_ids": {"anyOf": [{"type": "array", "items": {"type": "string", "maxLength": 300}},
                                                 {"type": "null"}]}}}
    # Only the request hint changes: the caller's schema, which ModelAnswers validates the answer against, is untouched.
    assert json.dumps(schema) == before


@pytest.mark.asyncio
@pytest.mark.parametrize("host", ["168.63.129.16", "[64:ff9b::169.254.169.254]", "[64:ff9b::127.0.0.1]", "[64:ff9b::10.0.0.1]"])
async def test_model_endpoint_refuses_metadata_and_nat64_literal_and_dns_ips(host, monkeypatch):
    import socket

    with pytest.raises(providers.ProviderError) as literal_err:
        await providers._resolve_model_ip(f"https://{host}/v1")
    assert literal_err.value.code == "origin_denied"

    raw_ip = host.strip("[]")
    async def fake_getaddrinfo(name, port, **kwargs):
        family = socket.AF_INET6 if ":" in raw_ip else socket.AF_INET
        return [(family, socket.SOCK_STREAM, 6, "", (raw_ip, port, 0, 0) if family == socket.AF_INET6 else (raw_ip, port))]
    monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(providers.ProviderError) as dns_err:
        await providers._resolve_model_ip("https://model.example.test/v1")
    assert dns_err.value.code == "origin_denied"
