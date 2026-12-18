"""Each check of the deterministic gates, exercised directly on the stored demo run (docs/sample-report.json).

The engine tests drive the gates through whole runs; these name every refusal and the exact condition behind it,
so a loosened comparison, a dropped clause or a renamed field fails here in seconds.
"""
import copy
import json
import re
import threading
import time
from datetime import datetime, timedelta, UTC
from pathlib import Path

import pytest

from vibe_audit import policy as policy_module
from vibe_audit.catalog import load_catalogs
from vibe_audit.domain import digest
from vibe_audit.policy import Policy, PolicyError, elapsed_seconds, sealed

ROOT = Path(__file__).resolve().parents[1]
DEMO = json.loads((ROOT / "docs" / "sample-report.json").read_text(encoding="utf-8"))
HEADER_RULE = "Case headers cannot carry credentials, relay controls or method/path overrides"


@pytest.fixture
def run():
    record = copy.deepcopy(DEMO)
    record["gate_receipts"] = {}
    record["catalog_manifest"] = load_catalogs().manifest()
    return record


def rehash_manifest(record):
    record["manifest_hash"] = digest(record["manifest"])


def reseal(record):
    """Seal the threat model and cases again after a deliberate change, so only the changed rule is under test."""
    tm = record["threat_model"]
    tm["hash"] = sealed(tm)
    for case in record["cases"]:
        case["threat_model_hash"] = tm["hash"]
        case["hash"] = sealed(case)


def live(record):
    """The demo run as a live run: real adapters, non-synthetic reviews and a declared request scope."""
    record["mode"] = "live"
    for review in record["reviews"]:
        review["simulated"] = False
    record["manifest"]["allowed_requests"] = [{"method": "GET", "path": "/orders/private"}]
    rehash_manifest(record)
    for case in record["cases"]:
        case["adapter"] = "http"
    reseal(record)
    return record


def refused(gate, record, message):
    with pytest.raises(PolicyError, match="^" + re.escape(message)):
        gate(record)


def test_sealed_ignores_the_hash_field_and_elapsed_time_adds_the_running_attempt():
    assert sealed({"a": 1, "hash": "x"}) == sealed({"a": 1}) == digest({"a": 1})
    assert elapsed_seconds({}) == 0 and elapsed_seconds({"active_seconds": 7}) == 7
    started = (datetime.now(UTC) - timedelta(seconds=30)).isoformat()
    assert 36 <= elapsed_seconds({"active_seconds": 7, "attempt_started_at": started}) < 40


def test_whitebox_gate_names_each_refusal(run):
    policy = Policy()
    policy.whitebox_gate(run)
    assert run["gate_receipts"]["whitebox"] == digest(run["reviews"])

    changed = copy.deepcopy(run); changed["manifest"]["notes"] = "edited after sealing"
    refused(policy.whitebox_gate, changed, "Run scope or model configuration changed; create a new run")

    fewer = copy.deepcopy(run); fewer["reviews"].pop()
    refused(policy.whitebox_gate, fewer, "Three independent reviewers are required")
    repeated = copy.deepcopy(run); repeated["reviews"][1]["agent_id"] = repeated["reviews"][0]["agent_id"]
    refused(policy.whitebox_gate, repeated, "Three independent reviewers are required")
    fourth = copy.deepcopy(run); fourth["manifest"]["models"].append({**fourth["manifest"]["models"][1], "id": "reviewer-d"}); rehash_manifest(fourth)
    refused(policy.whitebox_gate, fourth, "Three independent reviewers are required")
    extra = copy.deepcopy(run); extra["reviews"].append({**extra["reviews"][0]})
    refused(policy.whitebox_gate, extra, "Three independent reviewers are required")

    unfinished = copy.deepcopy(run); unfinished["reviews"][2]["status"] = "failed"
    refused(policy.whitebox_gate, unfinished, "Incomplete review or source mismatch")
    other_source = copy.deepcopy(run); other_source["reviews"][0]["input_hash"] = digest("other")
    refused(policy.whitebox_gate, other_source, "Incomplete review or source mismatch")

    # Family names that differ only in letter case are one family.
    same_family = copy.deepcopy(run); same_family["reviews"][1]["family"] = run["reviews"][0]["family"].upper()
    refused(policy.whitebox_gate, same_family, "Model family diversity incomplete")

    synthetic = copy.deepcopy(run); synthetic["mode"] = "live"
    refused(policy.whitebox_gate, synthetic, "Synthetic reviews are not live evidence")
    policy.whitebox_gate(live(copy.deepcopy(run)))


def test_threat_gate_names_each_refusal(run):
    policy = Policy()
    policy.threat_gate(run)
    assert run["gate_receipts"]["threat_model"] == run["threat_model"]["hash"] == sealed(run["threat_model"])

    def broken(change, message, seal=True):
        record = copy.deepcopy(run)
        change(record, record["threat_model"])
        if seal:
            reseal(record)
        refused(policy.threat_gate, record, message)

    broken(lambda r, tm: r.update(threat_model=None), "Missing or stale threat model", seal=False)
    broken(lambda r, tm: tm.update(source_digest=digest("other")), "Missing or stale threat model")
    broken(lambda r, tm: tm.update(deployment_id="v2"), "Missing or stale threat model")
    for key in ("assets", "dataflows", "threats"):
        broken(lambda r, tm, key=key: tm.update({key: []}), "Threat model requires assets, dataflows and threats")
    broken(lambda r, tm: tm.update(hash="0" * 64), "Threat model hash mismatch", seal=False)
    broken(lambda r, tm: tm.update(standards=["NOPE-1"]), "Unrecognized, unversioned or unverifiable standard reference")
    broken(lambda r, tm: r.update(catalog_manifest={"schema_version": 1}), "Catalog version differs from the run's frozen reference data")
    broken(lambda r, tm: tm.update(requirements=[]), "Threat model requires unique security requirement objects")
    broken(lambda r, tm: tm["requirements"].append(copy.deepcopy(tm["requirements"][0])), "Threat model requires unique security requirement objects")
    broken(lambda r, tm: tm["requirements"][0].update(standard_ids=["NOPE-1"]), "Unrecognized, unversioned or unverifiable standard reference")
    broken(lambda r, tm: tm["requirements"][0].update(statement=""), "Security requirement lacks statement or provenance")
    broken(lambda r, tm: tm["requirements"][0].update(source=None), "Security requirement lacks statement or provenance")
    broken(lambda r, tm: tm["dataflows"][0].update(source="ghost"), "Dataflow has invalid endpoints or missing trust boundary")
    broken(lambda r, tm: tm["dataflows"][0].update(target="ghost"), "Dataflow has invalid endpoints or missing trust boundary")
    broken(lambda r, tm: tm["dataflows"][0].update(boundary=""), "Dataflow has invalid endpoints or missing trust boundary")
    broken(lambda r, tm: tm["threats"][1].update(id=tm["threats"][0]["id"]), "Incomplete or duplicate threat")
    for key in ("id", "title", "category", "invariant", "impact", "requirement_id", "asset_ids"):
        broken(lambda r, tm, key=key: tm["threats"][0].update({key: ""}), "Incomplete or duplicate threat")
    broken(lambda r, tm: tm["threats"][0].update(requirement_id="R-999"), "Threat-to-requirement traceability is broken")
    broken(lambda r, tm: tm["requirements"][0].update(threat_ids=[]), "Threat-to-requirement traceability is broken")
    broken(lambda r, tm: tm["threats"][0].update(asset_ids=["orders", "ghost"]), "Threat references unknown asset")
    broken(lambda r, tm: tm["threats"][0].update(testability="manual"), "Threat testability missing")
    broken(lambda r, tm: tm["threats"][0].update(testability="blocked", blocked_reason=""), "Untestable threat needs a reason")
    broken(lambda r, tm: tm["requirements"][1].update(threat_ids=["T-002", "T-999"]), "Security requirement references an unknown threat")
    for kind in ("operator", "specification"):
        broken(lambda r, tm, kind=kind: tm["requirements"].append({"id": "R-OP", "statement": "s", "source": "operator", "source_kind": kind, "threat_ids": [], "standard_ids": []}),
               "Operator security requirement has not been mapped to a threat")

    # A blocked threat with its reason, and a derived requirement without threats, pass.
    record = copy.deepcopy(run)
    record["threat_model"]["threats"][1].update(testability="blocked", blocked_reason="needs a staging ledger")
    record["threat_model"]["requirements"].append({"id": "R-D", "statement": "s", "source": "model", "source_kind": "derived", "threat_ids": [], "standard_ids": []})
    reseal(record)
    policy.threat_gate(record)


def test_case_gate_names_each_refusal(run):
    policy = Policy()
    policy.case_gate(run)
    # C-001 and C-002 test T-001 and C-003 tests T-002: every case adds to what is covered, so no threat is a gap.
    assert not [g for g in run["gaps"] if g.startswith("Automated threats without")]
    assert run["gate_receipts"]["cases"] == digest([c["hash"] for c in run["cases"]])
    assert policy.receipts[run["id"]][:3] == (run["manifest_hash"], run["threat_model"]["hash"], run["gate_receipts"]["cases"])

    def broken(change, message, seal=True, base=None):
        record = copy.deepcopy(base or run)
        change(record, record["cases"][0])
        if seal:
            reseal(record)
        refused(policy.case_gate, record, message)

    broken(lambda r, c: c.update(id=""), "Missing or duplicate case ID")
    broken(lambda r, c: r["cases"][1].update(id=c["id"]), "Missing or duplicate case ID")
    broken(lambda r, c: c.update(threat_ids=[]), "Case threat traceability is broken")
    broken(lambda r, c: c.update(threat_ids=["T-001", "T-999"]), "Case threat traceability is broken")
    broken(lambda r, c: c.update(requirement_id="R-002"), "Case security requirement mismatch")
    broken(lambda r, c: c.update(source_digest=digest("other"), hash=None) or c.update(hash=sealed(c)), "Case is stale or has been modified", seal=False)
    broken(lambda r, c: c.update(threat_model_hash="0" * 64) or c.update(hash=sealed(c)), "Case is stale or has been modified", seal=False)
    broken(lambda r, c: c.update(title="edited after sealing"), "Case is stale or has been modified", seal=False)
    broken(lambda r, c: c["oracle"].update(kind="vibes"), "Case needs an executable oracle and observation requirements")
    broken(lambda r, c: c["oracle"].update(required_observations=[]), "Case needs an executable oracle and observation requirements")
    for kind in ("deny_sensitive", "canary_absent"):
        broken(lambda r, c, kind=kind: c["oracle"].update(kind=kind, forbidden_text=[]), "Content oracle requires explicit forbidden values")
    broken(lambda r, c: c.update(side_effects=True, cleanup=None), "State-changing test requires an explicit cleanup plan")
    broken(lambda r, c: c.update(adapter="curl"), "Unavailable adapter")
    broken(lambda r, c: c.update(adapter="demo"), "Unavailable adapter", base=live(copy.deepcopy(run)))
    broken(lambda r, c: c.update(observation_mode="guess"), "Observation mode is required")
    for count in (0, 21):
        broken(lambda r, c, count=count: c.update(repetitions=count), "Invalid repetition count")
    # A model-designed deny_sensitive case passes only on an explicit denial: with 200 allowed, a canary the model picked
    # from an unrelated page would read a leak of the protected data as a pass.
    for statuses in ([200, 403], [400], [410], []):
        broken(lambda r, c, statuses=statuses: (c.update(designed_by="model"), c["oracle"].update(allowed_statuses=statuses)),
               "A model-designed deny_sensitive oracle may allow only the statuses 401, 403 and 404")
    allowed = copy.deepcopy(run)
    allowed["cases"][0].update(designed_by="model")
    allowed["cases"][0]["oracle"].update(allowed_statuses=[401, 403, 404])
    # The operator's own case keeps its statuses, and a canary_absent answer is a normal 200.
    allowed["cases"][1]["oracle"].update(allowed_statuses=[200, 403])
    allowed["cases"][2].update(designed_by="model", oracle={"kind": "canary_absent", "forbidden_text": ["CANARY"], "allowed_statuses": [200],
                                                           "required_observations": ["http_response"], "expected_role": None})
    reseal(allowed)
    policy.case_gate(allowed)
    broken(lambda r, c: c.update(headers={"Authorization": "Bearer x"}), HEADER_RULE)
    broken(lambda r, c: c["preconditions"].append({"method": "GET", "path": "/orders/private", "headers": {"Cookie": "a=b"}}), HEADER_RULE)
    # A model-designed header needs the operator's vocabulary for that method and path; the demo manifest lists none.
    broken(lambda r, c: c.update(designed_by="model", headers={"Accept": "text/html"}), HEADER_RULE)
    broken(lambda r, c: (r["manifest"].update(auth_profiles=[{"id": "alice", "model_selectable": False}]), rehash_manifest(r), c.update(designed_by="model", identity="alice")),
           "A model-designed case can use only test identities the operator marked as model-selectable")
    broken(lambda r, c: (r["manifest"].update(auth_profiles=[{"id": "alice", "model_selectable": True}]), rehash_manifest(r),
                         c.update(designed_by="model"), c["preconditions"].append({"method": "GET", "path": "/orders/private", "identity": "bob"})),
           "A model-designed case can use only test identities the operator marked as model-selectable")

    # Live runs must stay inside the declared request scope, preconditions and fixture requests included.
    as_live = live(copy.deepcopy(run))
    policy.case_gate(copy.deepcopy(as_live))
    broken(lambda r, c: c.update(path="/orders/all"), "Case or fixture request exceeds the declared method/path scope", base=as_live)
    broken(lambda r, c: c.update(method="DELETE"), "Case or fixture request exceeds the declared method/path scope", base=as_live)
    broken(lambda r, c: c["preconditions"].append({"method": "POST", "path": "/orders/private"}), "Case or fixture request exceeds the declared method/path scope", base=as_live)
    broken(lambda r, c: c.update(allowed_requests=[{"method": "GET", "path": "/admin"}]), "Case or fixture request exceeds the declared method/path scope", base=as_live)
    broken(lambda r, c: c.update(fixture_profile="synthetic-web-v1", fixture_profile_hash="stale"), "Trusted fixture configuration changed after case sealing", base=as_live)

    # An automated threat no case tests is a recorded gap, named for who chose the cases; no case at all stops the set.
    untested = copy.deepcopy(run); untested["cases"] = [c for c in untested["cases"] if "T-002" not in c["threat_ids"]]
    policy.case_gate(untested)
    assert "Automated threats without a model-designed case were not tested: T-002" in untested["gaps"]
    untested["manifest"]["cases"] = [{"id": "operator-chosen"}]; rehash_manifest(untested)
    policy.case_gate(untested); policy.case_gate(untested)
    assert untested["gaps"].count("Automated threats without a provided case were not tested: T-002") == 1


def test_authorize_checks_the_capability_scope_and_budget(run, monkeypatch):
    policy = Policy()
    policy.case_gate(run)
    run.update(status="running", stage="blackbox")
    run["usage"]["requests"] = 0
    case = run["cases"][0]
    idle = threading.Event()

    def refusal(message, record=run, event=idle, **kwargs):
        with pytest.raises(PolicyError, match="^" + re.escape(message)):
            policy.authorize(record, case, event, **kwargs)

    policy.authorize(run, case, idle)
    assert run["usage"]["requests"] == 1

    cancelled = threading.Event(); cancelled.set()
    refusal("Execution is cancelled or outside black-box stage", event=cancelled)
    for status, stage in (("cancelling", "blackbox"), ("running", "report")):
        refusal("Execution is cancelled or outside black-box stage", record={**run, "status": status, "stage": stage})
    changed = copy.deepcopy(run); changed["manifest"]["notes"] = "edited"
    refusal("Run scope or model configuration changed; create a new run", record=changed)

    receipt = policy.receipts[run["id"]]
    policy.receipts[run["id"]] = (*receipt[:3], time.monotonic() - 1)
    refusal("Missing or expired execution capability")
    policy.receipts[run["id"]] = (receipt[0], digest("other"), receipt[2], receipt[3])
    refusal("Execution capability no longer matches approved artifacts")
    policy.receipts[run["id"]] = receipt

    with pytest.raises(PolicyError, match="^Unapproved case"):
        policy.authorize(run, {**case, "id": "C-999"}, idle)
    with pytest.raises(PolicyError, match="^Unapproved case"):
        policy.authorize(run, {**case, "title": "edited"}, idle)
    with pytest.raises(PolicyError, match="^Unapproved case"):
        policy.authorize(run, {**case, "hash": "0" * 64}, idle)

    run["usage"]["requests"] = run["manifest"]["budget"]["max_requests"]
    refusal("Request budget exhausted")
    run["usage"]["requests"] = 0
    run["active_seconds"] = run["manifest"]["budget"]["max_seconds"]
    refusal("Run time budget exhausted")
    run["active_seconds"] = 0

    policy.revoke(run["id"])
    refusal("Missing or expired execution capability")
    policy.revoke("never-issued")


def test_authorize_in_a_live_run_binds_requests_to_the_sealed_case(run):
    policy = Policy()
    record = live(run)
    record["manifest"]["allowed_requests"] = [{"method": "GET", "path": "/orders/private"}, {"method": "GET", "path": "/orders/mine"},
                                              {"method": "POST", "path": "/reset"}, {"method": "GET", "path": "/admin"}]
    record["manifest"]["auth_profiles"] = [{"id": "alice", "model_selectable": True}, {"id": "bob", "model_selectable": True}]
    rehash_manifest(record)
    case = record["cases"][0]
    case.update(identity="alice", designed_by="model", steps=[{"method": "GET", "path": "/orders/mine"}], reset={"method": "POST", "path": "/reset"},
                allowed_requests=[{"method": "GET", "path": "/orders/private", "identity": "bob"}])
    reseal(record)
    policy.case_gate(record)
    record.update(status="running", stage="blackbox")
    record["usage"]["requests"] = 0
    idle = threading.Event()

    def refusal(message, **kwargs):
        with pytest.raises(PolicyError, match="^" + re.escape(message)):
            policy.authorize(record, case, idle, **kwargs)

    # A model-designed case needs the operator's approval of exactly this sealed case set.
    refusal("Model-designed cases need the operator's approval of this sealed case set", identity="alice")
    record["case_approval"] = {"receipt": "other"}
    refusal("Model-designed cases need the operator's approval of this sealed case set", identity="alice")
    record["case_approval"] = {"receipt": record["gate_receipts"]["cases"]}

    policy.authorize(record, case, idle, identity="alice")
    policy.authorize(record, case, idle, method="get", path="/orders/private", identity="alice")
    policy.authorize(record, case, idle, identity="bob")
    assert record["usage"]["requests"] == 3
    # No executor sends a case's steps or reset fields, so listing a request there permits nothing.
    refusal("Request is not a step in the sealed test case", method="GET", path="/orders/mine", identity="alice")
    refusal("Request is not a step in the sealed test case", method="POST", path="/reset", identity="alice")
    refusal("Request method and exact path were not authorized in run scope", method="GET", path="/orders/private/1", identity="alice")
    refusal("Request method and exact path were not authorized in run scope", method="DELETE", path="/orders/private", identity="alice")
    refusal("Request is not a step in the sealed test case", method="GET", path="/admin", identity="alice")
    refusal("Identity is outside the sealed case scope", identity="carol")
    refusal("Identity is outside the sealed case scope")


def test_threat_gate_reads_each_optional_field_by_its_exact_name(run):
    policy = Policy()

    def passes(change):
        record = copy.deepcopy(run)
        change(record, record["threat_model"])
        reseal(record)
        policy.threat_gate(record)
        return record

    # Absent lists read as empty; a requirement without threats is derived and allowed.
    passes(lambda r, tm: tm.pop("standards"))
    passes(lambda r, tm: tm["requirements"][0].pop("standard_ids"))
    passes(lambda r, tm: tm["requirements"].append({"id": "R-D", "statement": "s", "source": "model", "source_kind": "derived"}))
    # A threat may reference every asset and every dataflow, and a requirement every threat: the subset checks are inclusive.
    passes(lambda r, tm: tm["threats"][0].update(asset_ids=["user", "orders", "agent"]))
    passes(lambda r, tm: tm["threats"][0].update(dataflow_ids=[f["id"] for f in tm["dataflows"]]))
    passes(lambda r, tm: tm["threats"][0].pop("dataflow_ids", None))
    passes(lambda r, tm: tm["requirements"][0].update(threat_ids=["T-001", "T-002"]))
    # An operator requirement with a threat mapped to it passes.
    passes(lambda r, tm: (tm["threats"][0].update(requirement_id="R-OP"),
                          tm["requirements"].append({"id": "R-OP", "statement": "s", "source": "operator", "source_kind": "operator", "threat_ids": ["T-001"], "standard_ids": []})))
    # The catalog version is checked once, against the run's frozen manifest, before any identifier is resolved.
    stale = copy.deepcopy(run); stale["catalog_manifest"] = {"schema_version": 1}; stale["threat_model"]["standards"] = []
    for requirement in stale["threat_model"]["requirements"]:
        requirement["standard_ids"] = []
    reseal(stale)
    refused(policy.threat_gate, stale, "Catalog version differs from the run's frozen reference data")
    missing = copy.deepcopy(run); del missing["threat_model"]["requirements"]; reseal(missing)
    refused(policy.threat_gate, missing, "Threat model requires unique security requirement objects")
    bad_flow = copy.deepcopy(run); bad_flow["threat_model"]["threats"][0]["dataflow_ids"] = ["DF-UNKNOWN"]; reseal(bad_flow)
    refused(policy.threat_gate, bad_flow, "Threat references unknown dataflow")


def test_case_gate_reads_each_optional_field_by_its_exact_name(run):
    policy = Policy()

    def passes(change, base=None):
        record = copy.deepcopy(base or run)
        change(record, record["cases"][0])
        reseal(record)
        policy.case_gate(record)
        return record

    passes(lambda r, c: c.pop("preconditions"))
    passes(lambda r, c: c.pop("repetitions"))
    passes(lambda r, c: c.update(repetitions=20))
    passes(lambda r, c: c.update(side_effects=True, cleanup="restore the fixture"))
    passes(lambda r, c: c.update(observation_mode="instrumented_observation"))
    for adapter in ("ai_http", "fixture", "zap", "schemathesis", "playwright", "promptfoo", "pyrit"):
        passes(lambda r, c, adapter=adapter: c.update(adapter=adapter))
    # One case may cover every automated threat when they share a requirement.
    def shared(r, c):
        r["threat_model"]["threats"][1]["requirement_id"] = "R-001"
        r["threat_model"]["requirements"][0]["threat_ids"] = ["T-001", "T-002"]
        r["cases"][2]["requirement_id"] = "R-001"
        c.update(threat_ids=["T-001", "T-002"], requirement_id="R-001")
    passes(shared)
    # A model-designed case without a request method is a GET; its headers and its preconditions' headers must be in
    # the operator's vocabulary for that method and path, read from the request's own fields.
    def vocabulary(r, c):
        r["manifest"]["allowed_requests"] = [{"method": "GET", "path": "/orders/private", "model_headers": {"Accept": ["application/json"]}},
                                             {"path": "/orders/mine", "model_headers": {"Accept-Language": ["en"]}}]
        r["manifest"].pop("auth_profiles", None)
        rehash_manifest(r)
        c.pop("method"); c.pop("preconditions")
        c.update(designed_by="model", headers={"Accept": "application/json"})
    passes(vocabulary)
    def with_precondition(r, c):
        vocabulary(r, c)
        c["preconditions"] = [{"path": "/orders/mine", "headers": {"Accept-Language": "en"}}]
    passes(with_precondition)
    def posted(r, c):
        vocabulary(r, c)
        r["manifest"]["allowed_requests"][0]["method"] = "POST"; rehash_manifest(r)
        c["method"] = "POST"
    passes(posted)
    def wrong_path(r, c):
        vocabulary(r, c)
        c["preconditions"] = [{"path": "/orders/private", "headers": {"Accept-Language": "en"}}]
    with pytest.raises(PolicyError, match="^" + re.escape(HEADER_RULE)):
        passes(wrong_path)
    # A live precondition without a method is a GET inside the declared scope; a sealed fixture profile passes.
    from vibe_audit.fixture_protocol import fixture_profile_hash
    as_live = live(copy.deepcopy(run))
    passes(lambda r, c: c["preconditions"].append({"path": "/orders/private"}), base=as_live)
    passes(lambda r, c: c.pop("preconditions"), base=as_live)
    passes(lambda r, c: c.update(fixture_profile="synthetic-web-v1", fixture_profile_hash=fixture_profile_hash("synthetic-web-v1")), base=as_live)

    def broken(change, message):
        record = copy.deepcopy(run)
        change(record, record["cases"][0])
        reseal(record)
        refused(policy.case_gate, record, message)

    broken(lambda r, c: c.pop("threat_ids"), "Case threat traceability is broken")
    broken(lambda r, c: c.pop("oracle"), "Case needs an executable oracle and observation requirements")
    # Missing threats are listed in order, comma separated.
    none = copy.deepcopy(run); none["cases"] = []
    refused(policy.case_gate, none, "Automated threats without cases: T-001, T-002")
    none["manifest"]["cases"] = [{"id": "operator-chosen"}]; rehash_manifest(none)
    policy.case_gate(none)
    assert none["gaps"][-1] == "Automated threats without a provided case were not tested: T-001, T-002"


def test_authorize_reads_each_step_and_identity_by_its_exact_name(run, monkeypatch):
    policy = Policy()
    record = live(run)
    scope = [("GET", "/orders/private"), ("POST", "/orders/private"), ("GET", "/orders/mine"), ("POST", "/reset"), ("GET", "/admin"), ("GET", "/setup"),
             ("GET", "/session"), ("GET", "/cleanup"), ("DELETE", "/orders/private"), ("GET", "/control-only"), ("GET", "/allowed-only")]
    record["manifest"]["allowed_requests"] = [{"method": method, "path": path} for method, path in scope]
    rehash_manifest(record)
    case, other = record["cases"][:2]
    case.pop("session_reset", None)
    case.update(method="POST", body={}, identity="alice", preconditions=[{"method": "POST", "path": "/reset", "identity": "dave"}, {"path": "/control-only"}],
                steps=["note", {"method": "GET"}, {"path": "/orders/mine"}], setup={"path": "/setup"}, reset=[{"method": "DELETE", "path": "/orders/private"}],
                session_reset=[{"path": "/session"}], cleanup=[{"method": "get", "path": "/cleanup"}], allowed_requests=[{"path": "/allowed-only", "identity": "frank"}])
    for key in ("method", "preconditions", "allowed_requests"):
        other.pop(key, None)
    reseal(record)
    policy.case_gate(record)
    record.update(status="running", stage="blackbox")
    record["usage"]["requests"] = 0
    idle = threading.Event()
    # The case's own method, its preconditions (a GET when they name no method) and its allowed requests are read by
    # name; each path below is reachable through one of them only.
    policy.authorize(record, case, idle, identity="alice")
    policy.authorize(record, case, idle, method="POST", path="/reset", identity="dave")
    # A request goes as the identity of the step it names: this control names none.
    policy.authorize(record, case, idle, method="GET", path="/control-only", identity=None)
    policy.authorize(record, case, idle, method="GET", path="/allowed-only", identity="frank")
    assert record["usage"]["requests"] == 4
    # The steps, setup, reset, session_reset and cleanup fields are sent by no executor, so they permit nothing.
    for method, path in (("GET", "/admin"), ("GET", "/orders/private"), ("GET", "/orders/mine"), ("GET", "/setup"),
                         ("DELETE", "/orders/private"), ("GET", "/session"), ("GET", "/cleanup")):
        with pytest.raises(PolicyError, match="^Request is not a step in the sealed test case$"):
            policy.authorize(record, case, idle, method=method, path=path, identity="alice")
    with pytest.raises(PolicyError, match="^Identity is outside the sealed case scope$"):
        policy.authorize(record, case, idle, identity="erin")
    # A case with neither preconditions nor allowed requests is authorized for its own request alone.
    policy.authorize(record, other, idle)
    with pytest.raises(PolicyError, match="^Request is not a step in the sealed test case$"):
        policy.authorize(record, other, idle, method="GET", path="/orders/mine")
    # The capability is valid up to and including its expiry instant.
    receipt = policy.receipts[record["id"]]
    monkeypatch.setattr(policy_module.time, "monotonic", lambda: receipt[3])
    policy.authorize(record, case, idle, identity="alice")
    monkeypatch.setattr(policy_module.time, "monotonic", lambda: receipt[3] + 1e-6)
    with pytest.raises(PolicyError, match="^Missing or expired execution capability$"):
        policy.authorize(record, case, idle, identity="alice")
    monkeypatch.setattr(policy_module.time, "monotonic", lambda: receipt[3] - 1)
    # A live manifest that declares no requests authorizes none.
    record["manifest"].pop("allowed_requests"); rehash_manifest(record)
    policy.receipts[record["id"]] = (record["manifest_hash"], *receipt[1:])
    with pytest.raises(PolicyError, match="^Request method and exact path were not authorized in run scope$"):
        policy.authorize(record, case, idle, identity="alice")
