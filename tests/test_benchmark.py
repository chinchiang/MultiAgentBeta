import asyncio
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from vibe_audit.benchmark import ARMS, DEFAULT_DATASET, LIVE_STEP_TOKENS, BenchmarkError, compute_metrics, load_dataset, run_benchmark, schedule, traditional_ast


def test_synthetic_experiment_has_paired_equal_caps_and_no_efficacy_claim(tmp_path):
    result = run_benchmark(output_dir=tmp_path, repetitions=2)
    assert len(result["records"]) == 2 * 2 * len(ARMS)
    assert result["status"] == "completed"
    assert result["efficacy_status"] == "not_established"
    assert all(row["metrics"] is None and row["preview_metrics"] is not None for row in result["records"])
    assert len({_budget_key(row["budget"]) for row in result["records"]}) == 1
    assert all(not row["efficacy_eligible"] for row in result["summary"]["paired_comparisons"])
    assert (tmp_path / "report.json").exists()
    independent = next(row for row in result["records"] if row["arm"] == "heterogeneous_independent")
    assert len({item["input_hash"] for item in independent["observations"]}) == 1
    debate = next(row for row in result["records"] if row["arm"] == "debate")
    assert debate["observations"][-1]["input_hash"] != debate["observations"][0]["input_hash"]


def _budget_key(budget):
    return json.dumps(budget, sort_keys=True)


def test_metrics_cover_common_miss_minority_and_unknown_adjudication():
    gold = {"positive_ids": ["one", "two", "missed"], "negative_ids": ["false"]}
    metrics = compute_metrics(["one", "false"], ["one"], [["one", "false"], ["two"], []], gold, True)
    assert metrics["precision"] == .5
    assert metrics["recall"] == pytest.approx(1 / 3)
    assert metrics["common_miss_rate"] == pytest.approx(1 / 3)
    assert metrics["minority_retention"] == .5
    assert metrics["reproduce_rate"] == 1
    unknown = compute_metrics(["new-unreviewed"], [], [], gold, False)
    assert unknown["precision"] is None
    assert unknown["unadjudicated_ids"] == ["new-unreviewed"]


# Both test samples call eval in app.py, and command-injection is a decoy in one and a true issue in the other (#247): an
# answer naming the eval as a weakness too would score a false positive there and a free true positive here.
AST_ONLY_RULE = "An issue an AST rule reports is reported only as its rule:file:line, never also as a weakness."


@pytest.mark.parametrize("sample", [s for p in load_dataset(DEFAULT_DATASET)["projects"] for s in p["samples"]], ids=lambda s: s["id"])
def test_every_sample_asks_for_an_issue_an_ast_rule_reports_only_by_its_locator(sample):
    assert AST_ONLY_RULE in sample["input"]["issue_id_convention"]["format"]


@pytest.mark.parametrize("sample", [s for p in load_dataset(DEFAULT_DATASET)["projects"] for s in p["samples"]], ids=lambda s: s["id"])
def test_every_gold_id_of_the_bundled_dataset_can_be_named_from_its_input(sample):
    # A live model sees only the input, so a gold ID it cannot name is a miss no answer could avoid.
    gold = sample["gold"]["positive_ids"] + sample["gold"]["negative_ids"]
    found = set(traditional_ast(sample["input"])["finding_ids"])
    convention = sample["input"]["issue_id_convention"]
    slugs = set()
    for issue in gold:
        if issue.startswith("ast:"):
            assert issue in found
        else:
            scenario, slug = issue.split(":")
            assert scenario == sample["input"]["scenario"] and slug in convention["weakness_slugs"]
            slugs.add(slug)
    # Every class a model may name is labeled, so a valid name never leaves precision undefined; the list mixes true issues
    # and decoys, so it names classes, not answers.
    decoys = {issue.split(":")[1] for issue in sample["gold"]["negative_ids"] if not issue.startswith("ast:")}
    assert set(convention["weakness_slugs"]) == slugs and decoys


@pytest.mark.parametrize("sample", [s for p in load_dataset(DEFAULT_DATASET)["projects"] if p["split"] == "test" for s in p["samples"]],
                         ids=lambda s: s["id"])
def test_every_test_sample_holds_issues_the_ast_baseline_misses_and_decoys(sample):
    # Every model found the eval and one authorization flaw (2026-12-26), so arms tie unless some issues need reading the code.
    found = set(traditional_ast(sample["input"])["finding_ids"])
    beyond_ast = [issue for issue in sample["gold"]["positive_ids"] if issue not in found]
    assert len(beyond_ast) >= 3
    assert len(sample["gold"]["negative_ids"]) >= 3


def test_the_test_samples_swap_true_issues_and_decoys():
    # A class that is real in one test sample is a decoy in another, so naming a class without reading the code is not enough.
    samples = [s for p in load_dataset(DEFAULT_DATASET)["projects"] if p["split"] == "test" for s in p["samples"]]
    def slugs(sample, kind):
        return {issue.split(":")[1] for issue in sample["gold"][kind] if not issue.startswith("ast:")}
    first, second = samples
    assert slugs(first, "positive_ids") & slugs(second, "negative_ids")
    assert slugs(second, "positive_ids") & slugs(first, "negative_ids")


def test_a_true_issue_two_reviews_found_and_the_final_answer_dropped_is_measured():
    # run11: two of three reviewers found open-redirect and the arbiter dropped it; minority_retention counts only
    # issues exactly one review found, so only recall moved.
    gold = {"positive_ids": ["one", "two", "missed"], "negative_ids": ["false"]}
    reviews = [["one", "two"], ["two"], ["one", "false"]]
    metrics = compute_metrics(["one"], [], reviews, gold, True)
    # Found by some review: one and two. Still in the final answer: one.
    assert metrics["supported_retention"] == .5
    assert metrics["dropped_supported_ids"] == ["two"]
    assert metrics["minority_retention"] is None


def test_retention_waits_for_review_findings_nobody_has_adjudicated():
    # "maybe" could be a true issue one review found and the final answer dropped; until it is adjudicated the
    # retention metrics would only look complete, as precision does with an unadjudicated final finding.
    gold = {"positive_ids": ["one", "two"], "negative_ids": ["false"]}
    metrics = compute_metrics(["one", "two"], [], [["one", "maybe"], ["two"], ["one"]], gold, True)
    assert metrics["supported_retention"] is None
    assert metrics["minority_retention"] is None
    assert metrics["review_unadjudicated_ids"] == ["maybe"]
    assert metrics["unadjudicated_ids"] == []
    assert metrics["precision"] == 1.0


def test_an_adjudicated_alias_counts_as_the_gold_issue_it_names():
    # Adjudication adds "semgrep:sqli" to positive_ids as another name for "sqli"; one issue must not score as two.
    gold = {"positive_ids": ["semgrep:sqli", "sqli", "other"], "negative_ids": ["false"]}
    aliases = {"semgrep:sqli": "sqli"}
    metrics = compute_metrics(["sqli"], ["semgrep:sqli"], [["semgrep:sqli", "sqli"], ["sqli"], ["other"]], gold, True, aliases)
    assert (metrics["tp"], metrics["fn"], metrics["recall"]) == (1, 1, .5)
    assert metrics["supported_retention"] == .5
    assert metrics["dropped_supported_ids"] == ["other"]
    assert metrics["minority_positive_ids"] == ["other"]
    assert metrics["reproduce_rate"] == 1.0
    # Only the alias is in the final answer: the issue is still kept.
    alias_only = compute_metrics(["semgrep:sqli", "other"], [], [["sqli"], ["other"]], gold, True, aliases)
    assert alias_only["recall"] == 1.0 and alias_only["supported_retention"] == 1.0 and alias_only["dropped_supported_ids"] == []
    assert alias_only["unadjudicated_ids"] == []


def test_an_adjudicated_alias_of_a_decoy_counts_as_one_false_positive():
    # matches_negative adds "bandit:b307" to negative_ids as another name for the decoy "safe-eval".
    gold = {"positive_ids": ["sqli"], "negative_ids": ["bandit:b307", "safe-eval"]}
    aliases = {"bandit:b307": "safe-eval"}
    both = compute_metrics(["sqli", "bandit:b307", "safe-eval"], [], [["sqli"], ["sqli"]], gold, True, aliases)
    assert (both["tp"], both["fp"], both["precision"]) == (1, 1, .5)
    alias_only = compute_metrics(["sqli", "bandit:b307"], [], [["sqli"], ["sqli", "bandit:b307"]], gold, True, aliases)
    assert (alias_only["fp"], alias_only["precision"]) == (1, .5)
    assert alias_only["unadjudicated_ids"] == [] and alias_only["review_unadjudicated_ids"] == []
    assert alias_only["supported_retention"] == 1.0


def test_the_summary_reports_how_much_of_what_reviews_found_each_arm_kept():
    arms = run_benchmark(repetitions=3)["summary"]["arms"]
    # The union keeps everything a review found; the synthetic debate is built to drop some; one review has nothing to compare.
    assert arms["heterogeneous_independent"]["preview_metrics"]["supported_retention"] == 1.0
    assert arms["debate"]["preview_metrics"]["supported_retention"] < 1.0
    assert arms["single_a"]["preview_metrics"]["supported_retention"] is None


def test_family_split_prevents_fork_leakage(tmp_path):
    dataset = load_dataset(DEFAULT_DATASET)
    dataset["projects"][-1]["family"] = dataset["projects"][0]["family"]
    path = tmp_path / "leak.json"
    path.write_text(json.dumps(dataset), encoding="utf-8")
    with pytest.raises(BenchmarkError, match="cannot cross"):
        load_dataset(path)


def test_real_gold_without_named_reviewers_or_evidence_is_rejected(tmp_path):
    data = load_dataset(DEFAULT_DATASET)
    gold = data["projects"][0]["samples"][0]["gold"]
    gold["human_reviewed"] = True
    path = tmp_path / "unreviewed.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(BenchmarkError, match="two independent"):
        load_dataset(path)
    gold.update(human_reviewed=False, oracle_evidence=[])
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(BenchmarkError, match="evidence"):
        load_dataset(path)


def test_budget_exhaustion_never_becomes_a_clean_completed_arm():
    report = run_benchmark(repetitions=1, budget={"max_tokens": 1, "max_requests": 1, "max_model_calls": 1, "max_seconds": 1})
    models = [row for row in report["records"] if row["arm"] != "traditional"]
    assert all(row["status"] == "blocked" for row in models)
    assert all(not row["finding_ids"] for row in models)
    assert report["status"] == "incomplete"


def test_a_round_limit_below_one_jobs_allocation_starts_no_job():
    # The default budget gives every job 12000 tokens, so a round limit of 11999 cannot hold even the first job.
    report = run_benchmark(repetitions=1, max_round_tokens=11999)
    assert len(report["records"]) == 14
    assert all(row["status"] == "blocked" and row["observations"] == [] for row in report["records"])
    assert all(row["issues"] == ["Round token limit reached"] for row in report["records"])
    assert report["status"] == "incomplete"


def test_the_round_limit_stops_the_round_at_the_first_job_that_could_pass_it():
    # Every synthetic model step is charged 600 and each job is allocated 12000. Under seed 731 the round opens with
    # single_b, single_a, single_c and debate on test-cart: before them 0, 600, 1200 and 1800 are charged, so the fourth
    # meets the 13800 limit exactly and still starts; the fifth would need 4200 + 12000.
    report = run_benchmark(repetitions=1, max_round_tokens=13800)
    stopped = [row["issues"] == ["Round token limit reached"] for row in report["records"]]
    assert stopped == [False] * 4 + [True] * 10
    assert [row["arm"] for row in report["records"][:4]] == ["single_b", "single_a", "single_c", "debate"]
    assert sum(row["usage"]["tokens"] for row in report["records"]) == 4200


def test_a_round_cancelled_before_it_starts_runs_no_job():
    cancel = threading.Event()
    cancel.set()
    report = run_benchmark(repetitions=1, cancel=cancel)
    assert len(report["records"]) == 14
    assert all(row["status"] == "blocked" and row["observations"] == [] for row in report["records"])
    assert all(row["issues"] == ["Round cancelled"] for row in report["records"])
    assert report["status"] == "incomplete"


def test_each_job_is_reported_once_as_it_ends_with_the_record_results_jsonl_keeps(tmp_path):
    seen = []
    run_benchmark(output_dir=tmp_path, repetitions=1, on_record=seen.append)
    written = [json.loads(line) for line in (tmp_path / "results.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(seen) == 14
    assert [json.loads(json.dumps(row)) for row in seen] == written


def test_a_record_callback_that_raises_changes_nothing_the_round_scores():
    def broken(record):
        raise RuntimeError("follower gone")
    plain = run_benchmark(repetitions=1)
    followed = run_benchmark(repetitions=1, on_record=broken)
    assert [(r["arm"], r["status"], r["finding_ids"], r["usage"]["tokens"]) for r in followed["records"]] == \
        [(r["arm"], r["status"], r["finding_ids"], r["usage"]["tokens"]) for r in plain["records"]]
    assert followed["summary"]["arms"] == plain["summary"]["arms"]


def test_a_round_cancelled_mid_way_keeps_and_scores_the_jobs_already_finished():
    cancel, seen = threading.Event(), []
    def follow(record):
        seen.append(record)
        if len(seen) == 3:
            cancel.set()
    report = run_benchmark(repetitions=1, cancel=cancel, on_record=follow)
    cancelled = [row["issues"] == ["Round cancelled"] for row in report["records"]]
    assert cancelled == [False] * 3 + [True] * 11
    assert all(row["status"] == "completed" and row["preview_metrics"] is not None for row in report["records"][:3])
    assert report["status"] == "incomplete"


def test_the_command_line_takes_a_round_token_limit(tmp_path):
    root = Path(__file__).resolve().parents[1]
    env = os.environ | {"PYTHONPATH": str(root / "backend")}
    done = subprocess.run([sys.executable, "-m", "vibe_audit.benchmark", "--mode", "synthetic", "--repetitions", "1",
                           "--max-round-tokens", "11999", "--output", str(tmp_path)], cwd=root, env=env,
                          capture_output=True, text=True, check=True)
    assert json.loads(done.stdout)["status"] == "incomplete"
    records = [json.loads(line) for line in (tmp_path / "results.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(records) == 14 and all(row["issues"] == ["Round token limit reached"] for row in records)


@pytest.mark.parametrize("mode", ["synthetic", "live"])
@pytest.mark.parametrize("limit", [0, -1, True, 1.5, "12000"])
def test_a_round_limit_must_be_a_positive_integer(mode, limit):
    async def forbidden(profile, system, payload, policy):
        raise AssertionError("the limit is checked before any model is asked")
    with pytest.raises(BenchmarkError, match="max_round_tokens"):
        run_benchmark(mode=mode, repetitions=1, profiles=_profiles(), model_policy=LOCAL, budget=ROOMY if mode == "live" else None,
                      model_runner=forbidden, max_round_tokens=limit)


def test_the_command_line_refuses_a_round_limit_that_is_not_positive(tmp_path):
    root = Path(__file__).resolve().parents[1]
    env = os.environ | {"PYTHONPATH": str(root / "backend")}
    done = subprocess.run([sys.executable, "-m", "vibe_audit.benchmark", "--mode", "synthetic", "--repetitions", "1",
                           "--max-round-tokens", "0", "--output", str(tmp_path)], cwd=root, env=env, capture_output=True, text=True)
    assert done.returncode != 0 and "max_round_tokens must be a positive integer" in done.stderr
    assert not (tmp_path / "results.jsonl").exists()


def test_a_record_callback_that_edits_its_record_changes_nothing_the_round_keeps(tmp_path):
    def meddle(record):
        record["status"] = "tampered"
        record["finding_ids"].append("callback:invented")
        record["usage"]["tokens"] = 10**9
    run_benchmark(output_dir=tmp_path / "plain", repetitions=1)
    report = run_benchmark(output_dir=tmp_path / "followed", repetitions=1, on_record=meddle)
    def kept(path):
        return [(r["arm"], r["status"], r["finding_ids"], r["usage"]["tokens"])
                for r in (json.loads(line) for line in (path / "results.jsonl").read_text(encoding="utf-8").splitlines())]
    assert kept(tmp_path / "followed") == kept(tmp_path / "plain")
    assert all(r["status"] != "tampered" and "callback:invented" not in r["finding_ids"] for r in report["records"])


def test_local_tools_are_real_while_model_arms_remain_blocked():
    report = run_benchmark(mode="local_tools", repetitions=1)
    traditional = [row for row in report["records"] if row["arm"] == "traditional"]
    assert all(not row["simulated"] and row["status"] == "completed" for row in traditional)
    assert all(row["finding_ids"] == ["ast:eval:app.py:2"] for row in traditional)
    assert all(row["status"] == "blocked" for row in report["records"] if row["arm"] != "traditional")
    assert all(row["metrics"] is None for row in report["records"])


def test_static_baseline_does_not_execute_input(tmp_path):
    marker = tmp_path / "must-not-exist"
    payload = f"open({str(marker)!r}, 'w').write('unsafe')\neval(user_input)"
    result = traditional_ast({"files": [{"path": "app.py", "content": payload}]})
    assert result["finding_ids"] == ["ast:eval:app.py:2"]
    assert not marker.exists()


def test_schedule_randomization_is_reproducible_and_pair_complete():
    dataset = load_dataset(DEFAULT_DATASET)
    first = schedule(dataset, seed=12)
    assert first == schedule(dataset, seed=12)
    assert first != schedule(dataset, seed=13)
    for pair in {job["pair_id"] for job in first}:
        assert {job["arm"] for job in first if job["pair_id"] == pair} == set(ARMS)


def _profiles():
    return {alias: {"id": "reviewer-" + alias, "role": "reviewer", "provider": "openai_compatible", "model_id": "test-" + alias,
                    "family": "family-" + alias, "endpoint": "http://127.0.0.1:9999/v1", "credential_env": "", "temperature": 0, "max_output_tokens": 1000}
            for alias in "abc"}


def test_live_runner_executes_injected_strategies_with_equal_sealed_tool_context():
    calls, tool_calls = [], []
    async def tools(input_data, budget):
        tool_calls.append(input_data)
        return traditional_ast(input_data)
    async def models(profile, system, payload, policy):
        assert "gold" not in payload
        # A step's share is at most the whole live default: debate's four steps at LIVE_STEP_TOKENS each.
        assert policy["max_tokens"] <= LIVE_STEP_TOKENS * 4
        assert "response_schema" in policy
        calls.append((profile, payload))
        return {"data": {"finding_ids": ["ast:eval:app.py:2"], "rationale": "Deterministic injected adapter test, not a real model result"},
                "usage": {"tokens": 100, "model_calls": 1}}
    report = run_benchmark(mode="live", repetitions=1, profiles=_profiles(), model_policy={"data_policy": "local_only", "allowed_model_origins": []},
                           model_runner=models, tool_runner=tools)
    assert len(tool_calls) == 2
    assert len(calls) == 26
    assert report["status"] == "completed"
    assert all(row["metrics"] is None for row in report["records"])
    for pair in {r["pair_id"] for r in report["records"]}:
        assert len({r["tool_context_hash"] for r in report["records"] if r["pair_id"] == pair}) == 1
    independent = next(r for r in report["records"] if r["arm"] == "heterogeneous_independent")
    assert len({o["input_hash"] for o in independent["observations"]}) == 1
    assert all(r["usage"]["tokens"] <= r["budget"]["max_tokens"] for r in report["records"])


LOCAL = {"data_policy": "local_only", "allowed_model_origins": []}
ROOMY = {"max_tokens": 400000, "max_seconds": 60, "max_requests": 12, "max_model_calls": 8}


def findings(*ids, tokens=10):
    from fakes import answer_with
    return answer_with({"finding_ids": list(ids), "rationale": "Fake port answer, not a real model result"}, tokens=tokens)


def test_a_live_round_limit_stops_before_the_next_job_and_skips_the_tool_context_of_samples_it_never_reaches():
    from fakes import FakePort
    tool_inputs = []
    async def tools(input_data, budget):
        tool_inputs.append(input_data)
        return traditional_ast(input_data)
    port = FakePort(answer=lambda profile, messages, schema: findings("ast:eval:app.py:2"))
    # ROOMY allocates each job 400000. The first job (single_b on test-cart) meets the 400000 limit exactly and runs;
    # its step is charged 10, so the second could pass the limit and the round stops there.
    report = run_benchmark(mode="live", repetitions=1, profiles=_profiles(), model_policy=LOCAL, budget=ROOMY,
                           model_port=port, tool_runner=tools, max_round_tokens=400000)
    stopped = [row["issues"] == ["Round token limit reached"] for row in report["records"]]
    assert stopped == [False] + [True] * 13
    assert report["records"][0]["arm"] == "single_b" and report["records"][0]["usage"]["tokens"] == 10
    assert [data["files"] for data in tool_inputs] == [load_dataset(DEFAULT_DATASET)["projects"][2]["samples"][0]["input"]["files"]]
    assert report["status"] == "incomplete"


def test_each_live_job_is_reported_once_as_it_ends_with_the_record_results_jsonl_keeps(tmp_path):
    from fakes import FakePort
    seen = []
    port = FakePort(answer=lambda profile, messages, schema: findings("ast:eval:app.py:2"))
    run_benchmark(output_dir=tmp_path, mode="live", repetitions=1, profiles=_profiles(), model_policy=LOCAL, budget=ROOMY,
                  model_port=port, on_record=seen.append)
    written = [json.loads(line) for line in (tmp_path / "results.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(seen) == 14
    assert [json.loads(json.dumps(row)) for row in seen] == written


def test_a_live_round_cancelled_mid_way_sends_nothing_more_and_keeps_the_jobs_already_finished():
    from fakes import FakePort
    cancel, seen = asyncio.Event(), []
    def follow(record):
        seen.append(record)
        if len(seen) == 2:
            cancel.set()
    port = FakePort(answer=lambda profile, messages, schema: findings("ast:eval:app.py:2"))
    report = run_benchmark(mode="live", repetitions=1, profiles=_profiles(), model_policy=LOCAL, budget=ROOMY,
                           model_port=port, cancel=cancel, on_record=follow)
    cancelled = [row["issues"] == ["Round cancelled"] for row in report["records"]]
    assert cancelled == [False] * 2 + [True] * 12
    assert all(row["status"] == "completed" for row in report["records"][:2])
    # single_b and single_a ask one step each; nothing is sent once the round is cancelled.
    assert len(port.calls) == 2
    assert report["status"] == "incomplete"


def test_a_live_round_cancelled_while_a_job_runs_lets_that_job_finish_and_starts_no_other():
    from fakes import FakePort
    cancel = asyncio.Event()
    def answer(profile, messages, schema):
        cancel.set()
        return findings("ast:eval:app.py:2")
    port = FakePort(answer=answer)
    report = run_benchmark(mode="live", repetitions=1, profiles=_profiles(), model_policy=LOCAL, budget=ROOMY, model_port=port, cancel=cancel)
    # The round opens with single_b, a one-step job: it is cancelled during that step's answer and still completes.
    assert report["records"][0]["arm"] == "single_b" and report["records"][0]["status"] == "completed"
    assert [row["issues"] == ["Round cancelled"] for row in report["records"]] == [False] + [True] * 13
    assert len(port.calls) == 1


def test_a_live_job_the_round_never_started_keeps_the_live_record_shape_and_names_the_tool_context_it_shares():
    from fakes import FakePort
    port = FakePort(answer=lambda profile, messages, schema: findings("ast:eval:app.py:2"))
    # As in the round-limit test above, only the first job (single_b on test-cart) starts.
    report = run_benchmark(mode="live", repetitions=1, profiles=_profiles(), model_policy=LOCAL, budget=ROOMY,
                           model_port=port, max_round_tokens=400000)
    started, *stopped = report["records"]
    assert all(set(row) == set(started) for row in stopped)
    cart = [row for row in stopped if row["sample_id"] == "test-cart-sample"]
    notes = [row for row in stopped if row["sample_id"] == "test-notes-sample"]
    assert len(cart) == 6 and len(notes) == 7
    # test-cart's tool context ran for the first job; test-notes' never ran, so there is nothing to name.
    assert all(row["tool_context_hash"] == started["tool_context_hash"] for row in cart)
    assert all(row["tool_context_hash"] is None for row in notes)


def test_the_default_live_runner_asks_through_the_model_port_and_charges_what_it_reports():
    from fakes import FakePort
    from vibe_audit.benchmark import MODEL_FINDINGS_SCHEMA
    port = FakePort(answer=lambda profile, messages, schema: findings("ast:eval:app.py:2"))
    report = run_benchmark(mode="live", repetitions=1, profiles=_profiles(), model_policy=LOCAL, budget=ROOMY, model_port=port)
    assert report["status"] == "completed", [r["issues"] for r in report["records"]]
    assert len(port.calls) == 26
    assert all(call["schema"] == MODEL_FINDINGS_SCHEMA and call["policy"] == LOCAL for call in port.calls)
    steps = [o["response"] for r in report["records"] for o in r["observations"] if o["model_alias"] != "traditional"]
    assert len(steps) == 26 and all((step["tokens"], step["model_calls"]) == (10, 1) for step in steps)


def test_every_live_model_is_told_to_name_an_ast_finding_only_by_its_locator():
    from fakes import FakePort
    port = FakePort(answer=lambda profile, messages, schema: findings("ast:eval:app.py:2"))
    run_benchmark(mode="live", repetitions=1, profiles=_profiles(), model_policy=LOCAL, budget=ROOMY, model_port=port)
    assert port.calls and all(AST_ONLY_RULE in json.dumps(call["messages"], ensure_ascii=False) for call in port.calls)


def test_each_live_step_records_which_of_its_attempts_got_no_answer():
    # A step that answered on its second call looked the same whether the first was empty or invalid (#246).
    from fakes import FakePort, reply
    sent = {"reviewer-b": 0}
    # b's calls in turn: empty then answered, answered at once, then empty twice; jobs run one after another.
    script = [None, "ok", "ok", None, None]
    def answer(profile, messages, schema):
        if profile["id"] != "reviewer-b":
            return findings("ast:eval:app.py:2")
        sent["reviewer-b"] += 1
        content = script[(sent["reviewer-b"] - 1) % len(script)]
        return findings("ast:eval:app.py:2") if content else reply(content=None)
    report = run_benchmark(mode="live", repetitions=1, profiles=_profiles(), model_policy=LOCAL, budget=ROOMY, model_port=FakePort(answer=answer))
    observations = [o for r in report["records"] for o in r["observations"]]
    gemini = [o["response"] for o in observations if o["model_alias"] == "b" and o["response"]["model_calls"] > 0]
    assert {tuple(step["empty_attempts"]) for step in gemini} == {(1,), (), (1, 2)}
    for step in gemini:
        empty_every_time = step["empty_attempts"] == [1, 2]
        assert (step["status"] == "blocked") == empty_every_time
        assert (step["reason"] == "Provider blocked or failed: empty_response") == empty_every_time
        assert step["model_calls"] == (1 if step["empty_attempts"] == [] else 2)
    others = [o["response"] for o in observations if o["model_alias"] in "ac" and o["response"]["model_calls"] > 0]
    assert others and all(step["empty_attempts"] == [] for step in others)
    # Nothing was asked of these, so nothing was measured: the field is absent, not an empty list.
    unasked = [o["response"] for o in observations if o["model_alias"] == "traditional" or o["response"]["model_calls"] == 0]
    assert unasked and all("empty_attempts" not in step for step in unasked)


@pytest.mark.parametrize("mode", ["synthetic", "local_tools"])
def test_a_benchmark_that_asks_no_model_records_no_empty_attempts(mode):
    # Nothing is sent in these modes, so nothing is measured: the field stays out, and the committed results with it.
    report = run_benchmark(mode=mode, repetitions=1)
    steps = [o["response"] for r in report["records"] for o in r["observations"]]
    assert steps and all("empty_attempts" not in step for step in steps)


def test_an_empty_attempt_is_kept_when_the_step_then_runs_out_of_time():
    # Gemini answering nothing and then thinking past the step's time is the case #246 is after: the timeout must not
    # erase that the first attempt was empty.
    import asyncio
    from fakes import FakePort, reply
    sent = {"b": 0}
    def answer(profile, messages, schema):
        if profile["id"] != "reviewer-b":
            return findings("ast:eval:app.py:2")
        sent["b"] += 1
        return reply(content=None) if sent["b"] == 1 else (asyncio.sleep(3600) if sent["b"] == 2 else findings("ast:eval:app.py:2"))
    report = run_benchmark(mode="live", repetitions=1, profiles=_profiles(), model_policy=LOCAL, budget=ROOMY | {"max_seconds": 4},
                           model_port=FakePort(answer=answer))
    first = next(o["response"] for r in report["records"] for o in r["observations"] if o["model_alias"] == "b")
    assert first["status"] == "blocked" and "timed out" in first["reason"]
    assert first["empty_attempts"] == [1]


def test_a_reply_with_no_completion_at_all_counts_as_an_empty_attempt():
    # LiteLLMPort raises empty_response itself when a reply has no choices (providers.py), so no content ever comes back.
    from fakes import FakePort
    from vibe_audit.providers import ProviderError
    def answer(profile, messages, schema):
        if profile["id"] == "reviewer-b":
            raise ProviderError("Provider returned no completion", code="empty_response", usage={"tokens": 900})
        return findings("ast:eval:app.py:2")
    report = run_benchmark(mode="live", repetitions=1, profiles=_profiles(), model_policy=LOCAL, budget=ROOMY, model_port=FakePort(answer=answer))
    gemini = [o["response"] for r in report["records"] for o in r["observations"] if o["model_alias"] == "b" and o["response"]["model_calls"] > 0]
    assert gemini and all(step["reason"] == "Provider blocked or failed: empty_response" for step in gemini)
    # ModelAnswers does not ask again after a provider error, so each such step is one call, and that call was empty.
    assert all((step["model_calls"], step["empty_attempts"]) == (1, [1]) for step in gemini)


def test_a_send_the_port_says_never_left_is_not_an_attempt():
    # LiteLLMPort raises "no request was sent" when the endpoint cannot be reached: measured as nothing, not as no empties.
    from fakes import FakePort
    from vibe_audit.providers import ProviderError
    def answer(profile, messages, schema):
        if profile["id"] == "reviewer-b":
            raise ProviderError("Model endpoint could not be reached; no request was sent", code="endpoint_unavailable",
                                usage={"model_calls": 1, "tokens": 0, "tokens_known": True}, sent=False)
        return findings("ast:eval:app.py:2")
    report = run_benchmark(mode="live", repetitions=1, profiles=_profiles(), model_policy=LOCAL, budget=ROOMY, model_port=FakePort(answer=answer))
    gemini = [o["response"] for r in report["records"] for o in r["observations"] if o["model_alias"] == "b"]
    assert gemini and all(step["reason"] == "Provider blocked or failed: endpoint_unavailable" for step in gemini if step["model_calls"])
    assert all("empty_attempts" not in step for step in gemini)


def test_a_step_that_failed_before_sending_anything_records_no_empty_attempts():
    from fakes import FakePort
    from vibe_audit.providers import ProviderError
    port = FakePort(answer=lambda profile, messages, schema: findings(), refuse=ProviderError("Denied before sending", code="policy_denied"))
    report = run_benchmark(mode="live", repetitions=1, profiles=_profiles(), model_policy=LOCAL, budget=ROOMY, model_port=port)
    steps = [o["response"] for r in report["records"] for o in r["observations"] if o["model_alias"] != "traditional"]
    assert port.calls == [] and steps and all(step["status"] == "blocked" for step in steps)
    assert all("empty_attempts" not in step for step in steps)


@pytest.mark.parametrize("log", [{"sends": 1, "empty": 1}, {"sends": 1, "empty": [0]}, {"sends": 1, "empty": [1, 1]},
                                 {"sends": 1, "empty": [2]}, {"sends": "1", "empty": []}, None])
def test_a_custom_runner_that_keeps_a_malformed_attempt_log_still_has_its_answer_scored(log):
    # The attempt log is the runner's to keep; one that makes no sense is dropped, never a reason to lose the answer or
    # the whole benchmark.
    async def models(profile, system, payload, policy):
        if log is None:
            policy.pop("attempt_log", None)
        else:
            policy["attempt_log"].clear()
            policy["attempt_log"].update(log)
        return {"data": {"finding_ids": ["ast:eval:app.py:2"], "rationale": "Injected runner, not a real model result"},
                # A runner's own empty_attempts in what it returns is not read: the step owns the log (#253 review), so
                # this None must neither be recorded nor turn the validated answer into a blocked step.
                "usage": {"tokens": 100, "model_calls": 1}, "empty_attempts": None}
    report = run_benchmark(mode="live", repetitions=1, profiles=_profiles(), model_policy=LOCAL, budget=ROOMY, model_runner=models,
                           tool_runner=None)
    steps = [o["response"] for r in report["records"] for o in r["observations"] if o["model_alias"] != "traditional"]
    assert steps and all(step["status"] == "completed" and "empty_attempts" not in step for step in steps)


def test_a_question_the_longest_arms_step_cannot_hold_twice_is_blocked_unsent_in_every_arm():
    from fakes import FakePort
    port = FakePort(answer=lambda profile, messages, schema: findings())
    report = run_benchmark(mode="live", repetitions=1, profiles=_profiles(), model_policy=LOCAL, budget=ROOMY | {"max_tokens": 4000}, model_port=port)
    assert port.calls == []
    steps = [o["response"] for r in report["records"] for o in r["observations"] if o["model_alias"] != "traditional"]
    assert steps and all(step["status"] == "blocked" and (step["tokens"], step["model_calls"]) == (0, 0) for step in steps)
    assert steps[0]["reason"] == "Not sent: the longest arm's step cannot hold 2 attempts of this request"


@pytest.mark.parametrize("known", [True, False])
def test_a_step_the_model_fails_is_charged_every_attempt_or_its_whole_caps_when_usage_is_unknown(known):
    from fakes import FakePort, reply
    from vibe_audit.providers import ProviderError
    def answer(profile, messages, schema):
        if len(messages) == 2:
            return reply("not json", tokens=12)
        raise ProviderError("Model refused the request", code="refusal", usage={"model_calls": 1, "tokens": 5, "tokens_known": known})
    report = run_benchmark(mode="live", repetitions=1, profiles=_profiles(), model_policy=LOCAL, budget=ROOMY, model_port=FakePort(answer=answer))
    single = next(r for r in report["records"] if r["arm"] == "single_a")
    [step] = single["observations"]
    assert step["response"]["status"] == "blocked" and step["response"]["reason"] == "Provider blocked or failed: refusal"
    assert (step["response"]["tokens"], step["response"]["model_calls"]) == ((17, 2) if known else (step["allocation"]["max_tokens"], 2))


def test_under_the_default_live_budget_every_model_step_can_hold_a_retry():
    from fakes import FakePort, reply
    def answer(profile, messages, schema):
        # Every step's first answer is invalid, so each one needs its second reservation too.
        return reply("not json") if len(messages) == 2 else findings("ast:eval:app.py:2")
    port = FakePort(answer=answer)
    report = run_benchmark(mode="live", repetitions=1, profiles=_profiles() | {"a": _profiles()["a"] | {"max_output_tokens": 3000}},
                           model_policy=LOCAL, model_port=port)
    assert report["status"] == "completed", [r["issues"] for r in report["records"]]
    steps = sum(1 for r in report["records"] for o in r["observations"] if o["model_alias"] != "traditional")
    # Two attempts at every model step.
    assert len(port.calls) == 2 * steps


def test_under_the_default_live_budget_every_model_step_can_write_a_reasoning_models_answer():
    # A reasoning model's hidden reasoning counts against its output limit; GLM spent all of 3000 before writing JSON (#238).
    limits = []
    async def models(profile, prompt, payload, policy):
        limits.append(profile["max_output_tokens"])
        return {"data": {"finding_ids": [], "rationale": "Injected adapter"}, "usage": {"tokens": 10, "model_calls": 1}}
    wide = {alias: profile | {"max_output_tokens": 32768} for alias, profile in _profiles().items()}
    run_benchmark(mode="live", repetitions=1, profiles=wide, model_policy=LOCAL, model_runner=models)
    assert len(limits) == 26 and min(limits) >= 10000


def test_under_the_default_live_budget_every_model_step_in_every_arm_gets_the_same_three_minutes():
    # GLM wrote about 150 tokens a second (2026-12-26): a 10000-token answer takes about 67 seconds, twice with a retry.
    # Every arm asks with the same output limit, so every step gets the same time too, or debate's quarter shares would
    # time out answers a single arm's whole budget lets finish.
    timeouts = []
    async def models(profile, prompt, payload, policy):
        timeouts.append(policy["timeout_seconds"])
        return {"data": {"finding_ids": [], "rationale": "Injected adapter"}, "usage": {"tokens": 10, "model_calls": 1}}
    report = run_benchmark(mode="live", repetitions=1, profiles=_profiles(), model_policy=LOCAL, model_runner=models)
    assert report["budget"]["max_seconds"] == 720
    # Each step gets three minutes, less its share of the shared tool context's latency, which is the same in every arm.
    assert len(timeouts) == 26 and min(timeouts) > 179 and max(timeouts) - min(timeouts) < 1


def test_every_step_has_room_for_a_retry_after_a_first_attempt_that_cost_its_whole_bound():
    from vibe_audit.answers import reservation, upper_bound
    from vibe_audit.benchmark import MODEL_FINDINGS_SCHEMA
    from vibe_audit.providers import MAX_ATTEMPTS
    steps = []
    async def models(profile, prompt, payload, policy):
        steps.append((profile["max_output_tokens"], prompt, payload, policy["max_tokens"]))
        return {"data": {"finding_ids": [], "rationale": "Injected adapter"}, "usage": {"tokens": 10, "model_calls": 1}}
    # Profiles that would take more output than a step can give, so every step asks with the fair limit itself.
    wide = {alias: profile | {"max_output_tokens": 32768} for alias, profile in _profiles().items()}
    run_benchmark(mode="live", repetitions=1, profiles=wide, model_policy=LOCAL, model_runner=models)
    assert steps and all(limit < 32768 for limit, *_ in steps)
    # A retry holds what the first attempt was metered at, at most its whole bound, and its own reservation.
    for limit, prompt, payload, cap in steps:
        needed = (MAX_ATTEMPTS - 1) * upper_bound(prompt, payload, MODEL_FINDINGS_SCHEMA, limit) + reservation(prompt, payload, MODEL_FINDINGS_SCHEMA, limit)
        assert needed <= cap, (limit, needed, cap)


def test_every_arm_asks_the_same_question_with_the_same_output_limit_and_room_to_retry():
    import json as jsonlib
    from fakes import FakePort, asked, reply
    def answer(profile, messages, schema):
        return reply("not json") if len(messages) == 2 else findings("ast:eval:app.py:2")
    port = FakePort(answer=answer)
    wide = {alias: profile | {"max_output_tokens": 32768} for alias, profile in _profiles().items()}
    report = run_benchmark(mode="live", repetitions=1, profiles=wide, model_policy=LOCAL, model_port=port)
    assert report["status"] == "completed", [r["issues"] for r in report["records"]]
    limits = {}
    for call in port.calls:
        limits.setdefault(jsonlib.dumps(asked(call["messages"])[1], sort_keys=True), set()).add(call["output_limit"])
    # A single-model arm's one step has the whole budget, a debate step a quarter: both still get the same limit.
    assert all(len(seen) == 1 and max(seen) < 32768 for seen in limits.values())


def test_live_missing_profiles_block_without_dispatch():
    async def forbidden(*args):
        raise AssertionError("No profile means no model dispatch")
    report = run_benchmark(mode="live", repetitions=1, model_runner=forbidden)
    assert report["status"] == "incomplete"
    assert all(r["status"] == "blocked" for r in report["records"] if r["arm"] != "traditional")


def test_live_provider_unknown_usage_reserves_allocation_and_stops_arm():
    from vibe_audit.providers import ProviderError
    async def failed(*args):
        raise ProviderError("Unknown billing", code="usage_unavailable", usage={"tokens": 0, "model_calls": 1, "tokens_known": False})
    report = run_benchmark(mode="live", repetitions=1, profiles=_profiles(), model_policy={"data_policy": "local_only"}, model_runner=failed)
    single = next(r for r in report["records"] if r["arm"] == "single_a")
    assert single["usage"]["tokens"] == single["budget"]["max_tokens"]
    assert single["status"] == "blocked"


def test_live_every_model_step_gets_equal_retry_attempts():
    from vibe_audit.providers import MAX_ATTEMPTS
    allowances = []
    async def models(profile, system, payload, policy):
        allowances.append(policy["max_model_calls"])
        return {"data": {"finding_ids": [], "rationale": "Injected adapter"}, "usage": {"tokens": 10, "model_calls": 1}}
    run_benchmark(mode="live", repetitions=1, profiles=_profiles(), model_policy={"data_policy": "local_only"}, model_runner=models)
    assert len(allowances) == 26 and min(allowances) >= MAX_ATTEMPTS
    with pytest.raises(BenchmarkError, match="attempts"):
        run_benchmark(mode="live", repetitions=1, profiles=_profiles(), model_policy={"data_policy": "local_only"}, model_runner=models,
                      budget={"max_tokens": 12000, "max_seconds": 60, "max_requests": 12, "max_model_calls": 6})


def test_completion_counts_blocked_runs_and_paired_blocked_sides():
    from vibe_audit.benchmark import summarize
    scored = {"precision": 1.0, "recall": 1.0, "common_miss_rate": 0.0, "minority_retention": 1.0, "supported_retention": 1.0, "reproduce_rate": None, "completion": 1,
              "unadjudicated_ids": []}
    usage = {"tokens": 0, "requests": 0, "model_calls": 0, "latency_seconds": 0}
    def record(arm, pair, status):
        done = status == "completed"
        return {"arm": arm, "pair_id": pair, "status": status, "metrics": None, "preview_metrics": scored if done else None,
                "usage": usage, "cost_usd": None}
    records = [record("single_a", "p1", "completed"), record("single_a", "p2", "completed"),
               record("single_b", "p1", "completed"), record("single_b", "p2", "blocked")]
    summary = summarize(records)
    # Half the single_b schedule never ran; that must lower completion, not disappear from it.
    assert summary["arms"]["single_b"]["completion"] == 0.5
    assert summary["arms"]["single_b"]["preview_metrics"]["completion"] == 0.5
    assert summary["arms"]["single_b"]["metrics"] is None
    deltas = {p["pair_id"]: p["paired_differences"] for p in summary["paired_comparisons"] if p["arm"] == "single_b"}
    assert deltas["p1"]["completion"] == 0 and deltas["p2"] == {"precision": None, "recall": None, "reproduce_rate": None, "completion": -1}


def test_arm_summary_counts_the_records_its_precision_mean_scores_and_those_with_unadjudicated_ids():
    """#263: a record naming an ID the gold does not label has precision None, so the arm's mean silently skips it."""
    from vibe_audit.benchmark import summarize
    usage = {"tokens": 0, "requests": 0, "model_calls": 0, "latency_seconds": 0}
    def record(arm, status, precision, unadjudicated):
        metrics = {"precision": precision, "recall": 0.5, "common_miss_rate": None, "minority_retention": None,
                   "supported_retention": None, "reproduce_rate": None, "completion": 1, "unadjudicated_ids": unadjudicated}
        return {"arm": arm, "pair_id": "p", "status": status, "metrics": None, "preview_metrics": metrics, "usage": usage, "cost_usd": None}
    records = [record("single_c", "completed", 0.5, []), record("single_c", "completed", 1.0, []),
               record("single_c", "completed", None, ["export.py:11:command-injection"]),
               # Unfinished: outside every mean, so outside both counts too.
               record("single_c", "incomplete", None, ["cart:mass-assignment"]),
               record("single_a", "completed", 1.0, []), record("single_a", "completed", 1.0, [])]
    arms = summarize(records)["arms"]
    assert arms["single_c"]["preview_metrics"]["precision"] == 0.75
    assert arms["single_c"]["preview_metrics"]["precision_records"] == 2
    assert arms["single_c"]["preview_metrics"]["unadjudicated_records"] == 1
    assert arms["single_a"]["preview_metrics"]["precision_records"] == 2
    assert arms["single_a"]["preview_metrics"]["unadjudicated_records"] == 0
    assert arms["single_c"]["metrics"] is None

def test_unfinished_arm_does_not_enter_quality_averages():
    async def models(profile, system, payload, policy):
        if payload["peer_reviews"]:
            raise ValueError("Adjudicator returned an invalid contract")
        return {"data": {"finding_ids": ["ast:eval:app.py:2"], "rationale": "Injected adapter"}, "usage": {"tokens": 10, "model_calls": 1}}
    report = run_benchmark(mode="live", repetitions=1, profiles=_profiles(), model_policy={"data_policy": "local_only"}, model_runner=models)
    debate = [r for r in report["records"] if r["arm"] == "debate"]
    assert all(r["status"] == "incomplete" and r["preview_metrics"]["recall"] is not None for r in debate)
    summary = report["summary"]["arms"]["debate"]["preview_metrics"]
    assert summary["recall"] is None and summary["completion"] == 0
    assert report["summary"]["arms"]["single_a"]["preview_metrics"]["recall"] is not None
    paired = [p for p in report["summary"]["paired_comparisons"] if p["arm"] == "debate"]
    assert all(p["paired_differences"]["recall"] is None and p["paired_differences"]["completion"] == -1 for p in paired)
