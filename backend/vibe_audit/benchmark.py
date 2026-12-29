"""Budget-matched, project-separated benchmark runner; synthetic results are never efficacy evidence."""
from __future__ import annotations

import argparse
import asyncio
import copy
import ast
import hashlib
import json
import random
import statistics
import time
from collections import Counter, defaultdict
from pathlib import Path

from jsonschema import validate

from .schemas import BENCHMARK_DATASET_SCHEMA, BENCHMARK_OBSERVATION_SCHEMA

ARMS = ("traditional", "single_a", "single_b", "single_c", "same_model_repeat", "heterogeneous_independent", "debate")
# The aliases of the three models a live round asks, as the arms name them.
ALIASES = ("a", "b", "c")
DEFAULT_BUDGET = {"max_tokens": 12000, "max_seconds": 60, "max_requests": 12, "max_model_calls": 6}
# The live default's tokens for each model step of the longest arm (see live_budget).
LIVE_STEP_TOKENS = 30000
# The live default's seconds for each model step of the longest arm, given to every step of every arm: a reasoning model
# wrote about 150 tokens a second, so a step with room for a 10000-token answer and its retry needs about three minutes.
LIVE_STEP_SECONDS = 180
DEFAULT_DATASET = Path(__file__).resolve().parents[2] / "benchmarks" / "synthetic-v1.json"


class BenchmarkError(ValueError):
    pass


def _digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def load_dataset(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    validate(data, BENCHMARK_DATASET_SCHEMA)
    families, project_ids, sample_ids = {}, set(), set()
    for project in data["projects"]:
        if project["id"] in project_ids:
            raise BenchmarkError("Duplicate project")
        project_ids.add(project["id"])
        if families.setdefault(project["family"], project["split"]) != project["split"]:
            raise BenchmarkError("Related projects/forks cannot cross train/validation/test splits")
        for sample in project["samples"]:
            if sample["id"] in sample_ids:
                raise BenchmarkError("Sample IDs must be globally unique")
            sample_ids.add(sample["id"])
            gold = sample["gold"]
            if set(gold["positive_ids"]) & set(gold["negative_ids"]):
                raise BenchmarkError("Gold positive/negative labels overlap")
            if data["synthetic"] and not gold["synthetic"]:
                raise BenchmarkError("Synthetic dataset cannot contain real gold claims")
            if gold["human_reviewed"] and len(set(gold["reviewers"])) < 2:
                raise BenchmarkError("Gold requires two independent named human reviewers")
            if gold["oracle_verified"] and not gold["oracle_evidence"]:
                raise BenchmarkError("Oracle verification requires evidence references")
            for responses in sample["responses"].values():
                for response in responses:
                    validate(response, BENCHMARK_OBSERVATION_SCHEMA)
    return data


def schedule(dataset, repetitions=3, seed=731, split="test"):
    if not 1 <= repetitions <= 100 or split not in {"train", "validation", "test"}:
        raise BenchmarkError("Invalid repetition count or split")
    rng = random.Random(seed)  # noqa: S311  (seeded so that a sample can be reproduced, not a secret)
    jobs = []
    for project in dataset["projects"]:
        if project["split"] != split:
            continue
        for sample in project["samples"]:
            for repetition in range(repetitions):
                arm_order = list(ARMS)
                rng.shuffle(arm_order)
                for arm in arm_order:
                    jobs.append({"project_id": project["id"], "sample_id": sample["id"], "repetition": repetition,
                                 "arm": arm, "pair_id": f"{project['id']}/{sample['id']}/{repetition}"})
    if not jobs:
        raise BenchmarkError("No projects in the requested split")
    return jobs


def arm_steps(arm):
    if arm == "traditional":
        return [("traditional", "independent")]
    if arm.startswith("single_"):
        return [(arm[-1], "independent")]
    if arm == "same_model_repeat":
        return [("a", "independent")] * 3
    if arm == "heterogeneous_independent":
        return [(model, "independent") for model in ALIASES]
    if arm == "debate":
        return [(model, "independent") for model in ALIASES] + [("debate", "debate")]
    raise BenchmarkError("Unknown benchmark arm")


def _blocked(reason):
    return {"finding_ids": [], "reproduced_ids": [], "status": "blocked", "tokens": 0, "requests": 0,
            "model_calls": 0, "latency_seconds": 0, "cost_usd": None, "reason": reason}


def traditional_ast(input_data):
    """Real, intentionally narrow static baseline: parse supplied Python, never execute it."""
    start = time.perf_counter()
    findings = []
    files = input_data.get("files", [])
    if len(files) > 100 or sum(len(f.get("content", "")) for f in files) > 1_000_000:
        return _blocked("Builtin AST baseline source bounds exceeded")
    for file in files:
        if not file["path"].endswith(".py"):
            continue
        try:
            tree = ast.parse(file["content"])
        except (SyntaxError, ValueError, MemoryError, RecursionError):
            return {**_blocked("Python parsing failed; no clean result inferred"), "status": "incomplete"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
                findings.append(f"ast:{node.func.id}:{file['path']}:{node.lineno}")
    return {"finding_ids": sorted(set(findings)), "reproduced_ids": [], "status": "completed", "tokens": 0,
            "requests": 0, "model_calls": 0, "latency_seconds": time.perf_counter() - start, "cost_usd": 0.0,
            "reason": "Actual stdlib Python AST heuristic; no data-flow proof, target execution or dynamic reproduction"}


def compute_metrics(final_ids, reproduced_ids, independent_reviews, gold, completed, aliases=None):
    # A matches_positive (matches_negative) adjudication keeps its finding ID in positive_ids (negative_ids) as another
    # name for a gold issue (decoy); counting the two names apart would score one as two, so every ID is first read as
    # the gold ID it names.
    aliases = aliases or {}
    def canonical(ids):
        return {aliases.get(f, f) for f in ids}
    final_ids, reproduced_ids = canonical(final_ids), canonical(reproduced_ids)
    independent_reviews = [canonical(review) for review in independent_reviews]
    predicted, positive, negative = set(final_ids), canonical(gold["positive_ids"]), set(gold["negative_ids"])
    tp, fp, fn = len(predicted & positive), len(predicted & negative), len(positive - predicted)
    unknown = predicted - positive - negative
    supports = Counter(f for review in independent_reviews for f in set(review))
    minority = {f for f, support in supports.items() if support == 1 and f in positive}
    # A finding a review raised that the gold does not label yet may be a true issue: retention waits for its verdict.
    review_unknown = set(supports) - positive - negative
    # Every true issue some independent review found, however many: a final answer that drops one loses a real finding.
    supported = {f for f in supports if f in positive} if len(independent_reviews) >= 2 else set()
    common_missed = positive - set(supports) if len(independent_reviews) >= 2 else None
    return {"tp": tp, "fp": fp, "fn": fn, "unadjudicated_ids": sorted(unknown),
            "precision": tp / (tp + fp) if tp + fp and not unknown else None,
            "recall": tp / len(positive) if positive else None,
            "common_miss_rate": len(common_missed) / len(positive) if common_missed is not None and positive else None,
            "common_missed_ids": sorted(common_missed) if common_missed is not None else None,
            "minority_retention": len(minority & predicted) / len(minority) if minority and len(independent_reviews) >= 2 and not review_unknown else None,
            "minority_positive_ids": sorted(minority) if len(independent_reviews) >= 2 else [],
            "supported_retention": len(supported & predicted) / len(supported) if supported and not review_unknown else None,
            "dropped_supported_ids": sorted(supported - predicted),
            "review_unadjudicated_ids": sorted(review_unknown),
            "reproduce_rate": len(set(reproduced_ids) & predicted & positive) / tp if tp else None,
            "completion": int(completed)}


def _gold_eligible(gold):
    """Whether a sample's gold can back efficacy metrics: real, reviewed by two people, and oracle verified with evidence."""
    return (not gold["synthetic"] and gold["human_reviewed"] and len(set(gold["reviewers"])) >= 2 and gold["oracle_verified"]
            and bool(gold["oracle_evidence"]))


def run_job(job, sample, budget, mode):
    start = time.perf_counter()
    consumed = {"tokens": 0, "requests": 0, "model_calls": 0, "latency_seconds": 0.0}
    steps, reviews, final, reproduced, observations, issues = arm_steps(job["arm"]), [], set(), set(), [], []
    counters = Counter()
    for index, (model, phase) in enumerate(steps):
        # Identical initial input, no gold, and no peer outputs in any independent audit.
        view = {"input": sample["input"], "peer_reviews": reviews if phase == "debate" else []}
        step_cap = {"tokens": budget["max_tokens"] // len(steps), "requests": budget["max_requests"] // len(steps),
                    "model_calls": budget["max_model_calls"] // len(steps), "latency_seconds": budget["max_seconds"] / len(steps)}
        if time.perf_counter() - start > budget["max_seconds"]:
            response = _blocked("Measured wall-time budget exhausted")
        elif mode == "synthetic":
            fixtures = sample["responses"].get(model, [])
            offset = job["repetition"] + counters[model]
            response = dict(fixtures[offset % len(fixtures)]) if fixtures else _blocked("Missing declared synthetic response")
        elif model == "traditional":
            response = traditional_ast(sample["input"])
        else:
            response = _blocked("Real model benchmark blocked: no authorized provider execution adapter and human-adjudicated gold configured")
        counters[model] += 1
        validate(response, BENCHMARK_OBSERVATION_SCHEMA)
        over = [key for key in consumed if response[key] > step_cap[key]]
        if over:
            # Fixture reservations are rejected before accepting outputs. No live calls occur in this runner.
            issues.append("Step allocation exceeded: " + ",".join(over))
            response = _blocked(issues[-1])
        for key in consumed:
            consumed[key] += response[key]
        if response["status"] != "completed":
            issues.append(response.get("reason", response["status"]))
        else:
            if phase == "independent":
                reviews.append(list(response["finding_ids"]))
                final.update(response["finding_ids"])
            else:
                final = set(response["finding_ids"])
            reproduced.update(response["reproduced_ids"])
        observations.append({"step": index, "model_alias": model, "phase": phase, "allocation": step_cap,
                             "input_hash": _digest(view), "sealed_output_hash": _digest(response), "response": response,
                             "simulated": mode == "synthetic"})
    completed = not issues and len(observations) == len(steps)
    gold = sample["gold"]
    eligible = _gold_eligible(gold)
    computed = compute_metrics(final, reproduced, reviews, gold, completed)
    real_model_arm = job["arm"] != "traditional" and mode != "synthetic"
    blocked = real_model_arm or all(o["response"]["status"] == "blocked" for o in observations)
    valid_efficacy = eligible and mode != "synthetic" and not blocked and completed
    costs = [o["response"]["cost_usd"] for o in observations]
    return job | {"status": "blocked" if blocked else "completed" if completed else "incomplete",
                  "budget": budget.copy(), "usage": consumed, "measured_wall_seconds": time.perf_counter() - start,
                  "cost_usd": sum(costs) if all(c is not None for c in costs) else None,
                  "observations": observations, "finding_ids": sorted(final), "reproduced_ids": sorted(reproduced & final),
                  "metrics": computed if valid_efficacy else None,
                  "preview_metrics": computed if not blocked else None, "gold_eligible": eligible,
                  "simulated": mode == "synthetic", "issues": issues,
                  "limitation": None if valid_efficacy else "No efficacy claim: synthetic, unreviewed gold or unavailable real model execution"}


def summarize(records):
    arms = {}
    for arm in ARMS:
        rows = [r for r in records if r["arm"] == arm]
        # Completion counts every scheduled run: a blocked or unfinished one is not completed, not absent.
        completion = statistics.mean(int(r["status"] == "completed") for r in rows) if rows else None
        def mean_metrics(field):
            scored = [r for r in rows if r[field] is not None]
            if not scored:
                return None
            # An unfinished run's partial findings would skew the arm; only completion counts every scored run.
            finished = [r[field] for r in scored if r["status"] == "completed"]
            means = {key: statistics.mean(values) if (values := [i[key] for i in finished if i[key] is not None]) else None
                     for key in ["precision", "recall", "common_miss_rate", "minority_retention", "supported_retention", "reproduce_rate"]}
            # A record has no precision when it names an ID the gold does not label or when it has no TP and no FP, and the
            # mean above skips it: say how many it scored and how many carry such IDs, or a mean over part of the arm reads
            # as one over all of it (#264).
            counts = {"precision_records": sum(i["precision"] is not None for i in finished),
                      "unadjudicated_records": sum(bool(i["unadjudicated_ids"]) for i in finished)}
            return means | counts | {"completion": completion}
        arms[arm] = {"scheduled": len(rows), "completed": sum(r["status"] == "completed" for r in rows),
                     "blocked": sum(r["status"] == "blocked" for r in rows), "completion": completion,
                     "metrics": mean_metrics("metrics"),
                     "preview_metrics": mean_metrics("preview_metrics"),
                     "tokens": sum(r["usage"]["tokens"] for r in rows),
                     "requests": sum(r["usage"]["requests"] for r in rows),
                     "model_calls": sum(r["usage"]["model_calls"] for r in rows),
                     "latency_seconds": sum(r["usage"]["latency_seconds"] for r in rows),
                     "cost_usd": sum(r["cost_usd"] for r in rows) if all(r["cost_usd"] is not None for r in rows) else None}
    by_pair = defaultdict(dict)
    for row in records:
        by_pair[row["pair_id"]][row["arm"]] = row
    paired = []
    for pair_id, members in by_pair.items():
        reference = members.get("single_a")
        if not reference:
            continue
        for arm, row in members.items():
            if arm == "single_a":
                continue
            efficacy = row["metrics"] is not None and reference["metrics"] is not None
            left, right = row["metrics"] or row["preview_metrics"], reference["metrics"] or reference["preview_metrics"]
            finished = row["status"] == reference["status"] == "completed"
            delta = {k: left[k] - right[k] if left and right and finished and left[k] is not None and right[k] is not None else None
                     for k in ["precision", "recall", "reproduce_rate"]}
            # Completion compares statuses, so a blocked side still counts instead of erasing the comparison.
            delta["completion"] = int(row["status"] == "completed") - int(reference["status"] == "completed")
            paired.append({"pair_id": pair_id, "arm": arm, "reference": "single_a", "efficacy_eligible": efficacy,
                           "paired_differences": delta})
    return {"arms": arms, "paired_comparisons": paired,
            "inference": "No superiority or bias-reduction inference. Paired differences are descriptive; repeated samples are not independent projects."}


def _check_round_limit(max_round_tokens):
    """A round limit is None or a positive integer, like every budget limit."""
    if max_round_tokens is not None and (type(max_round_tokens) is not int or max_round_tokens <= 0):
        raise BenchmarkError("max_round_tokens must be a positive integer or None")


def _stop_reason(cancel, records, budget, max_round_tokens):
    """Why the round starts no more jobs, or None: it was cancelled, or one more job, charged its whole token
    allocation, could take it past its limit."""
    if cancel is not None and cancel.is_set():
        return "Round cancelled"
    if max_round_tokens is not None and sum(r["usage"]["tokens"] for r in records) + budget["max_tokens"] > max_round_tokens:
        return "Round token limit reached"
    return None


def _unstarted(job, sample, budget, reason, *, simulated):
    """A scheduled job the round stopped before it began: nothing asked, nothing charged, nothing scored."""
    gold = sample["gold"]
    eligible = _gold_eligible(gold)
    return job | {"status": "blocked", "budget": budget.copy(),
                  "usage": {"tokens": 0, "requests": 0, "model_calls": 0, "latency_seconds": 0.0}, "measured_wall_seconds": 0.0,
                  "cost_usd": None, "observations": [], "finding_ids": [], "reproduced_ids": [], "metrics": None,
                  "preview_metrics": None, "gold_eligible": eligible, "simulated": simulated, "issues": [reason],
                  "limitation": "Not started: " + reason}


def _report_record(on_record, record):
    """Hand a finished job to the round's follower, if any. The follower gets its own copy, and one that fails or edits
    what it is given must not change what the round scores."""
    if on_record is None:
        return
    try:
        on_record(copy.deepcopy(record))
    except Exception:  # noqa: BLE001 (the follower only displays progress; the record is kept and scored regardless)
        pass


def run_benchmark(dataset_path=DEFAULT_DATASET, output_dir=None, *, mode="synthetic", repetitions=3, seed=731, split="test", budget=None,
                  profiles=None, model_policy=None, tool_runner=None, model_runner=None, model_port=None, max_round_tokens=None, cancel=None, on_record=None):
    if mode not in {"synthetic", "local_tools", "live"}:
        raise BenchmarkError("Unknown benchmark mode")
    _check_round_limit(max_round_tokens)
    if mode == "live":
        return asyncio.run(run_live_benchmark(dataset_path, output_dir, repetitions=repetitions, seed=seed, split=split,
                                             budget=budget, profiles=profiles, model_policy=model_policy,
                                             tool_runner=tool_runner, model_runner=model_runner, model_port=model_port,
                                             max_round_tokens=max_round_tokens, cancel=cancel, on_record=on_record))
    budget = dict(DEFAULT_BUDGET if budget is None else budget)
    if set(budget) != set(DEFAULT_BUDGET) or any(not isinstance(v, int) or v <= 0 for v in budget.values()):
        raise BenchmarkError("All four positive integer budget limits are required")
    dataset = load_dataset(dataset_path)
    jobs = schedule(dataset, repetitions, seed, split)
    samples = {s["id"]: s for p in dataset["projects"] for s in p["samples"]}
    records = []
    for job in jobs:
        sample = samples[job["sample_id"]]
        if stop := _stop_reason(cancel, records, budget, max_round_tokens):
            record = _unstarted(job, sample, budget, stop, simulated=mode == "synthetic")
        else:
            record = run_job(job, sample, budget, mode)
        records.append(record)
        _report_record(on_record, record)
    report = {"schema_version": 1, "dataset_id": dataset["id"], "dataset_hash": _digest(dataset),
              "mode": mode, "seed": seed, "split": split, "repetitions": repetitions, "budget": budget,
              "protocol": "Identical per-arm caps; token/request/call/time budget divided evenly across steps, not multiplied by agent count. Actual spend may differ.",
              "status": "incomplete" if any(r["status"] != "completed" for r in records) else "completed",
              "efficacy_status": "not_established", "schedule": jobs, "records": records, "summary": summarize(records),
              "limitations": ["Bundled gold and model responses are synthetic and await independent human review.",
                              "Real provider effects are blocked until authorized execution adapters, provider manifests and reviewed oracle labels are supplied.",
                              "Builtin AST baseline is a narrow real traditional heuristic, not Semgrep/CodeQL or comprehensive SAST.",
                              "Cost null means unavailable; synthetic fixture costs are not actual billing.",
                              "Project-family split blocks related forks across splits, but cannot rule out unknown model training contamination."]}
    if output_dir is not None:
        destination = Path(output_dir)
        destination.mkdir(parents=True, exist_ok=True)
        (destination / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        (destination / "results.jsonl").write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in records), encoding="utf-8")
    return report


MODEL_FINDINGS_SCHEMA = {"type": "object", "additionalProperties": False, "required": ["finding_ids", "rationale"],
                         "properties": {"finding_ids": {"type": "array", "maxItems": 200, "uniqueItems": True,
                                                        "items": {"type": "string", "maxLength": 300}},
                                        "rationale": {"type": "string", "maxLength": 30000}}}


class _StepUnsent(Exception):
    """A step no arm could ask with room for its retries, stopped before anything is sent."""


class _AttemptLog:
    """The port a step asks through, noting in the step's attempt log which of its sends, counted from 1, got no answer.

    ModelAnswers keeps no events for an answer outside a run, so a step that answered on its second call would otherwise
    look the same whether its first reply was empty or did not validate (#246)."""

    def __init__(self, port, log):
        self.port, self.log = port, log

    def check(self, profile, policy):
        return self.port.check(profile, policy)

    async def send(self, profile, messages, **kwargs):
        from .answers import no_answer
        from .providers import ProviderError
        self.log["sends"] += 1
        try:
            result = await self.port.send(profile, messages, **kwargs)
        except ProviderError as exc:
            if exc.sent is False:
                # The port knows nothing left the controller (endpoint unreachable, refused before dispatch): no attempt.
                self.log["sends"] -= 1
            elif exc.code == "empty_response":
                # A reply with no completion at all is raised by the port itself (LiteLLMPort), not returned without content.
                self.log["empty"].append(self.log["sends"])
            raise
        if no_answer(result.content):
            self.log["empty"].append(self.log["sends"])
        return result


def _empty_attempts(log):
    """The attempts, counted from 1, that a step's log says got no answer; None when nothing was sent or the log, kept by
    a model runner the host injected, makes no sense, so that the step reads as not measured rather than failing."""
    sends, empty = log.get("sends"), log.get("empty")
    if type(sends) is not int or sends < 1 or not isinstance(empty, list):
        return None
    if any(type(attempt) is not int or not 1 <= attempt <= sends for attempt in empty) or len(set(empty)) != len(empty):
        return None
    return sorted(empty)


def answers_runner(port):
    """The default live model runner: each step is one model answer, metered against that step's caps alone."""
    from .answers import ModelAnswers
    from .providers import ProviderError

    async def runner(profile, system, payload, policy):
        caps = {"max_tokens": policy["max_tokens"], "max_model_calls": policy["max_model_calls"], "max_seconds": policy["timeout_seconds"]}
        # The step reads its attempt log whichever way the answer ends, a timeout that cancels this runner included.
        attempts = _AttemptLog(port, policy.get("attempt_log", {"sends": 0, "empty": []}))
        model = ModelAnswers.unowned(caps, {"data_policy": policy["data_policy"], "allowed_model_origins": policy.get("allowed_model_origins", [])},
                                     attempts, timeout=policy["timeout_seconds"])
        try:
            answer = await model.ask(profile, system, payload, schema=policy["response_schema"])
        except ProviderError as exc:
            # What every attempt of this step cost, not only the last one's.
            exc.usage = model.spent()
            raise
        return {"data": answer.data, "usage": answer.usage}
    return runner


def live_budget(budget):
    """The run budget, complete and able to give every model step its schema-repair attempts."""
    from .providers import MAX_ATTEMPTS
    # Every model step gets the same schema-repair attempts; an even split of six calls would leave debate's four steps one try each.
    longest = max(len(arm_steps(arm)) for arm in ARMS if arm != "traditional")
    # A step holds a reservation for each attempt: its request, the fixed margin and its output limit. 30000 a step leaves the
    # bundled dataset's steps a fair output limit above 10000, room for a reasoning model's hidden reasoning (#238), with the retry.
    budget = dict(DEFAULT_BUDGET | {"max_tokens": LIVE_STEP_TOKENS * longest, "max_seconds": LIVE_STEP_SECONDS * longest,
                                    "max_model_calls": MAX_ATTEMPTS * longest} if budget is None else budget)
    if set(budget) != set(DEFAULT_BUDGET) or any(type(v) is not int or v <= 0 for v in budget.values()):
        raise BenchmarkError("All four positive integer budget limits are required")
    if budget["max_model_calls"] < MAX_ATTEMPTS * longest:
        raise BenchmarkError(f"max_model_calls must allow {MAX_ATTEMPTS} attempts for each of the {longest} model steps")
    return budget


def model_key(profile):
    """What tells one model configuration from another: the provider, model and endpoint its requests go to."""
    return (profile["provider"], profile["model_id"], profile["endpoint"])


def heterogeneous_ready(profiles):
    """Whether the a/b/c profiles can answer the heterogeneous and debate arms: three distinct exact model configurations
    of three declared families, told apart without regard to case."""
    unique_profiles = {model_key(p) for p in profiles.values()}
    unique_families = {p["family"].casefold() for p in profiles.values()}
    return len(profiles) == 3 and len(unique_profiles) == 3 and len(unique_families) == 3


def estimate_live_tokens(profiles, jobs, earlier_records):
    """What live jobs could be expected to charge: for every model step they ask, what that step's model was charged on
    average for each step it was sent in the earlier records, a model being told apart by model_key as
    heterogeneous_ready tells it. None while any of the profiles has no such step to go by. The debate's arbitration
    is a's step."""
    charged = {}
    for record in earlier_records:
        for observation in record["observations"]:
            if observation.get("profile") and observation["response"]["model_calls"] > 0:
                charged.setdefault(model_key(observation["profile"]), []).append(observation["response"]["tokens"])
    per_step = {alias: charged.get(model_key(profile)) for alias, profile in profiles.items()}
    if any(not tokens for tokens in per_step.values()):
        return None
    mean = {alias: sum(tokens) / len(tokens) for alias, tokens in per_step.items()}
    steps = [("a" if alias == "debate" else alias) for job in jobs for alias, _ in arm_steps(job["arm"]) if alias != "traditional"]
    return round(sum(mean[alias] for alias in steps))


def live_profiles(profiles):
    """The a/b/c model profiles, validated, real providers only."""
    from .domain import ModelProfile
    profiles = {alias: ModelProfile.model_validate(profile).model_dump() for alias, profile in (profiles or {}).items()}
    if set(profiles) - set(ALIASES) or any(p["provider"] == "demo" for p in profiles.values()):
        raise BenchmarkError("Live profiles use a/b/c aliases and real providers only")
    return profiles


async def _tool_context(tool_runner, sample, budget):
    """The shared tool context of one paired sample, run once; a runner that fails its contract yields a blocked context
    charged at its whole budget."""
    tool_budget = budget | {"max_seconds": max(1, budget["max_seconds"] // 4)}
    started = time.perf_counter()
    try:
        context = await asyncio.wait_for(tool_runner(sample["input"], tool_budget.copy()), timeout=tool_budget["max_seconds"])
        validate(context, BENCHMARK_OBSERVATION_SCHEMA)
        context = json.loads(json.dumps(context))
        context["latency_seconds"] = max(context["latency_seconds"], time.perf_counter() - started)
        for metric, cap in [("tokens", "max_tokens"), ("requests", "max_requests"), ("model_calls", "max_model_calls"), ("latency_seconds", "max_seconds")]:
            if context[metric] > tool_budget[cap]:
                raise BenchmarkError("Tool runner exceeded its declared budget")
    except Exception:
        context = _blocked("Trusted tool runner failed validation, timed out or exceeded budget; no clean tool context available")
        context.update(tokens=tool_budget["max_tokens"], requests=tool_budget["max_requests"],
                       model_calls=tool_budget["max_model_calls"], latency_seconds=time.perf_counter() - started)
    return context


async def _run_live_job(job, sample, context, budget, profiles, model_policy, model_runner):
    """One scheduled arm on one sample: the model steps after the shared tool context, scored against the gold when eligible."""
    from .answers import reservation, upper_bound
    from .providers import MAX_ATTEMPTS, ProviderError
    start = time.perf_counter()
    usage = {key: context[key] for key in ["tokens", "requests", "model_calls", "latency_seconds"]}
    steps = [] if job["arm"] == "traditional" else arm_steps(job["arm"])
    observations, reviews, final, issues = [], [], set(context["finding_ids"]) if not steps else set(), []
    costs = [context["cost_usd"]]
    if context["status"] != "completed":
        issues.append(context.get("reason", "Shared tool context incomplete"))
    if job["arm"] in {"heterogeneous_independent", "debate"} and not heterogeneous_ready(profiles):
        issues.append("Heterogeneous strategies require three distinct exact model configurations and declared families")
    longest = max(len(arm_steps(arm)) for arm in ARMS if arm != "traditional")
    fair_step_tokens = max(0, budget["max_tokens"] - context["tokens"]) // longest
    for index, (alias, phase) in enumerate(steps):
        profile = profiles.get("a" if alias == "debate" else alias)
        caps = {"max_tokens": max(0, (budget["max_tokens"] - context["tokens"]) // len(steps)),
                "max_model_calls": max(0, (budget["max_model_calls"] - context["model_calls"]) // len(steps)),
                "max_requests": max(0, (budget["max_requests"] - context["requests"]) // len(steps)),
                "max_seconds": max(0, (budget["max_seconds"] - context["latency_seconds"]) / longest)}
        payload = {"input": sample["input"], "tool_context": context,
                   "peer_reviews": [{"reviewer": f"sealed-{i+1}", "finding_ids": r} for i, r in enumerate(reviews)] if phase == "debate" else []}
        response = _blocked("Missing exact profile or explicit model policy")
        data = None
        step_start = time.perf_counter()
        can_call = (not issues and profile is not None and model_policy.get("data_policy") in {"local_only", "cloud_allowed"}
                    and caps["max_tokens"] > 0 and caps["max_model_calls"] >= MAX_ATTEMPTS and caps["max_seconds"] > 0)
        if can_call:
            # The runner notes in attempt_log what each send of this step got (#246); the step owns it, so a timeout keeps it.
            attempt_log = {"sends": 0, "empty": []}
            policy = model_policy | {"max_tokens": caps["max_tokens"], "max_model_calls": caps["max_model_calls"],
                                      "timeout_seconds": caps["max_seconds"], "response_schema": MODEL_FINDINGS_SCHEMA,
                                      "attempt_log": attempt_log}
            prompt = ("Audit the provided code and common tool evidence for security issues. Use stable issue locators from the input's issue_id_convention, "
                      "or rule:file:line when none is supplied. Preserve uncertainty in rationale. Never claim to execute tools or reproduce vulnerabilities. "
                      "Do not infer gold labels. " + ("Adjudicate the sealed anonymized candidate reviews against source evidence; votes alone are not proof." if phase == "debate" else "Review independently without peer opinions."))
            # Every arm asks with the output limit the longest arm's step leaves room for, retry included, so a one-step
            # arm's larger share buys no longer answers and no extra schema repair. A retry holds what the attempts before
            # it were metered at, at most their upper bound each, and one reservation of its own: with o the output limit,
            # (attempts-1)*(bound+o) + (reservation+o) must fit the step.
            fair = (fair_step_tokens - (MAX_ATTEMPTS - 1) * upper_bound(prompt, payload, MODEL_FINDINGS_SCHEMA, 0)
                    - reservation(prompt, payload, MODEL_FINDINGS_SCHEMA, 0)) // MAX_ATTEMPTS
            exact = profile | {"max_output_tokens": min(profile["max_output_tokens"], fair)}
            try:
                if fair < 1:
                    raise _StepUnsent
                result = await asyncio.wait_for(model_runner(exact, prompt, payload, policy), timeout=caps["max_seconds"])
                data = result["data"]
                validate(data, MODEL_FINDINGS_SCHEMA)
                actual = result["usage"]
                response = {"finding_ids": data["finding_ids"], "reproduced_ids": [], "status": "completed",
                            "tokens": actual["tokens"], "model_calls": actual["model_calls"], "requests": 0,
                            "latency_seconds": time.perf_counter() - step_start, "cost_usd": actual.get("cost_usd"),
                            "reason": "Provider output schema validated; reproduction not attempted by model"}
                validate(response, BENCHMARK_OBSERVATION_SCHEMA)
            except ProviderError as exc:
                actual = getattr(exc, "usage", None) or {}
                response = _blocked("Provider blocked or failed: " + str(getattr(exc, "code", "provider_error")))
                response.update(tokens=actual.get("tokens", caps["max_tokens"]) if actual.get("tokens_known", True) else caps["max_tokens"], model_calls=actual.get("model_calls", caps["max_model_calls"]),
                                latency_seconds=time.perf_counter() - step_start)
            except _StepUnsent:
                # Nothing was sent, so nothing is charged; the same rule blocks this question in every arm.
                response = _blocked(f"Not sent: the longest arm's step cannot hold {MAX_ATTEMPTS} attempts of this request")
                response.update(latency_seconds=time.perf_counter() - step_start)
            except Exception:
                response = _blocked("Model call timed out or returned an invalid contract; reserved usage retained, no retry")
                response.update(tokens=caps["max_tokens"], model_calls=caps["max_model_calls"], latency_seconds=time.perf_counter() - step_start)
            empty_attempts = _empty_attempts(attempt_log)
            if empty_attempts is not None:
                response["empty_attempts"] = empty_attempts
        elif issues:
            response = _blocked(issues[-1])
        elif profile is not None and caps["max_model_calls"] < MAX_ATTEMPTS:
            response = _blocked("Shared tool context left fewer model calls per step than the equal retry allowance")
        validate(response, BENCHMARK_OBSERVATION_SCHEMA)
        # A step that already failed keeps its own reason; a timeout always ends just past its cap.
        if response["status"] == "completed" and (response["tokens"] > caps["max_tokens"] or response["model_calls"] > caps["max_model_calls"] or response["latency_seconds"] > caps["max_seconds"]):
            response = response | {"status": "incomplete", "finding_ids": [], "reason": "Observed usage exceeded step budget; result withheld, usage preserved"}
        for key in usage:
            usage[key] += response[key]
        costs.append(response["cost_usd"])
        if response["status"] != "completed":
            issues.append(response["reason"])
        elif phase == "independent":
            reviews.append(response["finding_ids"])
            final.update(response["finding_ids"])
        else:
            final = set(response["finding_ids"])
        observations.append({"step": index, "phase": phase, "model_alias": alias, "profile": profile,
                             "allocation": caps, "input_hash": _digest(payload), "sealed_output_hash": _digest(response),
                             "response": response, "rationale": data.get("rationale") if data else None, "simulated": False})
    complete = not issues
    gold = sample["gold"]
    eligible = _gold_eligible(gold)
    reproduced = set(context["reproduced_ids"]) & final
    computed = compute_metrics(final, reproduced, reviews, gold, complete)
    # Static review itself cannot establish dynamic reproduction.
    if not context["reproduced_ids"]:
        computed["reproduce_rate"] = None
    blocked = bool(issues) and not any(o["response"]["status"] == "completed" for o in observations)
    return job | {"status": "blocked" if blocked else "completed" if complete else "incomplete",
                          "budget": budget.copy(), "usage": usage, "measured_wall_seconds": time.perf_counter() - start,
                          "cost_usd": sum(costs) if all(c is not None for c in costs) else None,
                          "tool_context_hash": _digest(context), "observations": observations, "finding_ids": sorted(final),
                          "reproduced_ids": sorted(reproduced), "metrics": computed if eligible and complete else None,
                          "preview_metrics": computed if not blocked else None, "gold_eligible": eligible, "simulated": False,
                          "issues": issues, "limitation": None if eligible and complete else "Unfinished run; partial findings are not scored" if eligible
                          else "Gold is synthetic or awaits two human reviews and oracle verification"}


def _live_report(dataset, jobs, records, contexts, *, seed, split, repetitions, budget, profiles, model_policy):
    report = {"schema_version": 1, "dataset_id": dataset["id"], "dataset_hash": _digest(dataset), "mode": "live",
              "seed": seed, "split": split, "repetitions": repetitions, "budget": budget, "profiles": profiles,
              "policy": {k: model_policy.get(k) for k in ["data_policy", "allowed_model_origins"]},
              "protocol": "Same frozen tool context per paired sample. Its usage charged to every arm; remaining total budget divided across model steps. Real context execution happens once per pair.",
              "status": "completed" if all(r["status"] == "completed" for r in records) else "incomplete",
              "efficacy_status": "descriptive_only" if any(r["metrics"] is not None for r in records) else "not_established",
              "schedule": jobs, "records": records, "shared_tool_contexts": contexts, "summary": summarize(records),
              "limitations": ["No superiority inference; human-reviewed oracle gold is mandatory for efficacy metrics.",
                              "The default traditional tool is a narrow AST heuristic; inject a trusted sandbox tool_runner for Semgrep/OSV/Gitleaks.",
                              "Model outputs cannot claim dynamic reproduction. Only the trusted tool runner may provide reproduced IDs.",
                              "Per-arm resource summaries charge the common tool artifact to every arm; shared tools physically execute once per pair.",
                              "Provider errors with unknown usage conservatively reserve the full step allocation; no benchmark-layer retries."]}
    return report


def _write_outputs(output_dir, report, records):
    path = Path(output_dir)
    path.mkdir(parents=True, exist_ok=True)
    (path / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (path / "results.jsonl").write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in records), encoding="utf-8")


async def run_live_benchmark(dataset_path=DEFAULT_DATASET, output_dir=None, *, repetitions=3, seed=731, split="test", budget=None,
                             profiles=None, model_policy=None, tool_runner=None, model_runner=None, model_port=None,
                             max_round_tokens=None, cancel=None, on_record=None):
    """Execute authorized real model strategies with injected, trusted async tool/model runners.

    tool_runner(input_data, budget) -> BENCHMARK_OBSERVATION_SCHEMA.
    model_runner(profile, system, payload, policy) -> {"data", "usage"}; by default each step is one model answer sent
    through model_port (LiteLLMPort unless given).
    Callbacks are host configuration, never imported from data or model output.
    """
    _check_round_limit(max_round_tokens)
    budget = live_budget(budget)
    profiles = live_profiles(profiles)
    model_policy = dict(model_policy or {})
    if model_runner is None:
        from .providers import LiteLLMPort
        model_runner = answers_runner(model_port or LiteLLMPort())
    async def builtin_runner(input_data, _budget):
        return traditional_ast(input_data)
    tool_runner = tool_runner or builtin_runner
    dataset = load_dataset(dataset_path)
    jobs = schedule(dataset, repetitions, seed, split)
    samples = {s["id"]: s for p in dataset["projects"] for s in p["samples"]}
    contexts, records = {}, []
    for job in jobs:
        sample = samples[job["sample_id"]]
        # Checked before the shared tool context, so a sample the round never reaches runs no tool either.
        if stop := _stop_reason(cancel, records, budget, max_round_tokens):
            # A live record names the tool context its pair shares; one that never ran has none to name.
            shared = contexts.get(job["pair_id"])
            record = _unstarted(job, sample, budget, stop, simulated=False) | {"tool_context_hash": None if shared is None else _digest(shared)}
        else:
            if job["pair_id"] not in contexts:
                contexts[job["pair_id"]] = await _tool_context(tool_runner, sample, budget)
            record = await _run_live_job(job, sample, contexts[job["pair_id"]], budget, profiles, model_policy, model_runner)
        records.append(record)
        _report_record(on_record, record)
    report = _live_report(dataset, jobs, records, contexts, seed=seed, split=split, repetitions=repetitions, budget=budget, profiles=profiles, model_policy=model_policy)
    if output_dir is not None:
        _write_outputs(output_dir, report, records)
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--mode", choices=["synthetic", "local_tools", "live"], default="synthetic")
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--seed", type=int, default=731)
    parser.add_argument("--split", choices=["train", "validation", "test"], default="test")
    parser.add_argument("--config", type=Path, help="Live JSON with profiles {a,b,c} and model_policy; environment variable names only, never keys")
    parser.add_argument("--max-round-tokens", type=int, help="Start no job that, charged its whole token allocation, could take the round past this total")
    args = parser.parse_args()
    config = json.loads(args.config.read_text(encoding="utf-8")) if args.config else {}
    if set(config) - {"profiles", "model_policy"}:
        raise BenchmarkError("Unknown live config fields")
    result = run_benchmark(args.dataset, args.output, mode=args.mode, repetitions=args.repetitions, seed=args.seed, split=args.split,
                           max_round_tokens=args.max_round_tokens, **config)
    print(json.dumps({"status": result["status"], "efficacy_status": result["efficacy_status"], "jobs": len(result["records"]), "mode": args.mode}))


if __name__ == "__main__":
    main()
