"""Validate the environment, probe providers and freeze the source snapshot."""

from __future__ import annotations

import asyncio

from .domain import digest
from .policy import PolicyError


async def execute(
    run,
    *,
    answers,
    console_origins,
    database_url,
    discard_staging_copy,
    limit,
    limits,
    note,
    policy,
    get_runtime,
    runtime_configs,
    store,
):
    policy.assert_manifest(run)
    if run["mode"] == "demo":
        source = {
            "digest": digest("synthetic-fixture-v1"),
            "files": [
                {
                    "path": "synthetic/orders.py",
                    "content": "# Synthetic fixture only: vulnerable and corrected tenant authorization paths",
                    "sha256": digest("fixture"),
                }
            ],
            "gaps": [],
            "routes": ["/orders/private"],
        }
        await note(
            run,
            "DEMO: synthetic reviewers and in-process fixtures; no cloud model or external target contacted",
            "warning",
        )
        run["model_probes"] = [
            dict(
                agent_id=p["id"],
                available=True,
                simulated=True,
                detail="Synthetic protocol fixture; not a real model capability test",
            )
            for p in run["manifest"]["models"]
        ]
    else:
        if not store.postgres:
            raise PolicyError("Live runs require VIBEAUDIT_DATABASE_URL (PostgreSQL); SQLite is demo-only")
        from .adapters import (
            AdapterBlocked,
            TARGET_CREDENTIAL_ORIGINS_ENV,
            control_plane_target,
            literal_model_credentials,
            shared_credentials,
            unbound_target_credentials,
        )

        shared = shared_credentials(run["manifest"])
        if shared:
            raise PolicyError(
                "A test identity credential has the same variable or value as a model credential: "
                + ", ".join(shared)
            )
        if literal_model_credentials(run["manifest"]):
            raise PolicyError(
                "An unredacted test literal equals a model credential; list only synthetic test values"
            )
        from .snapshot import snapshot_source
        from .staging import stage_source

        runtime = get_runtime(run)
        lease_database = (runtime_configs.get(run.get("runtime_config_hash")) or {}).get("database_url")
        try:
            endpoint = control_plane_target(
                run["manifest"], [*sorted(console_origins), database_url or "", lease_database or ""]
            )
        except AdapterBlocked as exc:
            raise PolicyError(str(exc)) from None
        if endpoint:
            raise PolicyError(
                f"The target would reach this console or its database ({endpoint}); point it at the application under test"
            )
        try:
            unbound = unbound_target_credentials(run["manifest"])
        except AdapterBlocked as exc:
            raise PolicyError(str(exc)) from None
        if unbound:
            raise PolicyError(
                f"Test identity credentials are not bound to this target in {TARGET_CREDENTIAL_ORIGINS_ENV} (NAME=origin): "
                + ", ".join(unbound)
            )
        capabilities = await runtime.capabilities()
        if not capabilities.get("available"):
            raise PolicyError(capabilities.get("reason", "Isolated runtime unavailable"))
        if not capabilities.get("production_ready"):
            raise PolicyError(
                "The configured worker runtime is the unisolated test backend; live runs need the Docker runtime"
            )
        run["runtime_capabilities"] = capabilities
        from .resource_manifest import resource_manifest

        try:
            run["tool_manifest"] = await asyncio.to_thread(
                resource_manifest, runtime_configs[run["runtime_config_hash"]], run["manifest"]["static_tools"]
            )
        except (ValueError, OSError) as exc:
            raise PolicyError("Scanner resources are not pinned and verified: " + str(exc)) from None
        # A resumed preflight stages afresh; the earlier attempt's copy must not be orphaned.
        await asyncio.to_thread(discard_staging_copy, run)
        try:
            staging = await asyncio.to_thread(
                stage_source, run["manifest"]["source_path"], store.root / "scanner-inputs"
            )
            run["staging"] = staging
            source = await asyncio.to_thread(
                snapshot_source, staging["path"], frozenset(run["manifest"].get("unredacted_literals", []))
            )
        except ValueError as exc:
            # Staging and snapshot refusals are fixed local text naming what to fix.
            raise PolicyError(str(exc)) from None
        except OSError as exc:
            raise PolicyError(f"Source could not be read ({type(exc).__name__}); check its permissions") from None
        if not source["files"]:
            raise PolicyError("No supported source files available")
        # A resumed preflight re-reads the same snapshot; keep each gap and limitation once.
        run["gaps"].extend(gap for gap in source["gaps"] if gap not in run["gaps"])
        limits(run, source.get("limitations", []))
        for profile in run["manifest"]["models"]:
            # Reserved, metered and settled like every other answer; a probe that fails raises and stops the preflight.
            result = await answers(run).probe(profile)
            # A resumed preflight replaces its earlier probe for the same agent
            # instead of appending a stale duplicate.
            run["model_probes"] = [
                p for p in run["model_probes"] if not isinstance(p, dict) or p.get("agent_id") != profile["id"]
            ]
            run["model_probes"].append(dict(agent_id=profile["id"], **result))
            # Defence in depth: a probe returns only verified results today, but a result that is not verified must never pass.
            if result.get("status") in {"failed", "blocked"} or result.get("available") is False:
                raise PolicyError("Required model capability probe failed")
        if not run["manifest"]["deployment_id"] or not run["manifest"].get("deployment_header"):
            run["gaps"].append(
                "Source-to-deployment association is unverified: deployment identity or verification header missing"
            )
        if staging["omitted"]:
            # Left out by design (skipped directories, links, a repository's own scanner configuration): the report
            # names them as a limitation, and they do not keep the run from completing.
            more = f" (+{len(staging['omitted']) - 30} more)" if len(staging["omitted"]) > 30 else ""
            limit(
                run,
                "Scanner and model intake omitted skipped directories, links and repository-controlled ignore/config files: "
                + ", ".join(staging["omitted"][:30])
                + more,
            )
        unread = staging.get("unread_links", [])
        if unread:
            # A link named as source is never copied: neither scanners nor models read what it stands for, a gap.
            # The report stage keeps each gap once, so a resumed preflight adds nothing twice.
            more = f" (+{len(unread) - 30} more)" if len(unread) > 30 else ""
            run["gaps"].append(
                "Scanner and model intake skipped links named as source files: " + ", ".join(unread[:30]) + more
            )
        built = staging.get("skipped_source", [])
        if built:
            # A build-output directory skipped by name that holds source: the model snapshot is read from the staged copy,
            # so neither scanners nor models read it, a gap.
            more = f" (+{len(built) - 30} more)" if len(built) > 30 else ""
            run["gaps"].append(
                "Scanner and model intake skipped build-output directories holding source files: "
                + ", ".join(built[:30])
                + more
            )
    # The catalog the policy validates against for the life of this process, so every later gate agrees with it.
    run["catalog_manifest"] = policy.catalog_manifest()
    run["source_digest"] = source["digest"]
    artifact = await asyncio.to_thread(store.put_evidence, run["id"], "source-snapshot", source)
    # A resumed preflight supersedes its earlier snapshot: the run references
    # the one it actually used, and the orphaned reference is dropped.
    run["artifacts"] = [a for a in run["artifacts"] if a.get("producer") != "source-snapshot"]
    run["artifacts"].append(artifact)
    run["snapshot_id"] = artifact["id"]
