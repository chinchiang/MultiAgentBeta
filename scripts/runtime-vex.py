"""Produce per-image CycloneDX VEX with references to the exact Trivy inventory."""
from datetime import date
from pathlib import Path
from urllib.parse import quote

PROGRAMS = {"CVE-2017-18018": {"chown", "chgrp"}, "CVE-2025-5278": {"sort"}, "CVE-2026-56391": {"uniq"},
            "CVE-2026-56392": {"unexpand"}, "CVE-2026-42250": {"bzip2recover"}, "CVE-2019-1010023": {"ldd"}}
LIBRARIES = {"libgcc-s1": "libgcc_s.", "libstdc++6": "libstdc++.", "liblzma5": "liblzma.",
             "libodbc2": "libodbc.", "libssl3t64": "libssl.", "libc6": "libc."}
CLIENT = "commons-httpclient-3.1.jar"
# Debian gcc-14 produces separate libgcc and libstdc++ binaries. These
# findings concern C++ code. Never apply this decision to libstdc++ itself.
CXX_ONLY = {"CVE-2026-102010", "CVE-2026-114690", "CVE-2026-114691", "CVE-2026-115455",
            "CVE-2026-115456", "CVE-2026-125709", "CVE-2026-95619"}
LIBGCC = {"amd64": "30c61ab012a4241bed033725a09b61f5fdd3bb7df95ee852d0b096520524c7af",
          "arm64": "9a146967dc38c3820c5dc21c3209812655f66b6551264072b187bd0e787947e0"}
REPLACED = {
    "CVE-2025-48924": ("commons-lang-2.6.jar", "org.apache.commons.lang.StringUtils",
                       "30403ff0d66bb0174bcff17cd6a32eec21b89759cbaeafada007103fc41153e7"),
    "CVE-2024-47855": ("json-lib-2.4-jdk15.jar", "net.sf.json.util.JSONTokener",
                       "ec34ad35ccd6cd379f7cf9a98ae184d20a380b6803a780e43d9dbc3a257990d5"),
}


def reference(row, arch):
    if row["type"] == "jar":
        return "pkg:maven/" + row["package"].replace(":", "/") + "@" + row["version"]
    if row["type"] == "node-pkg":
        # As Trivy writes an npm package's purl and bom-ref, a scope's @ percent-encoded.
        return "pkg:npm/" + row["package"].replace("@", "%40", 1) + "@" + row["version"]
    return f"pkg:deb/debian/{quote(row['package'])}@{quote(row['version'])}?arch={arch}&distro=debian-13.8"


def analysis(row, runtime):
    # These observations are evidence of presence/use, never proof that a path is unreachable.
    cve = row["advisory"]
    paths = runtime["glibc"]["paths"]
    if row["disposition"] == "patched-sid":
        if runtime["glibc"]["version"] != row["version"]:
            raise ValueError("Mismatched glibc version for sid resolution")
        return dict(state="resolved", detail=f"Debian sid libc6 {row['version']} projection verified against the signed package.")
    if row["type"] == "jar":
        jar = Path(row["path"]).name
        classes = runtime["classes"].get(jar, [])
        if cve in REPLACED:
            name, loaded, digest = REPLACED[cve]
            proof = runtime["build"]
            package = proof["replacements"][name]
            if (jar != name or package["sha256"] != digest or loaded not in classes
                    or proof["dependencies"]["libraries"][name] != digest or proof["classpath"][name] != digest):
                raise ValueError("Missing verified ZAP replacement for " + cve)
            return dict(state="resolved", detail=f"{package['package']} {package['version']} with verified "
                        f"fix for {cve}. Loaded {loaded}. SHA-256 {digest}")
        if cve == "CVE-2012-5783":
            proof = runtime["build"]
            digest = "3ab7a6fb2b5de6b86c83b0b8c11a8e5c8d9d8965441d039ff6451395b0b96ead"
            if (jar != CLIENT or proof["httpclient"]["version"] != "3.1-16"
                    or proof["dependencies"]["libraries"][jar] != digest or proof["classpath"][jar] != digest
                    or "org.apache.commons.httpclient.HttpState" not in classes):
                raise ValueError("Unverified HttpClient backport or missing ZAP runtime path")
            return dict(state="resolved", detail="Debian libcommons-httpclient-java 3.1-16 backport. SHA-256 " + digest)
        evidence = f"Offline ZAP automation loaded {len(classes)} classes from {jar}"
    elif row["type"] == "node-pkg":
        # Trivy finds the package by its package.json; nothing here shows which of its functions a tool calls.
        evidence = "Bundled npm package at " + row["path"]
    elif cve in PROGRAMS:
        found = [p for p in paths["executable_paths"] if Path(p).name in PROGRAMS[cve]]
        inventory = runtime["glibc"].get("program_inventory")
        if inventory and cve != "CVE-2019-1010023":
            required = PROGRAMS[cve] | {"coreutils", "busybox", "toybox"}
            present = {Path(name).name for name in inventory["matches"]}
            if (not found and inventory["image"] == runtime["image"] and required <= set(inventory["checked"])
                    and not required.intersection(present)):
                return dict(state="not_affected", justification="code_not_present",
                            detail="Merged image excludes the affected standalone tools and multicall alternatives: "
                            + ", ".join(sorted(required)))
        evidence = "Executable in checked bin directories: " + (", ".join(found) or "not observed")
    else:
        gcc = runtime["glibc"].get("libgcc")
        if (gcc and row["package"] == "libgcc-s1" and row["version"] == "14.2.0-19"
                and cve in CXX_ONLY and gcc["image"] == runtime["image"]
                and len(gcc["files"]) == 1 and list(gcc["files"].values()) == [LIBGCC[runtime["architecture"]]]):
            return dict(state="not_affected", justification="code_not_present",
                        detail="Verified Debian libgcc_s.so.1 contains the GCC support runtime only. "
                        "The affected C++ implementation is assessed separately under libstdc++6.")
        prefix = LIBRARIES[row["package"]]
        found = [p for p in paths["mapped"] if Path(p).name.startswith(prefix)]
        evidence = "Python fixture mapping: " + (", ".join(found) or "not observed")
    return dict(state="in_triage", detail=f"{row['condition']}. {evidence}. Vulnerable call not established.")


def document(runtime, findings):
    target = runtime["role"] + "/" + runtime["architecture"]
    components = {}
    vulnerabilities = []
    for row in findings:
        if target not in row["targets"]:
            continue
        ref = reference(row, runtime["architecture"])
        components[ref] = {"bom-ref": ref, "type": "library", "name": row["package"], "version": row["version"], "purl": ref}
        vulnerabilities.append(dict(id=row["advisory"], analysis=analysis(row, runtime), affects=[dict(ref=ref)],
                                    properties=[{"name": "vibeaudit:owner", "value": row["owner"]},
                                                {"name": "vibeaudit:reviewDue", "value": row["review_due"]}]))
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "container", "name": target, "version": runtime["image"]},
                         "properties": [{"name": "vibeaudit:inventory:sha256", "value": runtime["inventory_sha256"]}]},
            "components": list(components.values()), "vulnerabilities": vulnerabilities}


def bind(document, inventory):
    refs = {c["bom-ref"] for c in inventory["components"] if c.get("purl") == c.get("bom-ref")}
    if any(c["bom-ref"] not in refs for c in document["components"]):
        raise ValueError("VEX component absent from measured inventory")

def register(data):
    """Roll up by package while retaining any affected target in triage."""
    index = {}
    for runtime in data["runtimes"]:
        target = runtime["role"] + "/" + runtime["architecture"]
        for v in runtime["vex"]["vulnerabilities"]:
            key = (target, v["id"], v["affects"][0]["ref"])
            if key in index:
                raise ValueError("Duplicate VEX finding")
            index[key] = v["analysis"]["state"]
    items = []
    for row in data["residual"]["findings"]:
        targets = {}
        for target in row["targets"]:
            key = (target, row["advisory"], reference(row, target.split("/")[1]))
            targets[target] = index.pop(key)
        item = {key: row[key] for key in ("package", "version", "advisory", "severity", "owner", "review_due")}
        items.append(dict(item, targets=targets))
    if index:
        raise ValueError("Unbound VEX finding")
    return dict(schema="vibeaudit/governance/v1", commit=data["commit"], items=items)


def pending(report, today):
    open_items = [r for r in report["items"] if "in_triage" in r["targets"].values()]
    overdue = [r for r in open_items if date.fromisoformat(r["review_due"]) <= today]
    return open_items, overdue
