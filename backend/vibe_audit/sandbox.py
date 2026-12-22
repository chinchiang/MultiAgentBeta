"""Path, bound and result-parsing helpers for the isolated white-box scanner path.

Scanner execution itself lives in the isolated worker (WorkerRuntime.run_scanner
→ execute_tool → worker_entry); this module never spawns processes or talks to
Docker. Image digests must be provisioned in trusted harness configuration, and
scanner output is parsed into bounded findings without source snippets.
"""
from __future__ import annotations

import functools
import json
import os
import re
import stat
from pathlib import Path, PurePosixPath

MAX_FILES = 20_000
MAX_SOURCE_BYTES = 128 * 1024 * 1024


class SandboxBlocked(ValueError):
    """A scanner prerequisite or input is outside the trusted bounds."""


def _is_link(path):
    info = path.lstat()
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)


def _safe_path(value, *, directory=True):
    # An empty string would silently resolve to the process working directory.
    if not isinstance(value, str) or not value:
        raise SandboxBlocked("A non-empty scanner path is required.")
    path = Path(value).absolute()
    if any(c in str(path) for c in [",", "\r", "\n", "\x00"]):
        raise SandboxBlocked("Mount path contains unsupported characters.")
    if path == Path(path.anchor):
        raise SandboxBlocked("Filesystem roots cannot be scanner mounts.")
    # Existence and type first: the link walk below lstats every ancestor and
    # must not crash on a missing path with the wrong exception type.
    if (directory and not path.is_dir()) or (not directory and not path.is_file()):
        raise SandboxBlocked("Required scanner input path is missing or has the wrong type.")
    for part in (path, *path.parents):
        if _is_link(part):
            raise SandboxBlocked("Symlinks and Windows reparse points cannot be scanner mounts.")
    return path.resolve(strict=True)


def _check_source(path, *, max_bytes=MAX_SOURCE_BYTES):
    count, size, files_count = 0, 0, 0
    def inaccessible(_error):
        raise SandboxBlocked("Source contains an inaccessible directory; scan coverage cannot be established.")
    for base, dirs, files in os.walk(path, followlinks=False, onerror=inaccessible):
        for name in dirs + files:
            item = Path(base) / name
            info = item.lstat()
            count += 1
            if count > MAX_FILES:
                raise SandboxBlocked("Source tree exceeds the entry limit; provide a bounded staging snapshot.")
            if _is_link(item) or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                raise SandboxBlocked("Source must contain only regular files and directories, with no links, sockets or devices.")
            size += info.st_size if stat.S_ISREG(info.st_mode) else 0
            files_count += int(stat.S_ISREG(info.st_mode))
            if size > max_bytes:
                raise SandboxBlocked("Source tree exceeds the byte limit; provide a bounded staging snapshot.")
            if name == ".semgrepignore":
                raise SandboxBlocked("Untrusted Semgrep ignore files must be removed from a separate scanner staging snapshot.")
    if not files_count:
        raise SandboxBlocked("Empty source snapshot cannot establish scan coverage.")
    return files_count


def _safe_text(value, limit=240):
    value = str(value)[:limit]
    value = re.sub(r"[\x00-\x1f\x7f]", "?", value)
    for key, secret in os.environ.items():
        if key.startswith("VIBEAUDIT_") and len(secret) >= 6:
            value = value.replace(secret, "[REDACTED]")
    return value


# The scanner runs on hostile source with the raw staging copy (secret files included) mounted. Its JSON is a claim,
# like a black-box worker's: a rule ID is imported only when the harness can name it from a list it owns (its Semgrep
# rule file, the pinned gitleaks default rules, the provisioned OSV database), and titles come from the harness, not
# from the container, so code running inside the container cannot pass file contents on as finding text or rule IDs.
_FIXED_TITLES = {"gitleaks": "Potential secret exposure",
                 "osv": "Dependency vulnerability reported by the provisioned offline database"}
UNRECOGNIZED = "unrecognized-rule"
_FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"


def _semgrep_messages():
    """Rule ID -> message from the harness's own rule file (fixtures/semgrep-rules.yml)."""
    text = (_FIXTURES / "semgrep-rules.yml").read_text(encoding="utf-8")
    messages, current = {}, None
    for line in text.splitlines():
        match = re.match(r"\s*-\s+id:\s*(\S+)\s*$", line)
        if match:
            current = match[1]
            continue
        match = re.match(r"\s+message:\s*(.+?)\s*$", line)
        if match and current:
            messages[current] = match[1]
    return messages


def gitleaks_rule_ids():
    """The pinned image's default rule IDs plus any rule the harness's own gitleaks.toml adds."""
    listed = (_FIXTURES / "gitleaks-default-rule-ids.txt").read_text(encoding="utf-8").splitlines()
    added = re.findall(r'(?m)^\s*id\s*=\s*"([^"]+)"\s*$', (_FIXTURES / "gitleaks.toml").read_text(encoding="utf-8"))
    return frozenset(line.strip() for line in listed if line.strip() and not line.startswith("#")) | frozenset(added)


def osv_database_ids(offline_db_dir):
    """Vulnerability IDs in the provisioned offline databases: each all.zip holds one <ID>.json per record."""
    ids = frozenset()
    # Only the ecosystems resource_manifest hash-checks.
    for archive in [Path(offline_db_dir)/"osv-scalibr"/name/"all.zip" for name in ("PyPI","npm")]:
        if not archive.is_file(): continue
        info = archive.stat()
        ids |= _archive_ids(str(archive), info.st_size, info.st_mtime_ns)
    return ids


@functools.lru_cache(maxsize=8)
def _archive_ids(path, size, mtime_ns):
    import zipfile
    with zipfile.ZipFile(path) as bundle:
        return frozenset(PurePosixPath(name).name[:-5] for name in bundle.namelist() if name.endswith(".json"))


def _trusted_rule(scanner_id, rule, known):
    """The rule ID the harness recognizes and the title it writes for it, ignoring any text the scanner returned."""
    rule = str(rule)
    if scanner_id == "semgrep":
        # Semgrep prefixes a local rule's ID with its config path (for example inputs.rules.<id>).
        match = next((rid for rid in known if rule == rid or rule.endswith("." + rid)), None)
        return (match, known[match]) if match else (UNRECOGNIZED, "Semgrep finding from a rule outside the harness rule set")
    return (rule if rule in known else UNRECOGNIZED), _FIXED_TITLES[scanner_id]


def _finding(scanner_id, rule, path, line, known=()):
    from .snapshot import redact_text
    safe_path = _safe_text(path)
    if safe_path.startswith("/src/"):
        safe_path = safe_path[5:]
    rule_id, title = _trusted_rule(scanner_id, rule, known)
    # The upper bound on line is the staged file's length, which only the controller can check (service._scan_source).
    return {"scanner_id": scanner_id, "rule_id": rule_id, "file": redact_text(safe_path),
            "line": line if type(line) is int and line > 0 else None,
            "title": title, "state": "corroborated_static"}


def _parse(scanner_id, output, exit_code, osv_ids=frozenset()):
    """Import one scanner's JSON. osv_ids are the provisioned database's IDs; an OSV ID outside them is unrecognized."""
    if scanner_id == "osv" and exit_code == 128:
        # OSV-Scanner v2 exits 128 when the repository has no lockfile or manifest it reads: a coverage gap, not a failure.
        return [], ["OSV-Scanner found no supported lockfile or manifest; dependency vulnerabilities were not checked."]
    if exit_code not in {0, 1}:
        raise ValueError("scanner exit failure")
    data = json.loads(output)
    findings, gaps = [], []
    omitted = {"sources": 0, "packages": 0, "findings": 0}

    def bounded(rows, kind):
        # Count only siblings we skipped. Never traverse a discarded subtree to count descendants.
        if not isinstance(rows, list):
            raise ValueError("schema")
        for index, row in enumerate(rows):
            if index == 1000 or len(findings) == 1000:
                omitted[kind] += len(rows) - index
                break
            yield row

    if scanner_id == "semgrep":
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise ValueError("schema")
        messages = _semgrep_messages()
        for row in bounded(data["results"], "findings"):
            findings.append(_finding(scanner_id, row["check_id"], row["path"], row.get("start", {}).get("line"), messages))
        if data.get("errors"):
            gaps.append("Semgrep reported analysis errors; affected coverage is incomplete.")
        if not data.get("paths", {}).get("scanned"):
            gaps.append("Semgrep did not provide a non-empty scanned path list.")
    elif scanner_id == "gitleaks":
        if not isinstance(data, list):
            raise ValueError("schema")
        rules = gitleaks_rule_ids()
        for row in bounded(data, "findings"):
            # Secret, Match, Entropy, Commit content and source snippets are
            # deliberately discarded even when upstream --redact is enabled.
            findings.append(_finding(scanner_id, row["RuleID"], row["File"], row.get("StartLine"), rules))
    else:
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise ValueError("schema")
        for source in bounded(data["results"], "sources"):
            path = source.get("source", {}).get("path", "")
            for package in bounded(source.get("packages", []), "packages"):
                for vuln in bounded(package.get("vulnerabilities", []), "findings"):
                    findings.append(_finding(scanner_id, vuln["id"], path, None, osv_ids))
        gaps.append("Offline OSV results depend on the supplied database age and ecosystem coverage; commit-level matching is unsupported offline.")
    if any(omitted.values()):
        gaps.append(f"Skipped at bounded limit: sources={omitted['sources']}, packages={omitted['packages']}, findings={omitted['findings']}")
    # A finding is a (rule, file, line) fact: the order and repetition the scanner chose carry nothing a reader needs,
    # so neither reaches the run record.
    findings = sorted({json.dumps(f, sort_keys=True): f for f in findings}.values(),
                      key=lambda f: (f["file"], f["line"] or 0, f["rule_id"]))
    unrecognized = sum(f["rule_id"] == UNRECOGNIZED for f in findings)
    if unrecognized:
        gaps.append(f"{unrecognized} {scanner_id} finding(s) named a rule the harness does not recognize; their rule text was not imported.")
    if exit_code == 1 and not findings:
        raise ValueError("nonzero exit with no parsed findings")
    return findings, gaps


# What a scanner reports is the container's choice of rule, file and line: run on the raw staging copy, code it was
# tricked into running could pick those to spell out a staged secret file, one finding at a time. A finding is imported
# only where its rule could have matched, and only so many per file; each limit narrows what such a choice can carry.
# A secret can sit in any file, so gitleaks findings are bound by the per-file limit alone.
FINDINGS_PER_FILE = 10
# A lockfile of an old project can name dozens of vulnerable releases; its OSV findings are bound by the packages it
# names as well.
OSV_FINDINGS_PER_FILE = 50
# The files semgrep reads for each language a harness rule names.
_LANGUAGE_SUFFIXES = {"python": (".py", ".pyi"), "javascript": (".js", ".jsx", ".mjs", ".cjs"),
                      "typescript": (".ts", ".tsx", ".mts", ".cts")}
# A script without a suffix is read by its #! line, as semgrep does.
_LANGUAGE_SHEBANGS = {"python": ("python",), "javascript": ("node",), "typescript": ("node", "deno", "ts-node")}
# The lockfiles and manifests of the two ecosystems the provisioned offline database covers (PyPI and npm).
_OSV_MANIFESTS = re.compile(r"(?i)(?:[^/]*requirements[^/]*\.txt|pipfile\.lock|poetry\.lock|pdm\.lock|uv\.lock|pylock(?:\.[^/]+)?\.toml"
                            r"|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock)")


def semgrep_rule_languages():
    """Rule ID -> the languages the harness's own rule file declares for it."""
    text = (_FIXTURES / "semgrep-rules.yml").read_text(encoding="utf-8")
    languages, current = {}, None
    for line in text.splitlines():
        match = re.match(r"\s*-\s+id:\s*(\S+)\s*$", line)
        if match:
            current = match[1]
            continue
        match = re.match(r"\s+languages:\s*\[([^\]]*)\]\s*$", line)
        if match and current:
            languages[current] = tuple(item.strip() for item in match[1].split(",") if item.strip())
    return languages


def osv_record_packages(offline_db_dir, ids):
    """Vulnerability ID -> the package names its record in the provisioned offline database affects, normalized as
    package_named compares them. An ID with no readable record affects nothing."""
    import zipfile
    found = {}
    wanted = set(ids)
    for archive in [Path(offline_db_dir)/"osv-scalibr"/name/"all.zip" for name in ("PyPI", "npm")] if offline_db_dir else []:
        if not wanted or not archive.is_file():
            continue
        with zipfile.ZipFile(archive) as bundle:
            members = set(bundle.namelist())
            for identifier in sorted(wanted):
                member = identifier + ".json"
                if member not in members:
                    continue
                try:
                    record = json.loads(bundle.read(member))
                    names = {_package_name(entry["package"]["name"]) for entry in record.get("affected", []) if isinstance(entry, dict)}
                except (ValueError, KeyError, TypeError):
                    names = set()
                found[identifier] = found.get(identifier, set()) | names
                wanted.discard(identifier)
    return {identifier: found.get(identifier, set()) for identifier in ids}


def _package_name(name):
    return re.sub(r"[-_.]+", "-", str(name)).lower()


def package_named(text, packages):
    """Whether a lockfile names one of the packages: as a whole name, compared as PEP 503 normalizes PyPI names."""
    words = set(re.findall(r"(?:@[a-z0-9-]+/)?[a-z0-9][a-z0-9-]*", re.sub(r"[-_.]+", "-", text.lower())))
    return bool(words & set(packages))


def _rule_applies(scanner_id, finding, text_of, languages, packages):
    path = PurePosixPath(finding["file"])
    if scanner_id == "semgrep":
        declared = languages.get(finding["rule_id"], ())
        if path.suffix.lower() in {suffix for language in declared for suffix in _LANGUAGE_SUFFIXES.get(language, ())}:
            return True
        if path.suffix:
            return False
        first = (text_of(finding["file"]) or "").split("\n", 1)[0]
        return first.startswith("#!") and any(word in first for language in declared for word in _LANGUAGE_SHEBANGS.get(language, ()))
    if scanner_id == "osv":
        text = text_of(finding["file"]) if _OSV_MANIFESTS.fullmatch(path.name) else None
        return text is not None and package_named(text, packages.get(finding["rule_id"], ()))
    return True


def admit_findings(scanner_id, findings, *, text_of, offline_db_dir=None):
    """The findings the harness imports, what it leaves out (limitations) and what its per-file limit cut (gaps).

    text_of(path) is the staged file's text, or None. A finding from a rule outside the harness's own list, or one
    naming a file its rule could not have matched, is left out: it decides nothing. A file's findings past the per-file
    limit are cut, in the scanner's sorted order, and the cut is a gap: some of them may be real."""
    languages = semgrep_rule_languages() if scanner_id == "semgrep" else {}
    packages = osv_record_packages(offline_db_dir, {f["rule_id"] for f in findings if f.get("rule_id") != UNRECOGNIZED}) if scanner_id == "osv" else {}
    unrecognized = [f for f in findings if f.get("rule_id") == UNRECOGNIZED]
    recognized = [f for f in findings if f.get("rule_id") != UNRECOGNIZED]
    applies = [f for f in recognized if not f.get("file") or _rule_applies(scanner_id, f, text_of, languages, packages)]
    limit = OSV_FINDINGS_PER_FILE if scanner_id == "osv" else FINDINGS_PER_FILE
    kept, per_file, cut = [], {}, {}
    for finding in applies:
        count = per_file[finding.get("file")] = per_file.get(finding.get("file"), 0) + 1
        if count <= limit:
            kept.append(finding)
        else:
            cut[finding.get("file")] = cut.get(finding.get("file"), 0) + 1
    limitations, gaps = [], []
    if unrecognized:
        limitations.append(f"{len(unrecognized)} finding(s) from a rule outside the harness's own rule set were not imported")
    if len(applies) < len(recognized):
        limitations.append(f"{len(recognized) - len(applies)} finding(s) named a file their rule does not apply to and were not imported")
    if cut:
        files = sorted(cut, key=str)
        gaps.append(f"{sum(cut.values())} finding(s) past the per-file import limit of {limit} were not imported: "
                    + ", ".join(str(name) for name in files[:10]) + (f" (+{len(files) - 10} more)" if len(files) > 10 else ""))
    return kept, limitations, gaps
