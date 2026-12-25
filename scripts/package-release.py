"""Package only project deliverables; exclude credentials, live data, caches and local tool state.

  python scripts/package-release.py                  write source-manifest.sha256, the release archive, its SBOMs and SHA256SUMS
  python scripts/package-release.py --manifest-only  regenerate source-manifest.sha256 only
  python scripts/package-release.py --check          fail if source-manifest.sha256 does not match the tree
  python scripts/package-release.py --sbom PATH      write the release's SBOM only
  python scripts/package-release.py --tools-sbom PATH [--arch amd64|arm64]  write the aggregate tool inventory (default amd64)
                                                      add --tool-runtime python or node for a specific target

The SBOM (CycloneDX 1.6 JSON) lists what the release runs: every pin of requirements.lock.txt, with the sha256 of each
file PyPI publishes for it, and every npm package frontend/dist is built from (frontend/package-lock.json without its
dev dependencies), with its sha512 and license. It is read from the lock files alone, so one commit gives the same
bytes anywhere; SOURCE_DATE_EPOCH, when set, becomes its timestamp. The test and lint tools, the images and the
operator's models are not in it: the images are built from deploy/ by the operator.

The tool image (deploy/worker/Dockerfile.tools.locked) has an SBOM of its own for each architecture it is built on,
amd64 and arm64, as its base image is a multi-platform index: read the same way from what its Dockerfile installs, both
Python locks of deploy/worker/locks with their hashes, every package of its npm lock that npm ci installs on Linux on
that architecture (one limited to another operating system, another CPU, or musl rather than the base image's glibc is
left out, and so is what cannot do without such a package or only such packages bring in), the Debian packages at the versions apt-get names, the base image by digest, and the node binary copied from the
node build stage at the version its ARG pins. npm is mounted only during the build. The
base image's own operating system packages are not in it, and the image the operator builds is not scanned: this is what the locks say it holds.
No purl type names node, so its entry also carries the NVD CPE Syft gives a node binary: a scanner that matches by CPE,
such as Grype or Dependency-Track, can look up node's CVEs with it, while Trivy, which does not match against NVD, cannot.
Scanner executable SBOMs describe embedded Go modules per architecture, excluding the runtime base image. SHA256SUMS names the archive and every SBOM; .github/workflows/release.yml
builds them from a version tag and attests their provenance.
"""
from pathlib import Path, PureWindowsPath
import argparse
import base64
from collections import defaultdict
from datetime import UTC, datetime
import hashlib
import json
import os
import re
import subprocess
import sys
from typing import NamedTuple
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.2.2"
MANIFEST = "source-manifest.sha256"
PRIVATE = (".env", "local-secrets.", ".data")
# Claude Code configuration for cloud sessions is committed but is not part of the product.
AGENT_STATE = (".claude",)
AGENT_NOTES = ("CLAUDE.md", "AGENTS.md")


def deliverables(root=ROOT):
    # Git decides what ships, so editor or agent state and scratch files never enter a release; the built UI is added explicitly.
    tracked = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True).stdout.decode("utf-8").split("\0")
    built = [p.relative_to(root).as_posix() for p in (root/"frontend"/"dist").rglob("*")]
    names = {name for name in tracked+built if name and name != MANIFEST and (root/name).is_file() and not (root/name).is_symlink()
             and not any(part.startswith(PRIVATE) or part in AGENT_STATE for part in PureWindowsPath(name).parts)
             and name not in AGENT_NOTES}
    return sorted(names, key=PureWindowsPath)


def render(names, root=ROOT):
    # CRLF and Windows path order on every platform, so Linux and Windows reproduce the same committed bytes.
    return "".join(hashlib.sha256((root/name).read_bytes()).hexdigest()+"  "+name+"\r\n" for name in names).encode("utf-8")


def check(root=ROOT):
    expected = render(deliverables(root), root)
    recorded = (root/MANIFEST).read_bytes() if (root/MANIFEST).is_file() else b""
    if expected == recorded:
        return []
    old, new = set(recorded.decode("utf-8").splitlines()), set(expected.decode("utf-8").splitlines())
    return sorted({line.split("  ", 1)[1] for line in old ^ new}, key=PureWindowsPath)


def _python_components(lock):
    """The pins of a hash-checked Python lock, each with every hash pip accepts for it."""
    text = lock.read_text(encoding="ascii")
    components = []
    for entry in re.findall(r"^[A-Za-z0-9][^\r\n]*(?:\r?\n {4}[^\r\n]*)*", text, re.M):
        name, version = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([^ ;\\\r\n]+)", entry).groups()
        purl_name = re.sub(r"[-_.]+", "-", name).lower()
        purl = f"pkg:pypi/{purl_name}@{version}"
        components.append({"type": "library", "bom-ref": purl, "name": name, "version": version, "purl": purl,
                           # One hash per file PyPI publishes for the release; pip accepts only these.
                           "hashes": [{"alg": "SHA-256", "content": digest} for digest in re.findall(r"--hash=sha256:([0-9a-f]{64})", entry)]})
    return components


def _npm_installs(allowed, value):
    """Whether npm installs a package whose lock entry limits a platform field (os, cpu or libc) to allowed on a machine
    where that field is value, as npm-install-checks reads it: a field written as a string is one entry; "any" alone
    admits every value; a "!value" entry excludes value; and the other entries admit only the values they name, so a
    list of exclusions alone, or an empty one, admits every value it does not exclude. A field that is not set, or set
    to an empty string, is no limit."""
    if not allowed:
        return True
    entries = [allowed] if isinstance(allowed, str) else allowed
    if entries == ["any"]:
        return True
    excluded = [entry[1:] for entry in entries if entry.startswith("!")]
    if value in excluded:
        return False
    admitted = [entry for entry in entries if not entry.startswith("!")]
    return value in admitted or not admitted


def _npm_installed_paths(packages, platform, lock_name):
    """The lock paths npm installs on platform, as arborist decides. Every dependency is found as Node finds it, in the
    nearest node_modules above the package that needs it: the project's own, development ones included, and the
    dependencies, optional dependencies and peers of each package. A package the lock limits to another platform is
    skipped, and with it every package that depends on it other than optionally, up to the optional dependencies that
    brought them in (optional-set.js); what only skipped packages bring in is not reached. One that no optional
    dependency leads to makes npm ci fail with EBADPLATFORM, and is refused; the error names lock_name."""
    def entry_installs(info):
        return all(_npm_installs(info.get(field), value) for field, value in platform.items())

    def resolve(path, name):
        while True:
            candidate = (path + "/" if path else "") + "node_modules/" + name
            if candidate in packages:
                return candidate
            if not path:
                return None
            path = path.rsplit("/node_modules/", 1)[0] if "/node_modules/" in path else ""

    # Each dependency as an edge, optional when npm can do without it. A name has one edge, read as arborist's _loadDeps
    # reads them, a later field replacing an earlier one: peers (optional when peerDependenciesMeta says so), then
    # dependencies, then optional dependencies, then the project's own development dependencies.
    needs, needed_by = defaultdict(list), defaultdict(list)
    for path, info in packages.items():
        optional_peers = {name for name, meta in info.get("peerDependenciesMeta", {}).items() if meta.get("optional")}
        edges = {name: name in optional_peers for name in info.get("peerDependencies", {})}
        edges |= dict.fromkeys(info.get("dependencies", {}), False)
        edges |= dict.fromkeys(info.get("optionalDependencies", {}), True)
        if not path:
            edges |= dict.fromkeys(info.get("devDependencies", {}), False)
        for name, optional in edges.items():
            found = resolve(path, name)
            if found is not None:
                needs[path].append((found, optional))
                needed_by[found].append((path, optional))

    def walk(start, follow):
        seen, pending = {start}, [start]
        while pending:
            for found, optional in follow[pending.pop()]:
                if not optional and found not in seen:
                    seen.add(found)
                    pending.append(found)
        return seen

    required = walk("", needs)
    skipped = set()
    for path in sorted(path for path, info in packages.items() if path and not entry_installs(info)):
        if path in required:
            raise ValueError(f"{lock_name}: npm ci fails on {', '.join(f'{field}={value}' for field, value in platform.items())}: "
                             f"{path} is limited to another platform and no optional dependency leads to it")
        skipped |= walk(path, needed_by)
    reached, pending = {""}, [""]
    while pending:
        for found, _ in needs[pending.pop()]:
            if found not in reached and found not in skipped:
                reached.add(found)
                pending.append(found)
    return reached


def _npm_components(lock, shipped_only=True, platform=None):
    """The packages of an npm lock; with shipped_only, only those that are not development dependencies. Given platform,
    a mapping of os, cpu and libc to the values of the machine npm runs on, only what npm installs there is listed
    (_npm_installed_paths): a package the lock limits to another platform is left out, with every package that cannot do
    without it up to the optional dependency that brought them in, and what only such packages bring in; one npm cannot
    skip is refused, as npm ci fails on it."""
    packages = json.loads(lock.read_text(encoding="utf-8"))["packages"]
    lock_name = lock.relative_to(ROOT).as_posix() if lock.is_relative_to(ROOT) else str(lock)
    installed = _npm_installed_paths(packages, platform, lock_name) if platform else set(packages)
    components = []
    for path, info in sorted(packages.items()):
        if not path or (shipped_only and (info.get("dev") or info.get("devOptional"))):
            continue
        if path not in installed:
            continue
        name = path.rsplit("node_modules/", 1)[-1]
        purl = "pkg:npm/" + name.replace("@", "%40", 1) + "@" + info["version"]
        # The same version nested under several packages is one package, listed once.
        if any(c["bom-ref"] == purl for c in components):
            continue
        component = {"type": "library", "bom-ref": purl, "name": name, "version": info["version"], "purl": purl}
        algorithm, _, value = info.get("integrity", "").partition("-")
        if algorithm == "sha512":
            component["hashes"] = [{"alg": "SHA-512", "content": base64.b64decode(value).hex()}]
        if info.get("license"):
            component["licenses"] = [{"expression": info["license"]}]
        components.append(component)
    return components


def _tool_python_components(root):
    """Both Python locks the tool image installs: its build backend first, then the tools."""
    locks = root/"deploy"/"worker"/"locks"
    components = _python_components(locks/"python-build-requirements.txt") + _python_components(locks/"python-requirements.txt")
    # A local build does not have the hashes of the upstream wheels.
    for component in components:
        if component["name"] == "base2048":
            digest = "51d9eeae723b8aa84d9721211ca3b62a20cb2b884efbf53b61b3c3a7c440969d"
            if component["version"] != "0.1.3" or not any(h["content"] == digest for h in component["hashes"]):
                raise ValueError("Review the base2048 build and source hash before changing this pin")
            purl = "pkg:pypi/base2048@0.1.3%2Bvibeaudit.1"
            del component["hashes"]
            component.update({"version": "0.1.3+vibeaudit.1", "purl": purl, "bom-ref": purl,
                              "properties": [{"name": "vibeaudit:source:sha256", "value": digest},
                                             {"name": "vibeaudit:build", "value": "deploy/worker/base2048/build.sh"}]})
    return components


# The architectures a tool image SBOM is written for, each with the CPU npm reads on it as process.arch. The base image
# is a multi-platform index, so the image is of whichever one builds it.
TOOL_IMAGE_ARCHITECTURES = {"amd64": "x64", "arm64": "arm64"}
# The one --tools-sbom writes unless --arch names another: the architecture of the host that validated the image.
TOOL_IMAGE_DEFAULT_ARCH = "amd64"


def _tool_npm_components(root, arch):
    """The tool image's npm packages on arch: npm ci installs every package of its lock, development ones included, except
    one the lock limits to an operating system other than Linux, a CPU other than arch's, or a libc other than the glibc
    of the Debian base image, every package that cannot do without such a one up to the optional dependency that brought
    them in, and what only such packages bring in. A lock npm ci would fail on there is refused (_npm_components)."""
    platform = {"os": "linux", "cpu": TOOL_IMAGE_ARCHITECTURES[arch], "libc": "glibc"}
    return _npm_components(root/"deploy"/"worker"/"locks"/"package-lock.json", shipped_only=False, platform=platform)


class _KnownCopy(NamedTuple):
    """A component the tool image copies from a build stage: its name, the purl it has at a version, and the ARG of the
    final stage that pins that version, which the build checks against the copied binary (Dockerfile.tools.locked).
    cpe_template is set only for a component that no purl type names and OSV holds no advisories for: the CPE NVD files
    its CVEs under, with {version} standing for the version, so a scanner that matches by CPE can look them up."""
    name: str
    purl_prefix: str
    version_arg: str
    cpe_template: str | None = None


# What the tool image copies from a build stage, by the path COPY --from names.
_COPIED_FROM_STAGE = {"/usr/local/bin/node": _KnownCopy("node", "pkg:generic/node@", "NODE_VERSION",
                                                        "cpe:2.3:a:nodejs:node.js:{version}:*:*:*:*:*:*:*"),
                      "/usr/local/lib/node_modules/npm": _KnownCopy("npm", "pkg:npm/npm@", "NPM_VERSION")}


class _Arg(NamedTuple):
    """An ARG of the Dockerfile: the index of the stage it is in (-1 before the first FROM), its name and its value
    (None when it is declared without one)."""
    stage_index: int
    name: str
    value: str | None


class _CopyFrom(NamedTuple):
    """A COPY --from, read: the line as written, the stage it copies from (lowercased, as Docker matches stage names),
    whether its operands are in the JSON form, and its sources and destination."""
    line: str
    stage: str
    json_form: bool
    sources: tuple
    destination: str | None

    @classmethod
    def read(cls, line, stage, words):
        operands = _operands(words)
        # Every operand but the last is a source; the last is the destination.
        return cls(line, stage.lower(), bool(operands) and operands[0].startswith("["), tuple(operands[:-1]),
                   operands[-1] if operands else None)


def _operands(words):
    """An instruction's words that are not flags such as --platform or --chown."""
    return [word for word in words if not word.startswith("--")]


def _unquoted(value):
    """An ARG's value as Docker reads it: without the quotes around it."""
    return value[1:-1] if len(value) > 1 and value[0] == value[-1] and value[0] in "\"'" else value


def _missing_pin_reason(copied, stage, final_args, global_args):
    """Why the final stage gives no version for what it copies from stage, for the error that refuses it."""
    if copied.version_arg in final_args:
        return (f"Dockerfile.tools.locked: ARG {copied.version_arg} in its final stage has no value; write the version there "
                f"(ARG {copied.version_arg}=<version>), which is where the tool image's SBOM reads the {copied.name} it copies from {stage}")
    if copied.version_arg in global_args:
        return (f"Dockerfile.tools.locked: ARG {copied.version_arg} is set only before the first FROM, which its final stage "
                f"cannot see; set it in the final stage, which pins the {copied.name} it copies from {stage}")
    return (f"Dockerfile.tools.locked has no ARG {copied.version_arg} in its final stage, which pins the "
            f"{copied.name} it copies from {stage}")


def _copied_components(copies, stages, final_args, global_args):
    """The components COPY --from brings into the image, from each _CopyFrom in copies; stages holds the image of each
    named stage, final_args the final stage's ARGs (a value of None when declared without one) and global_args those set
    before the first FROM. A COPY this cannot read, or a path it cannot name, is refused."""
    pins = {name: value for name, value in final_args.items() if value is not None}
    components = []
    for copy_from in copies:
        stage = copy_from.stage
        if stage.isdigit():
            raise ValueError(f"Dockerfile.tools.locked: {copy_from.line!r} copies from stage {stage} by index; name the stage with FROM ... AS")
        if stage not in stages:
            # A stage name has no registry, tag or digest in it; such a --from names an image to copy from.
            if any(mark in stage for mark in ":/@"):
                raise ValueError(f"Dockerfile.tools.locked: {copy_from.line!r} copies from the image {stage}, not a stage; "
                                 "the tool image's SBOM reads only files copied from a FROM ... AS stage")
            raise ValueError(f"Dockerfile.tools.locked copies from {stage}, which no FROM ... AS names")
        if copy_from.json_form:
            raise ValueError(f"Dockerfile.tools.locked: {copy_from.line!r} uses the JSON form of COPY, which the tool image's SBOM cannot read")
        for path in copy_from.sources:
            if path not in _COPIED_FROM_STAGE:
                raise ValueError(f"Dockerfile.tools.locked copies {path} from {stage}; the tool image's SBOM does not know what it is")
            copied = _COPIED_FROM_STAGE[path]
            if copied.version_arg not in pins:
                raise ValueError(_missing_pin_reason(copied, stage, final_args, global_args))
            version = pins[copied.version_arg]
            # A version that is not one, an unexpanded ${V} or a value cut at a space, would go into the SBOM as it stands.
            if not re.fullmatch(r"\d+\.\d+\.\d+", version):
                raise ValueError(f"Dockerfile.tools.locked: ARG {copied.version_arg} is {version!r}, not a version such as 1.2.3")
            purl = copied.purl_prefix + version
            ancestor = {key: stages[stage][key] for key in ("type", "name", "version", "purl")}
            component = {"type": "application", "bom-ref": purl, "name": copied.name, "version": version, "purl": purl}
            if copied.cpe_template:
                component["cpe"] = copied.cpe_template.format(version=version)
            components.append(component | {"pedigree": {"ancestors": [ancestor]}})
    return components


# Names apt reads as a suite that are aliases rather than release codenames: stable and the rest point at whichever
# release holds that role now, sid and experimental at no release at all.
_DEBIAN_ALIASES = {"oldoldstable", "oldstable", "stable", "testing", "unstable", "sid", "experimental"}


def _debian_release(dockerfile):
    """The codename of the one Debian release whose suites the Dockerfile's apt sources name, read from their Suites
    lines with any suffix dropped: bookworm for bookworm, bookworm-updates and bookworm-security. Comment lines are
    skipped. It is refused when no Suites line is found; when a suite, before any suffix, is an alias such as stable or
    sid, or anything but lowercase letters, such as an unexpanded $VAR; and when the suites name more than one release.
    The caller reads it only when the Dockerfile pins apt packages."""
    sources = "\n".join(line for line in dockerfile.splitlines() if not line.lstrip().startswith("#"))
    suites = [suite for line in re.findall(r"Suites:([^'\"\n]*)", sources) for suite in line.split()]
    if not suites:
        raise ValueError("Dockerfile.tools.locked pins apt packages but writes apt sources with no Suites, so the Debian "
                         "release they come from is not known")
    codenames = [suite.split("-", 1)[0] for suite in suites]
    # Each suite first, so one that is no codename is named as such rather than counted as another release.
    for suite, codename in zip(suites, codenames, strict=True):
        if codename in _DEBIAN_ALIASES:
            raise ValueError(f"Dockerfile.tools.locked: its apt sources' Suites name {suite}, an alias rather than a "
                             "Debian release codename such as bookworm")
        if not re.fullmatch(r"[a-z]+", codename):
            raise ValueError(f"Dockerfile.tools.locked: its apt sources' Suites name {suite}, not a Debian release codename such as bookworm")
    releases = sorted(set(codenames))
    if len(releases) > 1:
        raise ValueError(f"Dockerfile.tools.locked writes apt sources with Suites of more than one Debian release: {', '.join(releases)}")
    return releases[0]


# Only this exact read-only, build-only npm invocation is exempt from COPY accounting.
_NPM_INSTALL = (
    'RUN --mount=type=bind,from=node,source=/usr/local/lib/node_modules/npm,target=/opt/npm,ro '
    '--mount=type=tmpfs,target=/root/.npm test "$(node /opt/npm/bin/npm-cli.js --version)" = "$NPM_VERSION" '
    '&& node /opt/npm/bin/npm-cli.js ci --ignore-scripts --no-audit --no-fund && ln -s '
    '/opt/vibe-tools/node_modules/.bin/promptfoo /usr/local/bin/promptfoo'
)


# Only the locked base2048 package leaves the builder. The Rust toolchain stays there.
_NATIVE_BUILD = (
    'RUN --mount=type=bind,from=buildpython,source=/usr/local,target=/opt/python,ro sh /build/build.sh',
    'RUN --mount=type=bind,from=base2048,source=/wheels,target=/wheels,ro '
    'python3 -m pip install --no-index --no-deps --require-hashes -r /wheels/requirements.txt',
)


def _tool_image_components(root):
    """The base image by digest; what is copied from a build stage, at the version the final stage's ARGs pin, with that
    stage's image as its ancestor; and the Debian packages apt-get installs at their pinned versions. Every FROM and
    COPY --from is read, in any case and indentation; one it cannot read is refused rather than skipped, so no stage
    passes for the image and nothing copied in goes unlisted. The Debian packages, when any is pinned, carry the release
    the apt sources' Suites name; Suites that are missing, name an alias or anything but a codename, or name more than
    one release are refused (_debian_release)."""
    dockerfile = re.sub(r"\\\r?\n\s*", " ", (root/"deploy"/"worker"/"Dockerfile.tools.locked").read_text(encoding="utf-8"))
    # Accept only these two rootfs copies from the pinned build stages.
    python_projection = "FROM scratch AS tools-python\nCOPY --from=python-deps /rootfs/ /\n"
    if dockerfile.count(python_projection) != 1:
        raise ValueError("Missing locked Python runtime projection")
    dockerfile = dockerfile.replace(python_projection, "")
    native_copy = "COPY --from=base2048 /sqlite-out/libsqlite3.so.0 /native/libsqlite3.so.0"
    if dockerfile.count(native_copy) != 1 or "ADD --checksum=sha256:1d9c4569215c99f8e8e1c4a8aa405a89105de45bb1ce010a6bfba9dfa74049e8 https://sqlite.org/2026/sqlite-autoconf-3550000.tar.gz /sqlite.tar.gz" not in dockerfile:
        raise ValueError("Missing locked SQLite build")
    dockerfile = dockerfile.replace(native_copy, "")
    projection = "FROM scratch AS tools-node\nCOPY --from=node-deps /rootfs/ /\n"
    if dockerfile.count(projection) != 1:
        raise ValueError("Missing locked Node runtime projection")
    dockerfile = dockerfile.replace(projection, "")
    images, stages, args, copies = [], {}, [], []
    native_steps = []
    for line in (raw.strip() for raw in dockerfile.splitlines()):
        # Any whitespace, a tab as well as a space, separates an instruction from its arguments.
        instruction, *rest = line.split(None, 1) or [""]
        words = rest[0].split() if rest else []
        normalized = " ".join(line.split())
        if normalized in _NATIVE_BUILD:
            native_steps.append(normalized)
            continue
        if normalized == _NPM_INSTALL:
            continue
        # Files come from another stage only through COPY --from, which is read below; a RUN --mount=...,from= or an
        # ONBUILD COPY --from would bring them in unlisted.
        if instruction and not instruction.startswith("#") and instruction.upper() != "COPY" and "from=" in line.lower():
            raise ValueError(f"Dockerfile.tools.locked: {line!r} takes files from another stage; only COPY --from is read")
        if instruction.upper() == "FROM":
            # FROM [--platform=...] <image> [AS <stage>]
            operands = _operands(words)
            if not (len(operands) == 1 or (len(operands) == 3 and operands[1].upper() == "AS")):
                raise ValueError(f"Dockerfile.tools.locked: cannot read the FROM in {line!r}")
            if operands[0].lower() in stages:
                raise ValueError(f"Dockerfile.tools.locked: FROM {operands[0]} builds on the earlier stage {operands[0]}; "
                                 "the tool image's SBOM reads only FROM an image pinned by digest")
            pinned = re.fullmatch(r"(\S+)/([^/@\s]+)@sha256:([0-9a-f]{64})", operands[0])
            if not pinned:
                raise ValueError(f"Dockerfile.tools.locked: FROM {operands[0]} is not pinned by digest")
            registry, name, digest = pinned.groups()
            purl = f"pkg:oci/{name}@sha256%3A{digest}?repository_url={registry}/{name}"
            images.append({"type": "container", "bom-ref": purl, "name": name, "version": "sha256:" + digest, "purl": purl,
                           "hashes": [{"alg": "SHA-256", "content": digest}]})
            if len(operands) == 3:
                stages[operands[2].lower()] = images[-1]
        elif instruction.upper() == "ARG":
            # Scoped to the stage it is in: an ARG before the first FROM is not visible to a RUN. Docker drops the quotes
            # around a value; so does the version the SBOM records.
            for word in words:
                name, has_value, value = word.partition("=")
                args.append(_Arg(len(images) - 1, name, _unquoted(value) if has_value else None))
        elif instruction.upper() == "COPY":
            stage = next((word.split("=", 1)[1] for word in words if word.lower().startswith("--from=")), None)
            if stage is not None:
                copies.append(_CopyFrom.read(line, stage, words))
    if not images:
        raise ValueError("Dockerfile.tools.locked has no FROM")
    # The last FROM is the image itself, named or not; an earlier stage is in it only as far as files are copied from it.
    # An ARG declared again without a value keeps the one it was set to, as in Docker.
    if len(images) != 5 or stages.get("python-deps") != images[-1]:
        raise ValueError("Mismatched Python stages for tool runtimes")
    final_args, global_args = {}, {}
    for arg in args:
        if arg.stage_index == len(images) - 1 and (arg.value is not None or arg.name not in final_args):
            final_args[arg.name] = arg.value
        elif arg.stage_index == -1 and arg.value is not None:
            global_args[arg.name] = arg.value
    components = [images[-1], *_copied_components(copies, stages, final_args, global_args)]
    if "target=/opt/npm,ro" in dockerfile and not re.fullmatch(r"\d+\.\d+\.\d+", final_args.get("NPM_VERSION") or ""):
        raise ValueError("Dockerfile.tools.locked requires a pinned NPM_VERSION for build-only npm")
    if tuple(native_steps) != _NATIVE_BUILD:
        raise ValueError("Missing locked base2048 build or installation")
    distro = None
    for line in re.findall(r"apt-get install ([^&]+)", dockerfile):
        for item in line.split():
            if "=" in item and not item.startswith("-"):
                name, version = item.split("=", 1)
                # Read only once a package is pinned: a Dockerfile that installs none from apt needs no Suites.
                distro = distro or _debian_release(dockerfile)
                # purl percent-encodes the + of a Debian version.
                purl = f"pkg:deb/debian/{name}@{version.replace('+', '%2B')}?distro={distro}"
                components.append({"type": "library", "bom-ref": purl, "name": name, "version": version, "purl": purl})
    return components


def _cyclonedx_document(component, components, depends):
    """A CycloneDX 1.6 document as bytes, its serial number derived from its content."""
    metadata = {"component": component,
                "tools": {"components": [{"type": "application", "name": "scripts/package-release.py", "version": VERSION}]}}
    if os.environ.get("SOURCE_DATE_EPOCH"):
        metadata["timestamp"] = datetime.fromtimestamp(int(os.environ["SOURCE_DATE_EPOCH"]), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    document = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": metadata,
                "components": components, "dependencies": [{"ref": component["bom-ref"], "dependsOn": depends}]}
    body = json.dumps(document, indent=2, sort_keys=True)
    document["serialNumber"] = "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, "vibe-audit-sbom:" + hashlib.sha256(body.encode()).hexdigest()))
    return (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")


def tools_sbom(root=ROOT, arch=TOOL_IMAGE_DEFAULT_ARCH, *, runtime="aggregate"):
    """The CycloneDX 1.6 SBOM, as bytes, of the tool image built on arch, one of TOOL_IMAGE_ARCHITECTURES: reproducible
    from its Dockerfile and lock files."""
    if arch not in TOOL_IMAGE_ARCHITECTURES:
        raise ValueError(f"the tool image's SBOM is written for {', '.join(TOOL_IMAGE_ARCHITECTURES)}, not {arch}")
    base, node, *apt = _tool_image_components(root)
    if runtime == "aggregate":
        components = [base, node, *apt] + _tool_python_components(root) + _tool_npm_components(root, arch)
        name = "vibeaudit-tools"
    elif runtime in {"python", "node"}:
        profile = json.loads((root / "deploy/debian-packages.lock.json").read_text(encoding="ascii"))["platforms"][arch]
        if runtime == "python":
            pins = profile["python"]
            components = [base, *apt] + _tool_python_components(root)
            ref = "pkg:generic/sqlite@3.55.0"
            components.append({"type": "library", "bom-ref": ref, "purl": ref, "name": "sqlite", "version": "3.55.0",
                               "description": "Source build without FTS5, session or CLI",
                               "externalReferences": [{"type": "distribution", "url": "https://sqlite.org/2026/sqlite-autoconf-3550000.tar.gz",
                                                       "hashes": [{"alg": "SHA-256", "content": "1d9c4569215c99f8e8e1c4a8aa405a89105de45bb1ce010a6bfba9dfa74049e8"}]}]})
        else:
            pins = profile["tools-node"]
            components = [base, node] + _tool_npm_components(root, arch)
        for pin in pins:
            package, version = pin.split("@")
            ref = f"pkg:deb/debian/{package}@{version.replace('+', '%2B').replace(':', '%3A')}?distro=trixie"
            components.append({"type": "library", "bom-ref": ref, "name": package, "version": version, "purl": ref})
        name = f"vibeaudit-tools-{runtime}"
    else:
        raise ValueError("Unknown tool runtime")
    image = f"pkg:generic/{name}@{VERSION}?arch={arch}"
    component = {"type": "container", "bom-ref": image, "name": name, "version": VERSION, "purl": image,
                 "description": "Combined tool inputs" if runtime == "aggregate" else f"Dockerfile.tools.locked target tools-{runtime}"}
    return _cyclonedx_document(component, components, sorted(c["bom-ref"] for c in components))


def sbom(root=ROOT):
    """The release's CycloneDX 1.6 SBOM as bytes: reproducible from the lock files, its serial number derived from them."""
    project = "pkg:generic/vibe-audit@" + VERSION
    # The product's lock holds exactly what pyproject's dependencies need; the console ships its lock's non-development packages.
    python, npm = _python_components(root/"requirements.lock.txt"), _npm_components(root/"frontend"/"package-lock.json")
    lock = json.loads((root/"frontend"/"package-lock.json").read_text(encoding="utf-8"))["packages"][""]
    direct = [re.split(r"[\[=<>!~ ]", spec, maxsplit=1)[0] for spec in _project_dependencies(root)]
    depends = sorted({c["bom-ref"] for c in python if re.sub(r"[-_.]+", "-", c["name"]).lower() in {re.sub(r"[-_.]+", "-", d).lower() for d in direct}}
                     | {c["bom-ref"] for c in npm if c["name"] in lock.get("dependencies", {})})
    component = {"type": "application", "bom-ref": project, "name": "vibe-audit", "version": VERSION,
                 "licenses": [{"license": {"id": "Apache-2.0"}}], "purl": project}
    return _cyclonedx_document(component, python + npm, depends)


def _project_dependencies(root):
    import tomllib
    return tomllib.loads((root/"pyproject.toml").read_text(encoding="utf-8"))["project"]["dependencies"]


def scanner_sbom(root, role, arch):
    """Describe the verified executable, excluding the Debian packages of its container."""
    directory = root / "deploy/scanners/locks" / role
    checksums = {name: digest for digest, name in map(str.split, (directory / "SHA256SUMS").read_text(encoding="ascii").splitlines())}
    digest = checksums[f"scanner-{arch}"]
    if not re.fullmatch("[a-f0-9]{64}", digest):
        raise ValueError("Invalid scanner SHA256")
    modules = []
    for name, version, checksum in map(str.split, (directory / "modules.lock").read_text(encoding="ascii").splitlines()):
        ref = f"pkg:golang/{name.lower()}@{version}"
        modules.append({"type": "library", "name": name, "version": version, "bom-ref": ref, "purl": ref,
                        "properties": [{"name": "vibeaudit:go:h1", "value": checksum}]})
    stdlib = "pkg:golang/stdlib@v1.27.5"
    modules.append({"type": "library", "name": "stdlib", "version": "v1.27.5", "bom-ref": stdlib, "purl": stdlib})
    component = {"type": "application", "name": role, "version": modules[0]["version"].removeprefix("v") + "+vibeaudit.1",
                 "bom-ref": f"{role}-linux-{arch}", "hashes": [{"alg": "SHA-256", "content": digest}],
                 "properties": [{"name": "vibeaudit:platform", "value": f"linux/{arch}"}]}
    return _cyclonedx_document(component, modules, sorted(m["bom-ref"] for m in modules))


def package(root=ROOT):
    names = deliverables(root)
    (root/MANIFEST).write_bytes(render(names, root))
    names.append(MANIFEST)
    archive = root.parent/("vibe-audit-"+VERSION+".zip")
    bill = sbom(root)
    tools = {arch: tools_sbom(root, arch) for arch in TOOL_IMAGE_ARCHITECTURES}
    # The SBOMs go into the archive and next to it, where a scanner can read them without unpacking anything; the tool
    # image has one per architecture it is built on.
    sbom_file = root.parent/("vibe-audit-"+VERSION+".cdx.json")
    sbom_file.write_bytes(bill)
    tools_files = {arch: root.parent/f"vibe-audit-{VERSION}-tools-{arch}.cdx.json" for arch in tools}
    for runtime in ("python", "node"):
        for arch in TOOL_IMAGE_ARCHITECTURES:
            key = f"{runtime}-{arch}"
            tools[key] = tools_sbom(root, arch, runtime=runtime)
            tools_files[key] = root.parent/f"vibe-audit-{VERSION}-tools-{key}.cdx.json"
    scanners = {f"{role}-{arch}": scanner_sbom(root, role, arch) for role in ("gitleaks", "osv") for arch in TOOL_IMAGE_ARCHITECTURES}
    scanner_files = {name: root.parent/f"vibe-audit-{VERSION}-{name}.cdx.json" for name in scanners}
    for name, path in scanner_files.items():
        path.write_bytes(scanners[name])
    for arch, path in tools_files.items():
        path.write_bytes(tools[arch])
    # ZIP stores a timezone-free DOS date with two-second resolution. Never
    # inherit the checkout's mtimes, local timezone, umask or Windows mode bits.
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH") or 315532800)
    stamp = datetime.fromtimestamp(max(315532800, epoch), UTC).timetuple()[:6]
    index = subprocess.check_output(["git", "ls-files", "--stage", "-z"], cwd=root).decode("utf-8")
    executable = {row.partition("\t")[2] for row in index.split("\0") if row.startswith("100755 ")}
    with zipfile.ZipFile(archive, "w") as output:
        def write(name, content):
            member = zipfile.ZipInfo("vibe-audit/" + name, stamp)
            member.create_system = 3
            member.external_attr = (0o100755 if name in executable else 0o100644) << 16
            output.writestr(member, content, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)

        for name in names:
            write(name, (root / name).read_bytes())
        write("sbom.cdx.json", bill)
        for arch, tool_bill in tools.items():
            write(f"tools-sbom-{arch}.cdx.json", tool_bill)
        for name, scanner_bill in scanners.items():
            write(f"{name}.cdx.json", scanner_bill)
    with zipfile.ZipFile(archive) as output:
        assert output.testzip() is None
        packed = output.namelist()
        assert "vibe-audit/frontend/dist/index.html" in packed
        assert "vibe-audit/docs/VALIDATION.md" in packed
        assert output.read("vibe-audit/sbom.cdx.json") == bill
        assert all(output.read(f"vibe-audit/tools-sbom-{arch}.cdx.json") == tool_bill for arch, tool_bill in tools.items())
        assert not any(part.startswith(PRIVATE) or part in {".claude", ".git", "node_modules", "__pycache__"} for name in packed for part in Path(name).parts[1:])
    checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
    archive.with_suffix(".zip.sha256").write_text(checksum+"  "+archive.name+"\n", encoding="ascii")
    # One list of every published file, in the format sha256sum -c reads.
    checksums = root.parent/("vibe-audit-"+VERSION+".SHA256SUMS")
    checksums.write_text("".join(hashlib.sha256(path.read_bytes()).hexdigest()+"  "+path.name+"\n" for path in (archive, sbom_file, *tools_files.values(), *scanner_files.values())),
                         encoding="ascii")
    return {"archive": str(archive), "files": len(names), "bytes": archive.stat().st_size, "sha256": checksum,
            "sbom": str(sbom_file), "sbom_sha256": hashlib.sha256(bill).hexdigest(),
            "scanner_sboms": {name: str(path) for name, path in scanner_files.items()},
            "tools_sboms": {arch: str(path) for arch, path in tools_files.items()}, "checksums": str(checksums)}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--manifest-only", action="store_true")
    mode.add_argument("--sbom", metavar="PATH", type=Path)
    mode.add_argument("--tools-sbom", metavar="PATH", type=Path)
    parser.add_argument("--arch", choices=list(TOOL_IMAGE_ARCHITECTURES), help=f"the architecture of --tools-sbom (default: {TOOL_IMAGE_DEFAULT_ARCH})")
    parser.add_argument("--tool-runtime", choices=("python", "node", "aggregate"))
    args = parser.parse_args()
    if args.tool_runtime and not args.tools_sbom:
        parser.error("--tool-runtime requires --tools-sbom")
    if args.arch and not args.tools_sbom:
        parser.error("--arch is read only with --tools-sbom")
    if args.check:
        stale = check()
        if stale:
            print(MANIFEST+" does not match the tree; regenerate with --manifest-only:\n  "+"\n  ".join(stale), file=sys.stderr)
            return 1
        print(MANIFEST+" matches "+str(len(deliverables()))+" files")
    elif args.sbom or args.tools_sbom:
        # One SBOM alone: the release's, or the tool image's on one architecture.
        path, bill = (args.sbom, sbom()) if args.sbom else (args.tools_sbom, tools_sbom(arch=args.arch or TOOL_IMAGE_DEFAULT_ARCH, runtime=args.tool_runtime or "aggregate"))
        path.write_bytes(bill)
        print(json.dumps({"sbom": str(path), "components": len(json.loads(bill)["components"]), "sha256": hashlib.sha256(bill).hexdigest()}))
    elif args.manifest_only:
        names = deliverables()
        (ROOT/MANIFEST).write_bytes(render(names))
        print(json.dumps({"manifest": MANIFEST, "files": len(names)}))
    else:
        print(json.dumps(package()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
