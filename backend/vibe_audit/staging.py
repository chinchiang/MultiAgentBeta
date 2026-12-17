"""Create bounded private scanner inputs without running repository code."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import uuid

from .snapshot import BUILD_OUTPUT_DIRS, _safe_ancestors, _linklike, _source_name, holds_source, secret_relative_path

_SKIP = {".git", "node_modules", ".venv", "venv", "__pycache__", ".npm-cache", ".pytest_cache", "dist", "build"}


def _open_regular(path: Path):
    """Anchor each POSIX path component with O_NOFOLLOW, including directories."""
    if os.name!="posix":
        return os.open(path,os.O_RDONLY|getattr(os,"O_BINARY",0)|getattr(os,"O_NOFOLLOW",0))
    parts=path.absolute().parts
    directory=os.open(parts[0],os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        for component in parts[1:-1]:
            child=os.open(component,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=directory)
            os.close(directory)
            directory=child
        return os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW,dir_fd=directory)
    finally:
        os.close(directory)


def stage_source(source_path: str, private_root: str | Path, *, expected_snapshot: dict | None = None,
                 max_files: int = 20000, max_bytes: int = 128 * 1024 * 1024) -> dict:
    source = Path(source_path).absolute()
    private = Path(private_root).absolute()
    # The source-root check ran on the resolved path; a ".." here would be followed from whatever the link before it
    # has become since, so only a path with no ".." is read (the API stores the resolved one).
    if ".." in source.parts or not source.is_dir() or not _safe_ancestors(source):
        raise ValueError("Scanner source must be a real directory without link ancestors or '..' components")
    private.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not _safe_ancestors(private) or private == source or private.is_relative_to(source):
        raise ValueError("Private scanner staging must be outside the source tree")
    # mkdir's mode is ignored for an existing directory, and it holds every staged secret file.
    os.chmod(private, 0o700)
    target = private / uuid.uuid4().hex
    # 0755 is deliberate: the whitebox worker container (UID 65532) bind-mounts this
    # directory and must traverse it, so host-side privacy rests on the 0700 parent
    # above, not on this copy's own mode. Do not tighten it here. mkdir's mode passes
    # through the umask (a service run with UMask=0077 would make it 0700), so it is set again.
    target.mkdir(mode=0o755)
    os.chmod(target, 0o755)  # noqa: S103  (the scanner container user must traverse it; the 0700 parent keeps it private)
    # The same copy without the secret files, for the scanners that have no use for them (semgrep and OSV): a scanner
    # the repository subverts can only carry out what it can read. gitleaks, which looks for secrets, reads the full copy.
    public = private / uuid.uuid4().hex
    public.mkdir(mode=0o755)
    os.chmod(public, 0o755)  # noqa: S103  (as the full copy above)
    try:
        return _copy_source(source, target, expected_snapshot, max_files, max_bytes, public=public)
    except BaseException:
        # A partial copy can already hold secret files; it must not outlive the failed intake.
        remove_private_tree(target)
        remove_private_tree(public)
        raise


def _traversable_parents(target: Path, destination: Path) -> None:
    """Create the directories between the copy's root and a staged file, each 0755 whatever the umask, so the
    scanner container's user can reach the file: an unreadable directory would look like a clean scan."""
    directory = target
    for part in destination.relative_to(target).parts[:-1]:
        directory = directory / part
        if not directory.is_dir():
            directory.mkdir()
            os.chmod(directory, 0o755)  # noqa: S103  (as the copy root above)


def _copy_source(source: Path, target: Path, expected_snapshot: dict | None, max_files: int, max_bytes: int, *, public: Path) -> dict:
    entries: list[dict] = []
    total = 0
    omitted = []
    # Links named as source: never copied, so source nobody reviews, kept apart from what is left out by design.
    unread_links: list[str] = []
    # Build-output directories skipped by name that hold source: scanners never read it either, so it is kept apart too.
    skipped_source: list[str] = []
    def unreadable(error):
        # os.walk skips a directory it cannot list; the record must still name it.
        omitted.append(Path(error.filename).relative_to(source).as_posix() + "/")
    for base, dirs, files in os.walk(source, followlinks=False, onerror=unreadable):
        kept = []
        for name in sorted(dirs):
            # Neither scanners nor models see a skipped directory, so the record has to say so.
            if name in _SKIP or _linklike(Path(base) / name):
                skipped = (Path(base) / name).relative_to(source).as_posix() + "/"
                building = name in _SKIP and name.lower() in BUILD_OUTPUT_DIRS and not _linklike(Path(base) / name)
                (skipped_source if building and holds_source(Path(base) / name) else omitted).append(skipped)
            else:
                kept.append(name)
        dirs[:] = kept
        for name in sorted(files):
            item = Path(base) / name
            relative = item.relative_to(source).as_posix()
            if name in {".semgrepignore", ".gitleaksignore", ".gitleaks.toml", "osv-scanner.toml"}:
                omitted.append(relative)
                continue
            if _linklike(item) or not _safe_ancestors(item):
                (unread_links if _linklike(item) and _source_name(item) else omitted).append(relative)
                continue
            info = item.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink > 1:
                omitted.append(relative)
                continue
            if len(entries) >= max_files or total + info.st_size > max_bytes:
                raise ValueError("Scanner source exceeds bounded snapshot limits")
            try:
                fd = _open_regular(item)
            except PermissionError:
                omitted.append(relative)
                continue
            with os.fdopen(fd, "rb") as handle:
                before = os.fstat(handle.fileno())
                if (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size) != (before.st_dev, before.st_ino, before.st_mtime_ns, before.st_size) or before.st_nlink > 1:
                    raise ValueError("Scanner input changed before read")
                content = handle.read(max_bytes - total + 1)
                after = os.fstat(handle.fileno())
            if len(content) + total > max_bytes or (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                raise ValueError("Scanner input changed during read")
            for root in (target,) if secret_relative_path(relative) else (target, public):
                destination = root / relative
                _traversable_parents(root, destination)
                with destination.open("xb") as output:
                    output.write(content)
                destination.chmod(0o444)
            total += len(content)
            entries.append({"path": relative, "sha256": hashlib.sha256(content).hexdigest(), "bytes": len(content)})
    if not entries:
        raise ValueError("Empty scanner staging snapshot")
    entries.sort(key=lambda value: str(value["path"]))
    by_path = {entry["path"]: entry["sha256"] for entry in entries}
    if expected_snapshot:
        for item in expected_snapshot["files"]:
            if by_path.get(item["path"]) != item["sha256"]:
                raise ValueError("Source changed between model intake and scanner snapshot")
    checksum = hashlib.sha256(json.dumps(entries, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    withheld = [entry["path"] for entry in entries if secret_relative_path(entry["path"])]
    return {"path": str(target), "public_path": str(public), "withheld": withheld, "digest": checksum, "files": entries,
            "omitted": omitted, "unread_links": unread_links, "skipped_source": skipped_source, "bytes": total}


def remove_private_tree(path: str | Path) -> bool:
    """Delete a private working copy, including its read-only files; report rather than raise on failure."""
    def writable(function, target, error):
        # Already gone is the outcome we want.
        if isinstance(error, FileNotFoundError):
            return
        os.chmod(target, stat.S_IWRITE)
        function(target)
    try:
        shutil.rmtree(path, onexc=writable)
    except OSError:
        return False
    return True


def discard_staging(record: dict, private_root: str | Path) -> bool:
    """A staged copy holds the repository's secret files for the scanners, so it must not outlive them; nor may the
    copy without them, which still holds the repository's source."""
    roots = [Path(record["path"])] + ([Path(record["public_path"])] if record.get("public_path") else [])
    for root in roots:
        if root.parent != Path(private_root).absolute() or not re.fullmatch(r"[0-9a-f]{32}", root.name) or _linklike(root):
            raise ValueError("Refusing to delete a path outside private scanner staging")
    removed = [remove_private_tree(root) for root in roots]
    return all(removed)


def _staged_bytes(record: dict, path: str) -> bytes | None:
    """One file of a verified staging copy as it was staged; None when the record does not list it or it changed."""
    entry = next((item for item in record["files"] if item["path"] == path), None)
    if entry is None:
        return None
    try:
        with os.fdopen(_open_regular(Path(record["path"]) / path), "rb") as handle:
            content = handle.read(entry["bytes"] + 1)
    except OSError:
        return None
    if hashlib.sha256(content).hexdigest() != entry["sha256"]:
        return None
    return content


def staged_line_count(record: dict, path: str) -> int | None:
    """Line count of one file of a verified staging copy; None when the record does not list it or it changed."""
    content = _staged_bytes(record, path)
    if content is None:
        return None
    # A last line without a newline is still a line; one past a trailing newline is allowed too, as editors number it.
    return content.count(b"\n") + 1


def staged_text(record: dict, path: str) -> str | None:
    """One staged file's text, undecodable bytes replaced; None when the record does not list it or it changed."""
    content = _staged_bytes(record, path)
    return None if content is None else content.decode("utf-8", "replace")


def verify_staging(record: dict) -> bool:
    """Both copies hold exactly the staged files their record names, unchanged: the full one every file, the one
    without secrets every file but those withheld from it. A record without that second copy does not verify."""
    if not record.get("public_path"):
        return False
    withheld = set(record.get("withheld", []))
    public = {**record, "path": record["public_path"], "files": [item for item in record["files"] if item["path"] not in withheld]}
    return _verify_copy(record) and _verify_copy(public)


def _verify_copy(record: dict) -> bool:
    root = Path(record["path"])
    if not _safe_ancestors(root):
        return False
    expected={item["path"] for item in record["files"]}
    actual: set[str]=set()
    for base, dirs, files in os.walk(root,followlinks=False):
        if any(_linklike(Path(base)/d) for d in dirs):
            return False
        actual.update((Path(base)/name).relative_to(root).as_posix() for name in files)
    if expected!=actual:
        return False
    for item in record["files"]:
        p = root / item["path"]
        if not p.resolve().is_relative_to(root.resolve()) or not _safe_ancestors(p) or not p.is_file() or p.stat().st_nlink>1:
            return False
        if hashlib.sha256(p.read_bytes()).hexdigest() != item["sha256"]:
            return False
    return True
