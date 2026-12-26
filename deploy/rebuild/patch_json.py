"""Rebuild the 2.4 namespace parser from Debian source with the upstream 3.1 end-of-comment fix."""
import hashlib
from pathlib import Path
import subprocess
import tarfile
import tempfile
import zipfile

SOURCE = "2d1efba89953fea8d0883d41e9422ebb5b498f310e2f8275fc0bfc8ef4d0baf0"
PARSER = "net/sf/json/util/JSONTokener"
FIX = "a0c4a0eae277130e22979cf307c95dec4005a78e"


def patch(text):
    # Adapt the Kordamp fix to net.sf.json without changing the plugin ABI.
    marker = "                        back();"
    if text.count(marker) != 1:
        raise ValueError("Unexpected JSONTokener source")
    return text.replace(marker, "                        if (!more()) return 0;\n" + marker)


def rebuild(archive, jar, lang):
    if hashlib.sha256(archive.read_bytes()).hexdigest() != SOURCE:
        raise ValueError("Unexpected json-lib source")
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        source = work / "JSONTokener.java"
        with tarfile.open(archive) as bundle:
            original = bundle.extractfile("json-lib-2.4/" + PARSER + ".java").read()
        source.write_text(patch(original.decode("utf-8")), encoding="utf-8")
        subprocess.run(["/usr/bin/javac", "-proc:none", "--release", "17", "-encoding", "UTF-8", "-g:none",  # noqa: S603
                        "-cp", f"{jar}:{lang}", "-d", work, source], check=True, timeout=60)
        target = PARSER + ".class"
        with zipfile.ZipFile(jar) as package:
            if package.namelist().count(target) != 1:
                raise ValueError("Missing or ambiguous JSONTokener class")
            files = {name: package.read(name) for name in package.namelist() if not name.endswith("/")}
        files[target] = (work / target).read_bytes()
        files["META-INF/VIBE-AUDIT.txt"] = f"JSONTokener modified for CVE-2024-47855 per kordamp/json-lib {FIX}\n".encode()
        with zipfile.ZipFile(jar, "w") as package:
            for name, content in sorted(files.items()):
                package.writestr(zipfile.ZipInfo(name), content)
        return hashlib.sha256(files[target]).hexdigest()
