"""Compile ZAP Core from the pinned source tree without Gradle plugins or annotation processors."""
import hashlib
import json
from pathlib import Path
import subprocess
import tarfile
import zipfile

REVISION = "4e3ddc14f423d433dccc6ebd81c474beb3f8078c"
SOURCE = "061e4954f5b7cbacdc60337f70308582029c44329fa34b38563f899eda72acc5"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def build(root):
    archive = root / "zap.tar.gz"
    if digest(archive) != SOURCE:
        raise ValueError("Unexpected ZAP source")
    work = root / "compile-out"
    work.mkdir(exist_ok=True)
    with tarfile.open(archive) as bundle:
        bundle.extractall(work, filter="data")
    src = work / ("zaproxy-" + REVISION) / "zap/src/main"
    output = work / "classes"
    files = sorted((src / "java").rglob("*.java"))
    if len(files) != 1170:
        raise ValueError("Unexpected ZAP source count")
    sources = work / "sources"
    sources.write_text("".join(str(f) + "\n" for f in files))
    zap = root / "zap"
    libs = sorted((zap / "lib").glob("*.jar"))
    annotations = sorted((root / "compile").glob("*.jar"))
    if len(libs) != 30 or len(annotations) != 2:
        raise ValueError("Incomplete compiler classpath")
    options = ["-proc:none", "-encoding", "UTF-8", "--release", "17", "-parameters", "-g"]
    subprocess.run(["/usr/bin/javac", *options, "-classpath", ":".join(map(str, libs + annotations)),  # noqa: S603
                    "-d", str(output), "@" + str(sources)], check=True)
    jar = zap / "zap-2.17.1.jar"
    with zipfile.ZipFile(jar) as official:
        manifest = official.read("META-INF/MANIFEST.MF")
        upstream = {name for name in official.namelist() if name.endswith(".class") and "$" not in name}
        resources = {name for name in official.namelist() if not name.endswith(("/", ".class"))} - {
            "META-INF/MANIFEST.MF", "bom.json"}
        payload = {str(f.relative_to(src / "resources")): f for f in (src / "resources").rglob("*") if f.is_file()}
        if resources != payload.keys() or any(official.read(n) != f.read_bytes() for n, f in payload.items()):
            raise ValueError("Source resources differ from release")
    classes = {str(f.relative_to(output)): f for f in output.rglob("*.class")}
    if {n for n in classes if "$" not in n} != upstream:
        raise ValueError("ZAP top-level class mismatch")
    receipt = {"source": REVISION, "archive_sha256": SOURCE, "compiler": subprocess.check_output(
        ["/usr/bin/javac", "-version"], text=True).strip(), "options": options, "java_files": len(files),
        "classes": len(classes), "resources": len(resources), "reference_sha256": digest(jar),
        "classpath": {p.name: digest(p) for p in libs + annotations}}
    with zipfile.ZipFile(jar, "w") as result:
        result.writestr(zipfile.ZipInfo("META-INF/MANIFEST.MF"), manifest)
        for name, path in sorted((classes | payload).items()):
            result.writestr(zipfile.ZipInfo(name), path.read_bytes())
    receipt["jar_sha256"] = digest(jar)
    if receipt["jar_sha256"] != "49458d1a9b43a3187b0a674ab835bf71e2bc07229cf2abb224402eedade8e90b":
        raise ValueError("Rebuilt ZAP JAR differs from reviewed cross-host digest")
    (zap / "build.json").write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
    print("Built ZAP Core", receipt["jar_sha256"])


if __name__ == "__main__":
    build(Path("/"))
