"""Compile ZAP Core from the pinned source tree without Gradle plugins or annotation processors."""
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import tarfile
import zipfile

REVISION = "4e3ddc14f423d433dccc6ebd81c474beb3f8078c"
SOURCE = "061e4954f5b7cbacdc60337f70308582029c44329fa34b38563f899eda72acc5"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


HISTORICAL = {
    "pscanrules-release-79.zap": ("pscanrules-v79", "824545a0c66bb0525f614153e6aee80ed10ae6a133d1624deddf85c219f6ba2d"),
    "network-beta-0.33.0.zap": ("network-v0.33.0", "383f816fd5663d359f7bbde662f9a4aaf3fc9de8c59053a4abf7551e3a87d56f"),
}


def dependencies(zap, catalog):
    """Bind each jar to its verified parent archive, including jars inside plugins."""
    import xml.etree.ElementTree as ET

    tree = ET.fromstring(catalog.read_bytes())  # noqa: S314
    jars = {p.name: digest(p) for p in sorted((zap / "lib").glob("*.jar"))}
    plugins = {}
    for path in sorted((zap / "plugin").glob("*.zap")):
        actual = digest(path)
        if path.name in HISTORICAL:
            tag, expected = HISTORICAL[path.name]
            url = f"https://github.com/zaproxy/zap-extensions/releases/download/{tag}/{path.name}"
            source = "release-asset"
        else:
            entry, = [e for e in tree.iter() if e.findtext("url", "").endswith("/" + path.name)]
            expected = entry.findtext("hash").removeprefix("SHA-256:")
            url = entry.findtext("url")
            source = "signed-catalog"
        if expected != actual:
            raise ValueError("Unverified ZAP plugin " + path.name)
        with zipfile.ZipFile(path) as archive:
            names = [name for name in archive.namelist() if name.lower().endswith(".jar")]
            if len(names) != len(set(names)):
                raise ValueError("Ambiguous nested JAR")
            nested = {n: hashlib.sha256(archive.read(n)).hexdigest() for n in sorted(names)}
        plugins[path.name] = dict(source=source, url=url, sha256=actual, nested=nested)
    if len(jars) != 30 or len(plugins) != 9 or sum(len(p["nested"]) for p in plugins.values()) != 27:
        raise ValueError("Incomplete ZAP dependencies")
    return {"libraries": jars, "plugins": plugins, "catalog": digest(catalog)}


def replace_httpclient(root, zap):
    name = "commons-httpclient-3.1.jar"
    target = zap / "lib" / name
    deb = root / "httpclient/libcommons-httpclient-java_3.1-16_all.deb"
    patched = root / "httpclient/usr/share/java/commons-httpclient.jar"
    if (digest(target) != "dbd4953d013e10e7c1cc3701a3e6ccd8c950c892f08d804fabfac21705930443"
            or digest(deb) != "302566fba3d59da280849842a46a55724fa8d3f221827e446ec1293e424177d7"
            or digest(patched) != "3ab7a6fb2b5de6b86c83b0b8c11a8e5c8d9d8965441d039ff6451395b0b96ead"):
        raise ValueError("Unexpected HttpClient input")
    receipt = dict(name=name, package="libcommons-httpclient-java", version="3.1-16",
                   original=digest(target), package_sha256=digest(deb), sha256=digest(patched))
    target.write_bytes(patched.read_bytes())
    return receipt


def replace_libraries(root, zap):
    inputs = root / "java-inputs"
    licenses = inputs / "licenses"
    licenses.mkdir()
    expected = json.loads((root / "runtime-components.lock.json").read_bytes())["zap"]["replacements"]
    sources = {"commons-lang-2.6.jar": "commons-lang.jar", "ezmorph-1.0.6.jar": "ezmorph.jar",
               "json-lib-2.4-jdk15.jar": "json-lib.jar"}
    if sources.keys() != expected.keys():
        raise ValueError("Incomplete ZAP replacements")
    for name, source in sources.items():
        row = expected[name]
        target = zap / "lib" / name
        package = row["package"]
        deb = inputs / f"{package}_{row['version']}_all.deb"
        if digest(target) != row["original"] or digest(deb) != row["package_sha256"]:
            raise ValueError("Unexpected ZAP input for " + name)
        folder = inputs / package
        subprocess.run(["/usr/bin/dpkg-deb", "-x", deb, folder], check=True)  # noqa: S603
        shutil.copyfile(folder / "usr/share/doc" / package / "copyright", licenses / (package + ".txt"))
        target.write_bytes((folder / "usr/share/java" / source).read_bytes())
        if source == "json-lib.jar":
            parser = runpy.run_path(str(root / "patch_json.py"))
            compiled = parser["rebuild"](inputs / "json.tar.xz", target, zap / "lib/commons-lang-2.6.jar")
            if (compiled != row["class_sha256"] or parser["SOURCE"] != row["source_sha256"]
                    or parser["FIX"] != row["fix"]):
                raise ValueError("Unexpected JSON-lib backport")
        if digest(target) != row["sha256"]:
            raise ValueError("Unexpected replacement for " + name)
    return expected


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
    replacement = replace_httpclient(root, zap)
    replacements = replace_libraries(root, zap)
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
    receipt["httpclient"] = replacement
    receipt["replacements"] = replacements
    receipt["dependencies"] = dependencies(zap, root / "catalog.xml")
    receipt["dependencies"]["linux_archive"] = digest(root / "linux.tar.gz")
    receipt["jar_sha256"] = digest(jar)
    if receipt["jar_sha256"] != "49458d1a9b43a3187b0a674ab835bf71e2bc07229cf2abb224402eedade8e90b":
        raise ValueError("Rebuilt ZAP JAR differs from reviewed cross-host digest")
    (zap / "build.json").write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
    print("Built ZAP Core", receipt["jar_sha256"])


if __name__ == "__main__":
    build(Path("/"))
