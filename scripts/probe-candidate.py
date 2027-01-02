"""Exercise only local fixtures inside disposable, network-disabled candidate images."""
import asyncio
import hashlib
import importlib.metadata as metadata
import importlib.util
import json
from pathlib import Path
import runpy
import subprocess
import sys
import zipfile


def missing(*names):
    for name in names:
        if importlib.util.find_spec(name) is not None:
            raise RuntimeError(f"Unexpected module {name}")


def semgrep():
    missing("mcp", "wcmatch", "semgrep")
    for name in ("libm.so.6", "libresolv.so.2", "libgcc_s.so.1"):
        assert not (Path("/opt/core/libs") / name).exists()
    source = Path("/tmp/sample")
    source.mkdir()
    (source / "app.py").write_text("def unsafe(value):\n    return eval(value)\n")
    (source / "plain.py").write_text("print(42)\n")
    result = subprocess.check_output(["semgrep", "scan", "--config", "/rules.yml", "--metrics", "off",
                                      "--disable-version-check", "--disable-nosem", "--no-git-ignore", "--no-autofix",
                                      "--json", "--jobs", "1", "--timeout", "5", str(source)], cwd="/tmp")
    report = json.loads(result)
    finding, = report["results"]
    assert not report["errors"] and finding["check_id"].endswith("vibe-python-dynamic-eval")
    assert Path(finding["path"]).name == "app.py" and finding["start"]["line"] == 2
    print("Core SHA-256", hashlib.sha256(Path("/opt/core/semgrep-core").read_bytes()).hexdigest())
    print("offline scan", report["version"], "native core without mcp or wcmatch")


def zap():
    receipt = json.loads(Path("/zap/build.json").read_bytes())
    if receipt["jar_sha256"] != hashlib.sha256(Path("/zap/zap-2.17.1.jar").read_bytes()).hexdigest():
        raise ValueError("Wrong ZAP build receipt")
    plugins = sorted(Path("/zap/plugin").glob("*.zap"))
    assert len(plugins) == 9
    expected = receipt["dependencies"]
    libraries = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in Path("/zap/lib").glob("*.jar")}
    if libraries != expected["libraries"] or {p.name for p in plugins} != set(expected["plugins"]):
        raise ValueError("ZAP runtime dependency drift")
    for artifact in [Path("/zap/zap-2.17.1.jar"), *plugins]:
        print("artifact", artifact.name, hashlib.sha256(artifact.read_bytes()).hexdigest())
    for plugin in plugins:
        record = expected["plugins"][plugin.name]
        if record["sha256"] != hashlib.sha256(plugin.read_bytes()).hexdigest():
            raise ValueError("Unexpected ZAP plugin")
        with zipfile.ZipFile(plugin) as package:
            nested = {n: hashlib.sha256(package.read(n)).hexdigest() for n in package.namelist() if n.lower().endswith(".jar")}
            if nested != record["nested"]:
                raise ValueError("Unexpected nested JAR")
            for name in sorted(package.namelist()):
                if name.endswith(".jar"):
                    print("nested", plugin.name, name, hashlib.sha256(package.read(name)).hexdigest())
    runpy.run_path("/check_zap.py")


def pyrit(*, combined=False):
    if not combined:
        missing("schemathesis")
    verify_text_profile()
    from pyrit.setup import IN_MEMORY, initialize_pyrit_async
    from pyrit.executor.attack import PromptSendingAttack
    missing("PIL", "reportlab")
    queries = []
    sys.addaudithook(lambda event, args: queries.append(event) if event == "sqlite3.connect" else None)
    asyncio.run(initialize_pyrit_async(memory_db_type=IN_MEMORY, initializers=[], env_files=[], silent=True))
    assert queries and PromptSendingAttack
    verify_sqlite()


def verify_text_profile():
    missing("PIL", "reportlab")
    dist = metadata.distribution("pyrit")
    if dist.metadata.get("X-VibeAudit-Profile") != "text":
        raise ValueError("Missing PyRIT text profile")
    path = Path(dist.locate_file("pyrit-1.1.0.dist-info/METADATA"))
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != "20eb8f9df7087c5040d23004c051e23609d6aedbaee451acecc291010a7e0b48":
        raise ValueError("Unreviewed PyRIT text profile")
    return digest


# Compiled without these: FTS5, the session extension and ZIP (zipfile) as before, and R-Tree per #330.
UNEXPECTED_OPTIONS = {"ENABLE_FTS5", "ENABLE_SESSION", "ENABLE_RTREE"}
UNEXPECTED_MODULES = {"fts5", "fts5vocab", "zipfile", "rtree", "rtree_i32"}


def sqlite_capabilities(db):
    """(compile options, modules, zipfile functions) of a connection, naming in one error every one it must not have."""
    options = {row[0] for row in db.execute("PRAGMA compile_options")}
    modules = {name.lower() for name, in db.execute("SELECT name FROM pragma_module_list")}
    functions = {name.lower() for name, in db.execute("SELECT name FROM pragma_function_list")}
    zip_functions = sorted(n for n in functions if n.startswith("zipfile"))
    unexpected = sorted(options & UNEXPECTED_OPTIONS) + sorted(modules & UNEXPECTED_MODULES) + zip_functions
    if unexpected:
        raise ValueError("Unexpected SQLite capabilities: " + ", ".join(unexpected))
    return options, modules, zip_functions


def verify_sqlite():
    import sqlite3
    missing("PIL", "reportlab")
    library = Path("/usr/lib/libsqlite3.so.0")
    mapped = {line.split()[-1] for line in Path("/proc/self/maps").read_text().splitlines() if "libsqlite3.so" in line}
    if sqlite3.sqlite_version != "3.55.0" or mapped != {str(library)}:
        raise ValueError("Unexpected SQLite runtime")
    if Path("/usr/bin/sqlite3").exists():
        raise ValueError("Unexpected SQLite shell")
    with sqlite3.connect(":memory:") as db:
        options, modules, zip_functions = sqlite_capabilities(db)
        if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise ValueError("SQLite integrity check failed")
        db.execute("CREATE TABLE messages(body TEXT)")
        db.execute("INSERT INTO messages VALUES (?)", ("fixture",))
        if db.execute("SELECT body FROM messages").fetchone() != ("fixture",):
            raise ValueError("SQLite round trip failed")
        try:
            db.execute("CREATE VIRTUAL TABLE search USING fts5(body)")
        except sqlite3.OperationalError as error:
            if "no such module: fts5" not in str(error):
                raise
        else:
            raise ValueError("FTS5 must be absent")
        try:
            db.execute("CREATE VIRTUAL TABLE boxes USING rtree(id, x0, x1)")
        except sqlite3.OperationalError as error:
            if "no such module: rtree" not in str(error):
                raise
        else:
            raise ValueError("R-Tree must be absent")
    print(json.dumps({"pyrit_metadata_sha256": verify_text_profile(), "version": sqlite3.sqlite_version,
                      "options": sorted(options), "modules": sorted(modules), "zipfile_functions": zip_functions,
                      "sha256": hashlib.sha256(library.read_bytes()).hexdigest()}))


# Both node:sqlite and libsql offer prepare(sql).all(); each reports the SQLite it embeds. argv[1] is libsql's path, or "".
EMBEDDED_SQLITE_JS = r"""
const measure = (db) => {
  const all = (sql) => db.prepare(sql).all();
  return {version: all("SELECT sqlite_version() AS v")[0].v,
          options: all("PRAGMA compile_options").map((r) => r.compile_options).sort(),
          modules: all("SELECT name FROM pragma_module_list").map((r) => r.name).sort()};
};
const out = {"node:sqlite": measure(new (require("node:sqlite").DatabaseSync)(":memory:"))};
if (process.argv[1]) out.libsql = measure(new (require(process.argv[1]))(":memory:"));
process.stdout.write(JSON.stringify(out));
"""


def embedded_sqlite(node="node", libsql=None):
    """{build: {version, options, modules}} of the SQLite that node's node:sqlite and, given its path, libsql embed."""
    done = subprocess.run([node, "--no-warnings", "-e", EMBEDDED_SQLITE_JS, libsql or ""],
                          capture_output=True, text=True, timeout=60, check=True)
    return json.loads(done.stdout)


def schemathesis():
    missing("pyrit", "PIL", "reportlab", "sqlite3")
    subprocess.run(["st", "--version"], check=True)
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import threading

    changes = json.loads(Path("/usr/share/doc/pyrate-limiter/local-changes.json").read_bytes())
    dist = metadata.distribution("pyrate-limiter")
    for name, hashes in changes.items():
        assert hashlib.sha256(Path(dist.locate_file(name)).read_bytes()).hexdigest() == hashes["local"]
    print("pyrate-limiter", changes)
    seen = []

    class Fixture(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.path, self.headers.get("X-Vibe-Case")))
            self.send_response(200)
            self.end_headers()

    op = {"responses": {"200": {"description": "ok"}}, "parameters": [
        {"in": "header", "name": "X-Vibe-Case", "schema": {"type": "string"}, "example": "offline"}]}
    schema = {"openapi": "3.0.3", "info": {"title": "fixture", "version": "1"}, "paths": {"/": {"get": op}}}
    Path("/tmp/openapi.json").write_text(json.dumps(schema))
    with HTTPServer(("127.0.0.1", 0), Fixture) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            subprocess.run(["st", "run", "/tmp/openapi.json", "--url", f"http://127.0.0.1:{server.server_port}",
                            "--workers", "1", "--phases", "examples", "--max-examples", "1", "--max-failures", "1",
                            "--report", "junit", "--report-junit-path", "/out/schemathesis.xml"], check=True, timeout=60)
        finally:
            server.shutdown()
            thread.join()
    assert seen.count(("/", "offline")) == 1 and Path("/out/schemathesis.xml").stat().st_size


if __name__ == "__main__":
    if sys.argv[1] == "node-sqlite":
        print(json.dumps(embedded_sqlite("node", "/opt/vibe-tools/node_modules/libsql"), sort_keys=True))
        sys.exit(0)
    {"sqlite": verify_sqlite, "pyrit": pyrit, "schemathesis": schemathesis, "semgrep": semgrep, "zap": zap}[sys.argv[1]]()
    if sys.argv[1] == "sqlite":
        sys.exit(0)
    for folder in ("/usr/lib", "/usr/local/lib", "/jre", "/opt/core"):
        for lib in sorted(Path(folder).rglob("*.so*")):
            if lib.is_file() and not lib.is_symlink():
                content = lib.read_bytes()
                print("library", lib, hashlib.sha256(content).hexdigest(),
                      "MiniZip symbol", b"zipOpenNewFileInZip4_64" in content)
