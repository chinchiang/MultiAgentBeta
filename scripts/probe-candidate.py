"""Exercise only local fixtures inside disposable, network-disabled candidate images."""
import asyncio
import hashlib
import importlib.metadata as metadata
import importlib.util
import io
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
    for artifact in [Path("/zap/zap-2.17.1.jar"), *plugins]:
        print("artifact", artifact.name, hashlib.sha256(artifact.read_bytes()).hexdigest())
    for plugin in plugins:
        with zipfile.ZipFile(plugin) as package:
            for name in sorted(package.namelist()):
                if name.endswith(".jar"):
                    print("nested", plugin.name, name, hashlib.sha256(package.read(name)).hexdigest())
    runpy.run_path("/check_zap.py")


def pyrit():
    missing("schemathesis")
    from pyrit.setup import IN_MEMORY, initialize_pyrit_async
    from pyrit.executor.attack import PromptSendingAttack
    from reportlab.pdfgen.canvas import Canvas
    import sqlite3
    queries = []
    sys.addaudithook(lambda event, args: queries.append(event) if event == "sqlite3.connect" else None)
    asyncio.run(initialize_pyrit_async(memory_db_type=IN_MEMORY, initializers=[], env_files=[], silent=True))
    assert queries and PromptSendingAttack
    output = io.BytesIO()
    pdf = Canvas(output)
    pdf.drawString(10, 10, "fixture")
    pdf.save()
    assert output.getvalue().startswith(b"%PDF")
    if "PIL.ImageMath" in sys.modules:
        raise ValueError("Unexpected Pillow ImageMath import")
    if sys.argv[2:] == ["sqlite"]:
        if "/opt/sqlite/libsqlite3.so.0" not in Path("/proc/self/maps").read_text():
            raise ValueError("SQLite trial library was not loaded")
        if sqlite3.sqlite_version != "3.55.0":
            raise ValueError("Wrong SQLite trial version")
        with sqlite3.connect(":memory:") as db:
            db.execute("CREATE VIRTUAL TABLE messages USING fts5(body)")
            db.execute("INSERT INTO messages VALUES (?)", ("fixture",))
            assert db.execute("SELECT body FROM messages WHERE messages MATCH 'fixture'").fetchone() == ("fixture",)
    print("SQLite", sqlite3.sqlite_version, len(queries), "connections", "Pillow", metadata.version("pillow"),
          "ImageMath loaded", "PIL.ImageMath" in sys.modules)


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
    {"pyrit": pyrit, "schemathesis": schemathesis, "semgrep": semgrep, "zap": zap}[sys.argv[1]]()
    for folder in ("/usr/lib", "/usr/local/lib", "/jre", "/opt/core"):
        for lib in sorted(Path(folder).rglob("*.so*")):
            if lib.is_file() and not lib.is_symlink():
                content = lib.read_bytes()
                print("library", lib, hashlib.sha256(content).hexdigest(),
                      "MiniZip symbol", b"zipOpenNewFileInZip4_64" in content)
