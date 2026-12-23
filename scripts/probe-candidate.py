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
    print("SQLite", sqlite3.sqlite_version, len(queries), "connections", "Pillow", metadata.version("pillow"),
          "ImageMath loaded", "PIL.ImageMath" in sys.modules)


def schemathesis():
    missing("pyrit", "PIL", "reportlab", "sqlite3")
    subprocess.run(["st", "--version"], check=True)
    import schemathesis as st
    schema = st.openapi.from_dict({"openapi": "3.0.0", "info": {"title": "fixture", "version": "1"},
                                   "paths": {"/": {"get": {"responses": {"200": {"description": "ok"}}}}}})
    assert schema["/"]["GET"].method.lower() == "get"


if __name__ == "__main__":
    {"pyrit": pyrit, "schemathesis": schemathesis, "semgrep": semgrep, "zap": zap}[sys.argv[1]]()
    for folder in ("/usr/lib", "/usr/local/lib", "/jre", "/opt/core"):
        for lib in sorted(Path(folder).rglob("*.so*")):
            if lib.is_file() and not lib.is_symlink():
                content = lib.read_bytes()
                print("library", lib, hashlib.sha256(content).hexdigest(),
                      "MiniZip symbol", b"zipOpenNewFileInZip4_64" in content)
