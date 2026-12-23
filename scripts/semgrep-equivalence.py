"""Compare the two offline scanner contracts on synthetic, non-executed source files."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CASES = {
    "clean": {"plain.py": "print(42)\n", "plain.ts": "const x = 1;\n"},
    "mixed": {"app.py": "def example(value):\n    return eval(value)\n",
              "sub/task.py": "import subprocess\nsubprocess.run('echo fixture', shell=True)\n",
              "example.js": "element.innerHTML = value;\n", "nested/x.ts": "node.innerHTML = html;\n",
              "safe.py": "print(0)\n", "note.txt": "print(42)\n"},
    "locations": {"space name.py": "# 中文\nexec(text)  # nosemgrep\neval(data)\n",
                  "目錄/試驗.tsx": "element.innerHTML = text;\n"},
    "syntax": {"partial.py": "def broken(:\n", "ok.py": "print(1)\n"},
    "empty": {"note.txt": "ordinary text\n"},
}


def contract(report, code):
    if code not in (0, 1) or not isinstance(report["results"], list):
        raise ValueError("Unusable Semgrep result")
    findings = sorted((row["check_id"], row["path"], row["start"]["line"],
                       row["start"]["col"], row["end"]["line"], row["end"]["col"],
                       row["extra"]["severity"], row["extra"]["message"]) for row in report["results"])
    errors = sorted((str(e.get("type")), e.get("path", ""), e.get("level", "")) for e in report["errors"])
    return dict(code=code, version=report["version"], findings=findings, errors=errors,
                scanned=sorted(report["paths"]["scanned"]))


def scan(image, source):
    command = ["docker", "run", "--rm", "--network=none", "--read-only", "--tmpfs", "/tmp:mode=1777",
               "--cap-drop=ALL", "--security-opt=no-new-privileges", "--hostname", "localhost",
               "-v", f"{ROOT}/fixtures/semgrep-rules.yml:/inputs/rules.yml:ro", "-v", f"{source}:/src:ro",
               "--entrypoint", "semgrep", image, "scan", "--config", "/inputs/rules.yml", "--metrics", "off",
               "--disable-version-check", "--disable-nosem", "--no-git-ignore", "--no-autofix", "--json",
               "--jobs", "1", "--timeout", "5", "/src"]
    result = subprocess.run(command, stdout=subprocess.PIPE, timeout=90)
    return contract(json.loads(result.stdout), result.returncode)


def compare(previous, native):
    for case, files in CASES.items():
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)
            source.chmod(0o755)
            for name, text in files.items():
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
            before, after = scan(previous, source), scan(native, source)
        print(json.dumps([case, before, after]), flush=True)
        expected = {"clean": (2, 0), "mixed": (5, 4), "locations": (2, 3), "syntax": (2, 0), "empty": (0, 0)}
        if (before != after or after["version"] != "1.190.0" or after["code"] != 0 or
                (len(after["scanned"]), len(after["findings"])) != expected[case]):
            raise ValueError("Semgrep contract mismatch: " + case)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previous")
    parser.add_argument("native")
    args = parser.parse_args()
    compare(args.previous, args.native)
