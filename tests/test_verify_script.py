"""verify.ps1 must read each command's exit code before the next command overwrites $LASTEXITCODE."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "verify.ps1"
# A line that runs an external program sets $LASTEXITCODE, and PowerShell does not stop on a
# non-zero one; so the very next statement must read it, before another command overwrites it.
GUARDED = ("npm.cmd", "& $PythonExecutable", "node ")


def _statements(text):
    """The script's executable lines in order, blanks and comments dropped."""
    return [stripped for line in text.splitlines() if (stripped := line.strip()) and not stripped.startswith("#")]


def test_every_external_command_checks_its_exit_code_before_the_next():
    statements = _statements(SCRIPT.read_text(encoding="utf-8"))
    unguarded = [current for current, following in zip(statements, statements[1:])
                 if current.startswith(GUARDED) and not following.startswith("if ($LASTEXITCODE -ne 0)")]
    assert not unguarded, f"commands whose exit code the next statement overwrites unchecked: {unguarded}"
