"""verify.ps1 must read each external command's exit code before the next statement runs.

PowerShell does not stop on a non-zero exit from a native command even under
$ErrorActionPreference = 'Stop', so every line that runs an external program has to be
followed at once by an `if ($LASTEXITCODE -ne 0)` check, before another command overwrites
$LASTEXITCODE. This guards verify.ps1 against that whole class of regression.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "verify.ps1"
CHECK = "if ($LASTEXITCODE -ne 0)"


def _statements(text):
    """The script's executable lines in order, blanks and comments dropped."""
    return [stripped for line in text.splitlines() if (stripped := line.strip()) and not stripped.startswith("#")]


def _runs_external_command(statement):
    """True if the statement runs an external program, so it leaves $LASTEXITCODE set.

    The call operator at the statement start or inside an assignment (`& prog`,
    `$x = & prog`), or one of the scripts invoked by name (npm.cmd, node)."""
    return statement.startswith(("& ", "npm.cmd", "node ")) or "= & " in statement


def unguarded_commands(text):
    """External commands whose exit code the next statement does not check (any is a violation).

    Each statement is examined, the last one included: a guarded command with no statement
    after it has nothing to read its exit code, so it is a violation too."""
    statements = _statements(text)
    unguarded = []
    for index, statement in enumerate(statements):
        if not _runs_external_command(statement):
            continue
        following = statements[index + 1] if index + 1 < len(statements) else None
        if following is None or not following.startswith(CHECK):
            unguarded.append(statement)
    return unguarded


def test_verify_script_checks_every_external_command_exit_code():
    assert unguarded_commands(SCRIPT.read_text(encoding="utf-8")) == []


def test_a_guarded_command_on_the_last_line_is_not_missed():
    # A guarded command placed as the very last line must still be examined.
    script = "& $PythonExecutable -m pytest\n"
    assert unguarded_commands(script) == ["& $PythonExecutable -m pytest"]


def test_an_assignment_form_external_command_must_be_checked():
    # `$env:X = & prog` runs prog too, and leaves $LASTEXITCODE set.
    script = '$env:TOKEN = & $PythonExecutable -c "print(1)"\n$next = 1\n'
    assert unguarded_commands(script) == ['$env:TOKEN = & $PythonExecutable -c "print(1)"']


def test_a_properly_guarded_script_has_no_violations():
    script = "& $PythonExecutable -m pytest\nif ($LASTEXITCODE -ne 0) { throw 'x' }\n"
    assert unguarded_commands(script) == []
