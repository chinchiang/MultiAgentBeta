#!/usr/local/bin/python3 -I
"""Start the native CLI without importing the Python Semgrep distribution."""
import os
import sys

if sys.argv[1:2] != ["scan"]:
    raise SystemExit("Only offline scan is supported")
os.execv("/opt/core/semgrep-core", ["osemgrep", "scan", "--experimental", *sys.argv[2:]])  # noqa: S606
