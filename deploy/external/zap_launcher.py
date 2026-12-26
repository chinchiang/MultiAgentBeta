#!/usr/local/bin/python3 -I
"""Launch ZAP directly from the worker, with no shell or desktop."""

import os
import sys

# Restrict Configuration 1.x to the workbench's isolated, generated plan.
PLAN = "/tmp/vibeaudit-inputs/zap.yaml"
EXPECTED = ["-cmd", "-dir", "/tmp/zap", "-config", "autoupdate.checkOnStart=false",
            "-config", "autoupdate.installAddonUpdates=false", "-autorun", PLAN]
if sys.argv[1:] != EXPECTED:
    raise SystemExit("Only the generated ZAP plan is supported")

os.chdir("/zap")
os.execv(  # noqa: S606
    "/jre/bin/java",
    [
        "java",
        "-Djava.awt.headless=true",
        "-Duser.home=/tmp",
        "-Xmx512m",
        "-XX:+ExitOnOutOfMemoryError",
        "-jar",
        "/zap/zap-2.17.1.jar",
        *sys.argv[1:],
    ],
)
