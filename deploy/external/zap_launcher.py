#!/usr/local/bin/python3 -I
"""Launch ZAP directly from the worker, with no shell or desktop."""

import os
import sys

os.chdir("/zap")
os.execv(  # noqa: S606
    "/jre/bin/java",
    [
        "java",
        "-Djava.awt.headless=true",
        "-Duser.home=/tmp",
        "-Xmx512m",
        "-jar",
        "/zap/zap-2.17.1.jar",
        *sys.argv[1:],
    ],
)
