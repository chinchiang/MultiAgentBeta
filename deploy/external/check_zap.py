import json
import subprocess
from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer
import threading


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"offline")
        self.server.seen = True


server = HTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
url = "http://127.0.0.1:" + str(server.server_port)
plan = {
    "env": {
        "contexts": [{"name": "offline", "urls": [url]}],
        "parameters": {"failOnError": True, "failOnWarning": False},
    },
    "jobs": [
        {"type": "requestor", "requests": [{"url": url + "/test", "method": "GET"}]},
        {"type": "passiveScan-wait", "parameters": {"maxDuration": 1}},
        {
            "type": "report",
            "parameters": {
                "template": "traditional-json",
                "reportDir": "/out",
                "reportFile": "zap.json",
            },
        },
    ],
}
plan_path = Path("/tmp/vibeaudit-inputs/zap.yaml")
plan_path.parent.mkdir(exist_ok=True)
plan_path.write_text(json.dumps(plan))
p = subprocess.run(
    [
        "/zap/zap.sh",
        "-cmd",
        "-dir",
        "/tmp/zap",
        "-config",
        "autoupdate.checkOnStart=false",
        "-config",
        "autoupdate.installAddonUpdates=false",
        "-autorun",
        str(plan_path),
    ],
    timeout=90,
)
if not (
    p.returncode in (0, 2)
    and server.seen
    and json.loads(Path("/out/zap.json").read_text())["site"]
):
    raise RuntimeError("ZAP offline automation failed")
