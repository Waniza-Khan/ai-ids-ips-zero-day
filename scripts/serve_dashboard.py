#!/usr/bin/env python3
"""Serve the SOC dashboard + analyst override API (stdlib only).
   python scripts/serve_dashboard.py  ->  http://127.0.0.1:8000/dashboard/"""
import json
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from ids.config import OUTPUT_DIR
from scripts.override import apply
import ipaddress


class H(SimpleHTTPRequestHandler):
    def __init__(self, *a, **k):
        super().__init__(*a, directory=str(ROOT), **k)

    def do_POST(self):
        if self.path != "/api/override":
            return self.send_error(404)
        try:
            d = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            ipaddress.ip_address(d["ip"])
            assert d["decision"] in ("allow", "block", "clear")
            e = apply(d["ip"], d["decision"], str(d.get("analyst", "analyst"))[:40],
                      str(d.get("reason", ""))[:200], OUTPUT_DIR)
            body, code = json.dumps({"ok": True, "seq": e["seq"]}).encode(), 200
        except Exception as ex:
            body, code = json.dumps({"ok": False, "error": str(ex)}).encode(), 400
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", 8000), H)
    print("Dashboard: http://127.0.0.1:8000/dashboard/")
    srv.serve_forever()
