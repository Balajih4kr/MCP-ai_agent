"""
dashboard/server.py
────────────────────────────────────────────────────────────────────────
Standalone Flask server that serves the dashboard static files.
In production, use Nginx to serve static files directly.
"""

from __future__ import annotations

import os
from pathlib import Path

from flask import Flask, send_from_directory

BASE_DIR = Path(__file__).parent

app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "templates"),
    static_folder=str(BASE_DIR / "static"),
    static_url_path="/static",
)


@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def serve_spa(path: str):
    return send_from_directory(BASE_DIR / "templates", "index.html")


if __name__ == "__main__":
    port = int(os.environ.get("DASHBOARD_PORT", 8080))
    app.run(host="0.0.0.0", port=port, debug=False)
