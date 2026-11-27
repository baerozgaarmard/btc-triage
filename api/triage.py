"""Vercel Python serverless entrypoint exposing satcheck triage over HTTP."""

from __future__ import annotations

from dataclasses import asdict
from http.server import BaseHTTPRequestHandler
import json
from pathlib import Path
import sys
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import satcheck  # noqa: E402

_INDEX_HTML = Path(__file__).resolve().parent.parent / "public" / "index.html"


def handle_query(mode: str, q: str = "", network: str = "mainnet") -> tuple[int, dict]:
    """Dispatch stateless API request to satcheck primitives."""
    if network not in ("mainnet", "testnet"):
        return 400, {"error": "network must be mainnet or testnet"}
    try:
        if mode == "fees":
            data = satcheck.fetch_recommended_fees(network=network)
            data["network"] = network
            return 200, data
        if mode == "recent":
            recent = satcheck._fetch_esplora("/mempool/recent", network, as_json=True)
            if not recent:
                return 502, {"error": "No recent mempool transactions returned"}
            return 200, {"txid": recent[0]["txid"], "network": network}
        if not q.strip():
            return 400, {"error": "Missing query parameter 'q'"}
        if mode == "addr":
            return 200, asdict(satcheck.decode_address(q))
        if mode == "raw":
            return 200, asdict(satcheck.decode_raw_tx(q))
        if mode == "tx":
            return 200, satcheck.diagnose_tx(q, network=network)
        return 400, {"error": "Unsupported mode (use fees, addr, raw, tx, or recent)"}
    except ValueError as exc:
        return 400, {"error": str(exc)}
    except RuntimeError as exc:
        return 502, {"error": str(exc)}


class handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path in ("", "/", "/index.html") and not parsed.query:
            html_bytes = _INDEX_HTML.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(html_bytes)
            return

        params = parse_qs(parsed.query)
        mode = params.get("mode", [""])[0].strip()
        q = params.get("q", [""])[0]
        network = params.get("network", ["mainnet"])[0].strip() or "mainnet"

        status, payload = handle_query(mode, q, network)
        self._send_json(status, payload)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length > 262_144:
            self._send_json(413, {"error": "Payload too large"})
            return
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        except ValueError:
            self._send_json(400, {"error": "Invalid JSON body"})
            return
        status, payload = handle_query(
            str(data.get("mode", "")).strip(),
            str(data.get("q", "")),
            str(data.get("network", "mainnet")).strip() or "mainnet",
        )
        self._send_json(status, payload)

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)
