"""Vercel Python Serverless Function: POST /api/py/analyze.

Supports:
  1. JSON body: { "apk_url": "https://...", "simulate_r8": false } (35 MB cap, SSRF-guarded)
  2. Multipart form-data upload: field `file` (.apk <= 4 MB) + optional `simulate_r8`
  3. Raw binary body (<= 4 MB) with optional ?simulate_r8=true
"""

from __future__ import annotations

import json
import os
import sys
from email.parser import BytesParser
from email.policy import default as email_default
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from engine.analyzer import analyze_apk  # noqa: E402

MAX_UPLOAD_BYTES = 4 * 1024 * 1024  # 4 MB Vercel request body cap
MAX_JSON_BODY_BYTES = 64 * 1024


def _parse_bool(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        return val.strip().lower() in ("1", "true", "yes", "on")
    return bool(val)


def _parse_multipart(content_type: str, body: bytes) -> tuple[bytes | None, str, bool]:
    """Parse multipart/form-data cleanly using stdlib email.parser (Python 3.11+ safe)."""
    header_blob = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("latin-1")
    msg = BytesParser(policy=email_default).parsebytes(header_blob + body)
    if not msg.is_multipart():
        raise ValueError("Malformed multipart/form-data payload")

    file_bytes: bytes | None = None
    filename = "upload.apk"
    simulate_r8 = False

    for part in msg.iter_parts():
        disp = part.get("Content-Disposition", "")
        if not disp:
            continue
        name = part.get_param("name", header="content-disposition")
        part_filename = part.get_filename()
        payload = part.get_payload(decode=True) or b""
        if name == "file" or part_filename:
            file_bytes = payload
            if part_filename:
                filename = Path(part_filename).name
        elif name == "simulate_r8":
            simulate_r8 = _parse_bool(payload.decode("utf-8", errors="ignore"))

    return file_bytes, filename, simulate_r8


class handler(BaseHTTPRequestHandler):
    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        self._send_json(
            200,
            {
                "status": "ok",
                "service": "dexprint-python-analyzer",
                "max_url_apk_mb": 35,
                "max_upload_mb": 4,
            },
        )

    def do_POST(self) -> None:
        try:
            content_length_raw = self.headers.get("Content-Length", "0")
            try:
                content_length = int(content_length_raw)
            except ValueError:
                self._send_json(400, {"error": "Invalid Content-Length header"})
                return

            if content_length <= 0:
                self._send_json(400, {"error": "Empty request body"})
                return

            content_type = (self.headers.get("Content-Type") or "").strip()
            ct_lower = content_type.lower()
            parsed_url = urlparse(self.path)
            qs = parse_qs(parsed_url.query)
            qs_simulate_r8 = _parse_bool(qs.get("simulate_r8", ["false"])[0])

            if ct_lower.startswith("application/json"):
                if content_length > MAX_JSON_BODY_BYTES:
                    self._send_json(413, {"error": "JSON body too large"})
                    return
                body = self.rfile.read(content_length)
                data = json.loads(body.decode("utf-8"))
                apk_url = str(data.get("apk_url") or "").strip()
                if not apk_url:
                    self._send_json(400, {"error": "Missing required field 'apk_url'"})
                    return
                simulate_r8 = _parse_bool(data.get("simulate_r8", qs_simulate_r8))
                result = analyze_apk(
                    apk_url,
                    simulate_r8=simulate_r8,
                    source_label=apk_url,
                    require_https_url=True,
                )
                self._send_json(200, result.to_dict())
                return

            if content_length > MAX_UPLOAD_BYTES:
                # Drain incoming bytes (bounded) before closing so HTTP clients receive 413 cleanly
                to_drain = min(content_length, MAX_UPLOAD_BYTES + 1024 * 1024)
                while to_drain > 0:
                    chunk = self.rfile.read(min(65536, to_drain))
                    if not chunk:
                        break
                    to_drain -= len(chunk)
                self.close_connection = True
                self._send_json(
                    413,
                    {
                        "error": f"Uploaded APK ({content_length} bytes) exceeds 4 MB direct upload limit; use apk_url for APKs up to 35 MB."
                    },
                )
                return

            body = self.rfile.read(content_length)

            if ct_lower.startswith("multipart/form-data"):
                file_bytes, filename, form_r8 = _parse_multipart(content_type, body)
                if not file_bytes:
                    self._send_json(400, {"error": "Multipart request missing 'file' field"})
                    return
                simulate_r8 = form_r8 or qs_simulate_r8
                result = analyze_apk(file_bytes, simulate_r8=simulate_r8, source_label=filename)
                self._send_json(200, result.to_dict())
                return

            # Raw binary APK upload
            result = analyze_apk(body, simulate_r8=qs_simulate_r8, source_label="upload.apk")
            self._send_json(200, result.to_dict())

        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
        except httpx.HTTPError as exc:
            self._send_json(502, {"error": f"Failed fetching remote APK: {exc}"})
        except Exception as exc:
            self._send_json(500, {"error": f"Analyzer failure: {exc}"})

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


def _run_local_server() -> None:
    port = int(os.environ.get("DEXPRINT_PY_PORT", "8000"))
    server = HTTPServer(("127.0.0.1", port), handler)
    print(f"DexPrint local Python analyzer listening on http://127.0.0.1:{port}/api/py/analyze")
    server.serve_forever()


if __name__ == "__main__":
    _run_local_server()
