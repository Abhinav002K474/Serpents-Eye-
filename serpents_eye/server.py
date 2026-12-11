"""HTTP server and REST API router for Serpent's Eye."""

from __future__ import annotations

import json
import mimetypes
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from serpents_eye.database import CaseVault
from serpents_eye.scanners import (
    scan_batch_phones,
    scan_file,
    scan_identity,
    scan_network,
    scan_phone,
)


def make_handler(static_dir: Path, vault: CaseVault) -> type[BaseHTTPRequestHandler]:
    """Create a request handler bound to the static directory and SQLite vault."""

    class SerpentsEyeHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            # Keep server logs concise and clean
            print(f"[Serpent's Eye] {self.address_string()} - {format % args}")

        def _send_json(self, status: int, payload: Any) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _send_text(
            self,
            status: int,
            text: str,
            content_type: str = "text/plain; charset=utf-8",
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            body = text.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0:
                return {}
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            try:
                data = json.loads(raw)
                return data if isinstance(data, dict) else {}
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON payload: {exc}") from exc

        def _serve_static(self, rel_path: str) -> None:
            clean_rel = rel_path.lstrip("/") or "index.html"
            target = (static_dir / clean_rel).resolve()
            if not str(target).startswith(str(static_dir.resolve())) or not target.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Asset not found."})
                return
            mime_type, _ = mimetypes.guess_type(str(target))
            content = target.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", f"{mime_type or 'application/octet-stream'}")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            query = urllib.parse.parse_qs(parsed.query)

            if path == "/api/health":
                self._send_json(HTTPStatus.OK, {"status": "ok", "service": "Serpent's Eye"})
                return

            if path == "/api/cases":
                q = (query.get("q") or [""])[0]
                self._send_json(HTTPStatus.OK, {"cases": vault.list_cases(q)})
                return

            if path.startswith("/api/cases/") and path.endswith("/export"):
                parts = path.strip("/").split("/")
                if len(parts) == 4:
                    case_id = parts[2]
                    md = vault.export_markdown(case_id)
                    if md is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Case not found."})
                        return
                    self._send_text(
                        HTTPStatus.OK,
                        md,
                        content_type="text/markdown; charset=utf-8",
                        extra_headers={
                            "Content-Disposition": f'attachment; filename="serpents-eye-{case_id}.md"'
                        },
                    )
                    return

            if path.startswith("/api/cases/"):
                case_id = path.split("/")[-1]
                case = vault.get_case(case_id)
                if not case:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Case not found."})
                    return
                self._send_json(HTTPStatus.OK, {"case": case})
                return

            if path == "/" or path == "/index.html":
                self._serve_static("index.html")
                return

            if path.startswith("/static/"):
                self._serve_static(path[len("/static/"):])
                return

            self._serve_static(path)

        def do_POST(self) -> None:
            path = urllib.parse.urlparse(self.path).path
            try:
                body = self._read_json_body()
                if path == "/api/scan/phone":
                    result = scan_phone(
                        raw_number=str(body.get("number", "")),
                        default_region=body.get("default_region"),
                        phoneinfoga_url=body.get("phoneinfoga_url"),
                        numverify_key=body.get("numverify_key"),
                    )
                    self._send_json(HTTPStatus.OK, {"result": result})
                    return

                if path == "/api/scan/phone/batch":
                    result = scan_batch_phones(
                        numbers_text=str(body.get("numbers", "")),
                        default_region=body.get("default_region"),
                    )
                    self._send_json(HTTPStatus.OK, {"result": result})
                    return

                if path == "/api/scan/network":
                    result = scan_network(str(body.get("target", "")))
                    self._send_json(HTTPStatus.OK, {"result": result})
                    return

                if path == "/api/scan/identity":
                    result = scan_identity(str(body.get("target", "")))
                    self._send_json(HTTPStatus.OK, {"result": result})
                    return

                if path == "/api/scan/file":
                    result = scan_file(
                        filename=str(body.get("filename", "uploaded_file")),
                        content_b64=str(body.get("content_b64", "")),
                    )
                    self._send_json(HTTPStatus.OK, {"result": result})
                    return

                if path == "/api/cases":
                    target = str(body.get("target", "")).strip()
                    target_type = str(body.get("target_type", "phone")).strip()
                    findings = body.get("findings")
                    if not target or not isinstance(findings, dict):
                        raise ValueError("Both 'target' and 'findings' object are required.")
                    created = vault.create_case(
                        title=str(body.get("title", "")),
                        target=target,
                        target_type=target_type,
                        risk_level=str(body.get("risk_level", "INFO")),
                        tags=body.get("tags") if isinstance(body.get("tags"), list) else [],
                        notes=str(body.get("notes", "")),
                        findings=findings,
                    )
                    self._send_json(HTTPStatus.CREATED, {"case": created})
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Server error: {exc}"})

        def do_PATCH(self) -> None:
            path = urllib.parse.urlparse(self.path).path
            if not path.startswith("/api/cases/"):
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})
                return
            case_id = path.split("/")[-1]
            try:
                body = self._read_json_body()
                updated = vault.update_case(
                    case_id,
                    title=body.get("title"),
                    risk_level=body.get("risk_level"),
                    tags=body.get("tags") if isinstance(body.get("tags"), list) else None,
                    notes=body.get("notes"),
                )
                if not updated:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Case not found."})
                    return
                self._send_json(HTTPStatus.OK, {"case": updated})
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

        def do_DELETE(self) -> None:
            path = urllib.parse.urlparse(self.path).path
            if not path.startswith("/api/cases/"):
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})
                return
            case_id = path.split("/")[-1]
            deleted = vault.delete_case(case_id)
            if not deleted:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Case not found."})
                return
            self._send_json(HTTPStatus.OK, {"deleted": True, "id": case_id})

    return SerpentsEyeHandler


def run_server(host: str, port: int, base_dir: Path) -> None:
    """Start the Serpent's Eye HTTP server."""
    static_dir = base_dir / "static"
    db_path = base_dir / "data" / "serpents_eye.db"
    vault = CaseVault(db_path)
    handler = make_handler(static_dir=static_dir, vault=vault)
    server = ThreadingHTTPServer((host, port), handler)
    print(f"Serpent's Eye listening on http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down Serpent's Eye...")
    finally:
        server.server_close()
