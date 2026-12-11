"""Entry point for the Serpent's Eye OSINT & Investigation Workbench."""

from __future__ import annotations

import argparse
from pathlib import Path

from serpents_eye.server import run_server


def main() -> None:
    parser = argparse.ArgumentParser(description="Serpent's Eye OSINT Investigation Server")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000)")
    args = parser.parse_args()

    base_dir = Path(__file__).resolve().parent
    run_server(host=args.host, port=args.port, base_dir=base_dir)


if __name__ == "__main__":
    main()
