"""Vercel serverless ASGI entrypoint for PhishGuard FastAPI app."""

import os
import sys
from pathlib import Path

if os.environ.get("VERCEL") or os.environ.get("VERCEL_ENV"):
    os.environ["HOME"] = "/tmp"
    os.environ.setdefault("PHISHGUARD_SOC_DB", "/tmp/phishguard_soc.db")

ROOT_DIR = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from phishguard.server.app import app  # noqa: E402, F401
