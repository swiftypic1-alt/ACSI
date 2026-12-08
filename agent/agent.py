"""Compatibility entry point for the ACSI terminal agent."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

from acsi.cli import main


if __name__ == "__main__":
    raise SystemExit(main())

