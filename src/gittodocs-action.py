#!/usr/bin/env python3
"""Entry point of the Action steps; run as python3 -I (isolated: no user site, no PYTHON* variables)."""
import sys
from pathlib import Path

# Isolated mode does not add the script directory to sys.path; add only this Action's own source.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from gittodocs_action.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
