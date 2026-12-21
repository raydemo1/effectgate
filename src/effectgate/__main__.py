"""Allow invoking EffectGate via `python -m effectgate ...`."""
from __future__ import annotations

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
