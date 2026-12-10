from __future__ import annotations

from .cli import main, run

__all__ = ["main", "run"]

if __name__ == "__main__":
    raise SystemExit(run())
