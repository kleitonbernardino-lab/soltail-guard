"""Allow `python -m soltail_guard` execution."""

from soltail_guard.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
