"""Allow running the CLI via `python3 -m auditum`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
