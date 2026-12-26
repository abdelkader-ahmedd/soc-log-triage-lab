"""Allow ``python3 -m soc_log_triage ...``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
