"""Module entrypoint for `python -m alert_responder`."""

import sys

from alert_responder.cli import main

if __name__ == "__main__":
    sys.exit(main())
