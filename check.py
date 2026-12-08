#!/usr/bin/env python3
"""Gate check entry point — exits 0 only if the gate catches the planted edit."""
import sys
from threat_snapshot_injection_kit.cli import main

if __name__ == "__main__":
    sys.exit(main(["check"]))
