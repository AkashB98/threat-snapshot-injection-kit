#!/usr/bin/env python3
"""Demo entry point — exits 0."""
import sys
from threat_snapshot_injection_kit.cli import main

if __name__ == "__main__":
    sys.exit(main(["demo"]))
