"""Compatibility entry point: read-only incident list"""
from soc_harness.cli import main

if __name__ == "__main__":
    raise SystemExit(main(["incidents"]))
