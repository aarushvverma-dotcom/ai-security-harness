"""Compatibility entry point: append one synthetic scenario to the live-profile log"""
from soc_harness.cli import main

if __name__ == "__main__":
    raise SystemExit(main(["simulate", "success_after_failures"]))
