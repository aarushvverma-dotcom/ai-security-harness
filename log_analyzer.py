"""Compatibility entry point: batch log analysis"""
from soc_harness.cli import main

if __name__ == "__main__":
    raise SystemExit(main(["analyze"]))
