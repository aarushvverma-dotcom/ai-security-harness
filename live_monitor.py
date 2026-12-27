"""Compatibility entry point: monitor and AI worker"""
from soc_harness.cli import main

if __name__ == "__main__":
    raise SystemExit(main(["monitor"]))
