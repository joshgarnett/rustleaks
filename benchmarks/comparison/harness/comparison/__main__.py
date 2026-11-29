"""Runs the package as a command: `python -m comparison`."""
import sys

from comparison.main import main

sys.exit(main(sys.argv[1:]))
