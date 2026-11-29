"""Runs the package as a command: `python -m comparison_quality`."""
import sys

from comparison_quality.main import main

sys.exit(main(sys.argv[1:]))
