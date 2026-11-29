"""Runs the package as a command: `python -m comparison_workloads`."""
import sys

from comparison_workloads.main import main

sys.exit(main(sys.argv[1:]))
