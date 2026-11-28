"""Adds a rule of your own to the built-in rules, and selects rules by ID.

Usage: python custom_rules.py

The configuration uses the Rustleaks configuration format. With
``[extend] useDefault = true`` its rules are added to the built-in rules;
without it they replace them.
"""

from __future__ import annotations

import sys

import rustleaks

# A rule for an internal ticket token such as "MARK-ABCD". The secret is
# the part that the first group captures.
CONFIG = """
[extend]
useDefault = true

[[rules]]
id = "internal-ticket-token"
description = "An internal ticket token"
regex = '''MARK-([A-Z]{4})'''
secretGroup = 1
keywords = ["mark-"]
tags = ["internal"]
"""

SAMPLE = b"""\
ticket = MARK-ABCD
note = "no secret here"
"""


def main(argv: list[str]) -> int:
    if argv:
        print(__doc__, file=sys.stderr)
        return 2
    # The built-in rules and the new rule.
    with rustleaks.Engine(config=CONFIG) as engine:
        print(f"{len(engine.rules())} rules")
        for finding in engine.scan(SAMPLE, path="tickets.txt").findings:
            print(f"line {finding.start_line}: {finding.rule_id} {finding.tags}")
    # Only the selected rules. An unknown ID raises ConfigError.
    with rustleaks.Engine(config=CONFIG, rules=["internal-ticket-token"]) as engine:
        print([rule.id for rule in engine.rules()])
        (finding,) = engine.scan(SAMPLE).findings
        print(f"secret at bytes {finding.secret_range.start} to {finding.secret_range.stop}")
    try:
        rustleaks.Engine(config=CONFIG, rules=["no-such-rule"])
    except rustleaks.ConfigError as error:
        print(f"ConfigError: kind {error.kind}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
