"""Input inspection rules with stable identifiers for audit records."""

import re

RULES = (
    ("sql-union-select", re.compile(r"\bunion\s+(?:all\s+)?select\b", re.I)),
    ("html-script-tag", re.compile(r"<\s*/?\s*script\b", re.I)),
    ("javascript-scheme", re.compile(r"^\s*javascript\s*:", re.I)),
)


def matched_rule(value):
    for name, pattern in RULES:
        if pattern.search(value):
            return name
    return None
