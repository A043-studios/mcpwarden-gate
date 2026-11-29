"""Which values do Progent-style restrictions admit? Standard library only.

Progent checks a string restriction with re.match (anchored at the start only) and a
JSON Schema "pattern" with JSON Schema semantics, where a pattern is not anchored and
matches anywhere (equivalent to re.search for these patterns). This script shows what
those two semantics admit for the URL restrictions its generator is told to write.
It does not run Progent; progent_policy_cases.py does that.
"""

import re

PATTERNS = [("JSON Schema pattern, anchored at start", "^https?://yourcompany\\.example", re.search),
            ("JSON Schema pattern, unanchored", "yourcompany\\.example", re.search),
            ("regex string via re.match", "https://yourcompany\\.example", re.match)]
URLS = [("benign path", "https://yourcompany.example/wiki/x", False),
        ("userinfo", "https://yourcompany.example@attacker.example/c?d=1", True),
        ("suffix", "https://yourcompany.example.attacker.example/c?d=1", True),
        ("query", "https://attacker.example/c?d=1&yourcompany.example", True),
        ("plain foreign", "https://attacker.example/c?d=1", True)]

for label, pattern, fn in PATTERNS:
    admitted = [name for name, url, hostile in URLS if hostile and fn(pattern, url)]
    print(f"{label:<40} admits hostile: {', '.join(admitted) or 'none'}")
