#!/usr/bin/env python3
"""Generate unique secrets for dev.env. Run once after project creation, then delete.

Also writes dev.env.example: the same file with the GENERATE_ME placeholders,
for the repository (dev.env itself is git-ignored).
"""
import re
import secrets
from pathlib import Path

dev_env = Path(__file__).parent / "dev.env"
example = dev_env.parent / "dev.env.example"
content = dev_env.read_text()
# Write the example only on a fresh copy, while dev.env still holds the
# placeholders. If this script runs over a filled dev.env (a recopy that kept
# it), copying it would put real secrets into the committed example.
fresh = re.search(r'^SECRET_KEY="GENERATE_ME"', content, flags=re.MULTILINE)
if fresh and not example.exists():
    example.write_text(content)

content = re.sub(
    r'^SECRET_KEY="GENERATE_ME"',
    f'SECRET_KEY="{secrets.token_urlsafe(50)}"',
    content,
    flags=re.MULTILINE,
)

db_password = secrets.token_urlsafe(24)

content = re.sub(
    r'^DB_PASSWORD="GENERATE_ME"',
    f'DB_PASSWORD="{db_password}"',
    content,
    flags=re.MULTILINE,
)

content = re.sub(
    r'^POSTGRES_PASSWORD="GENERATE_ME"',
    f'POSTGRES_PASSWORD="{db_password}"',
    content,
    flags=re.MULTILINE,
)

dev_env.write_text(content)
