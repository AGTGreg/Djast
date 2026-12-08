#!/usr/bin/env python3
"""Create dev.env from dev.env.example with unique secrets.

Copier runs this after `copier copy` and after `copier update`, then deletes
it. dev.env is git-ignored and belongs to the developer: when it already
exists (an update), it is left alone, so SECRET_KEY and the database
password never change under a running project. dev.env.example keeps the
GENERATE_ME placeholders and is committed (DEC-009).
"""
import re
import secrets
from pathlib import Path

here = Path(__file__).parent
dev_env = here / "dev.env"

if not dev_env.exists():
    content = (here / "dev.env.example").read_text()
    db_password = secrets.token_urlsafe(24)
    for name, value in (
        ("SECRET_KEY", secrets.token_urlsafe(50)),
        ("DB_PASSWORD", db_password),
        ("POSTGRES_PASSWORD", db_password),
    ):
        content = re.sub(
            rf'^{name}="GENERATE_ME"', f'{name}="{value}"', content,
            flags=re.MULTILINE,
        )
    dev_env.write_text(content)
