"""Auto-discovery of app-level hooks and app models."""
from __future__ import annotations

import importlib
import logging
from collections.abc import Callable
from types import ModuleType

from djast.settings import ROOT_DIR

logger = logging.getLogger(__name__)

SKIP_DIRS = {"djast", "__pycache__", "migrations", "templates"}


def discover_setup_hooks() -> list[Callable[..., None]]:
    """Scan app directories for setup_app() hooks.

    Looks for a ``setup_app`` callable in each top-level package's
    ``__init__.py``. Packages listed in ``SKIP_DIRS`` are ignored.
    """
    hooks: list[Callable[..., None]] = []
    for init_file in sorted(ROOT_DIR.glob("*/__init__.py")):
        package_name = init_file.parent.name
        if package_name in SKIP_DIRS:
            continue
        try:
            module = importlib.import_module(package_name)
        except Exception:
            logger.warning(
                "Failed to import %s for setup_app discovery",
                package_name, exc_info=True,
            )
            continue
        hook = getattr(module, "setup_app", None)
        if callable(hook):
            hooks.append(hook)
    return hooks


def import_app_models() -> dict[str, ModuleType]:
    """Import every app's models: ``<app>/models.py`` or a ``<app>/models/`` package.

    Returns ``{app name: models module}``. Raises ``ImportError`` naming the
    module when one fails, so a migration is never built from part of the models.
    """
    found: dict[str, ModuleType] = {}
    for app_dir in sorted(p for p in ROOT_DIR.iterdir() if p.is_dir()):
        if app_dir.name in SKIP_DIRS:
            continue
        if not (
            (app_dir / "models.py").is_file()
            or (app_dir / "models" / "__init__.py").is_file()
        ):
            continue
        name = f"{app_dir.name}.models"
        try:
            found[app_dir.name] = importlib.import_module(name)
        except Exception as e:
            raise ImportError(f"Cannot import {name}: {e}") from e
    return found
