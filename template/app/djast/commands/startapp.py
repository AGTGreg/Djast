"""Scaffold a new app module."""

import importlib.util
import keyword
import shutil
import sys

from djast.settings import ROOT_DIR


def _is_valid_module_name(name: str) -> bool:
    """Check if the name is a valid Python module name."""
    return name.isidentifier() and not keyword.iskeyword(name)


def _conflicting_module(name: str) -> str | None:
    """Where an importable module with this name lives, or None."""
    try:
        spec = importlib.util.find_spec(name)
    except ValueError:
        # Imported without a spec, such as __main__.
        return getattr(sys.modules.get(name), "__file__", None) or f"sys.modules['{name}']"
    # origin None is a namespace package: a bare folder on sys.path (manage.py
    # puts / on it, so /home resolves this way). An app may take that name.
    # ponytail: an installed namespace package also passes; none ship by default.
    if spec is None or spec.origin is None:
        return None
    return spec.origin


def run(module_name: str) -> None:
    if not module_name:
        raise SystemExit("Error: Module name is required.")

    if not _is_valid_module_name(module_name):
        raise SystemExit(
            f"Error: '{module_name}' is not a valid Python module name.\n"
            "Must be a valid identifier and not a reserved keyword."
        )

    app_dir = ROOT_DIR
    template_dir = app_dir / "djast" / "templates" / "module"

    if (app_dir / module_name).exists():
        raise SystemExit(f"Error: Module '{module_name}' already exists.")

    origin = _conflicting_module(module_name)
    if origin is not None:
        raise SystemExit(
            f"Error: '{module_name}' conflicts with the Python module at {origin}. "
            "An app with this name would hide it for the whole project. Pick another name."
        )

    new_module_dir = app_dir / module_name

    print(f"Creating module '{module_name}'...")

    try:
        shutil.copytree(template_dir, new_module_dir)
    except Exception as e:
        raise SystemExit(f"Error creating module: {e}") from e
    print(f"Module '{module_name}' created successfully.")
    print("Don't forget to register your new router in djast/urls.py!")
    print("Define setup_app(app) in __init__.py for app-level setup (e.g., static file mounts).")
