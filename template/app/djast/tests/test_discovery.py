"""Tests for app discovery: setup_app() hooks and app models."""
from __future__ import annotations

import importlib
import sys
import types
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

from djast.db import models
from djast.utils import discovery
from djast.utils.discovery import discover_setup_hooks, SKIP_DIRS


def _fake_init(name: str) -> Path:
    """Create a fake __init__.py path for testing."""
    return Path(f"/fake/{name}/__init__.py")


def test_discovers_setup_app_hook():
    """Modules with a setup_app callable are discovered."""
    hook_fn = MagicMock()
    module = types.ModuleType("myapp")
    module.setup_app = hook_fn

    with patch("djast.utils.discovery.ROOT_DIR") as mock_root:
        mock_root.glob.return_value = [_fake_init("myapp")]
        with patch("djast.utils.discovery.importlib.import_module", return_value=module):
            hooks = discover_setup_hooks()

    assert hooks == [hook_fn]


def test_skips_module_without_setup_app():
    """Modules without setup_app are silently skipped."""
    module = types.ModuleType("myapp")

    with patch("djast.utils.discovery.ROOT_DIR") as mock_root:
        mock_root.glob.return_value = [_fake_init("myapp")]
        with patch("djast.utils.discovery.importlib.import_module", return_value=module):
            hooks = discover_setup_hooks()

    assert hooks == []


def test_skips_djast_directory():
    """The djast package itself is excluded from discovery."""
    with patch("djast.utils.discovery.ROOT_DIR") as mock_root:
        mock_root.glob.return_value = [_fake_init("djast")]
        with patch("djast.utils.discovery.importlib.import_module") as mock_import:
            hooks = discover_setup_hooks()

    assert hooks == []
    mock_import.assert_not_called()


def test_skips_all_skip_dirs():
    """All directories in SKIP_DIRS are excluded."""
    with patch("djast.utils.discovery.ROOT_DIR") as mock_root:
        mock_root.glob.return_value = [_fake_init(d) for d in SKIP_DIRS]
        with patch("djast.utils.discovery.importlib.import_module") as mock_import:
            hooks = discover_setup_hooks()

    assert hooks == []
    mock_import.assert_not_called()


def test_handles_import_error_gracefully():
    """Import errors are logged and skipped, not raised."""
    with patch("djast.utils.discovery.ROOT_DIR") as mock_root:
        mock_root.glob.return_value = [_fake_init("broken_app")]
        with patch(
            "djast.utils.discovery.importlib.import_module",
            side_effect=ImportError("no module"),
        ):
            hooks = discover_setup_hooks()

    assert hooks == []


def test_discovers_multiple_hooks_in_order():
    """Multiple hooks are returned in sorted directory order."""
    hook_a = MagicMock()
    hook_b = MagicMock()

    module_a = types.ModuleType("alpha")
    module_a.setup_app = hook_a
    module_b = types.ModuleType("beta")
    module_b.setup_app = hook_b

    def import_side_effect(name):
        return {"alpha": module_a, "beta": module_b}[name]

    with patch("djast.utils.discovery.ROOT_DIR") as mock_root:
        # Deliberately unsorted to verify sorted() is applied
        mock_root.glob.return_value = [_fake_init("beta"), _fake_init("alpha")]
        with patch(
            "djast.utils.discovery.importlib.import_module",
            side_effect=import_side_effect,
        ):
            hooks = discover_setup_hooks()

    assert hooks == [hook_a, hook_b]


def test_skips_non_callable_setup_app():
    """A setup_app attribute that isn't callable is ignored."""
    module = types.ModuleType("myapp")
    module.setup_app = "not a function"

    with patch("djast.utils.discovery.ROOT_DIR") as mock_root:
        mock_root.glob.return_value = [_fake_init("myapp")]
        with patch("djast.utils.discovery.importlib.import_module", return_value=module):
            hooks = discover_setup_hooks()

    assert hooks == []


# ---------------------------------------------------------------------------
# import_app_models()
# ---------------------------------------------------------------------------

@pytest.fixture
def probe_root(tmp_path, monkeypatch):
    """A throwaway ROOT_DIR on sys.path; its modules leave sys.modules after."""
    monkeypatch.syspath_prepend(tmp_path)
    monkeypatch.setattr(discovery, "ROOT_DIR", tmp_path)
    importlib.invalidate_caches()
    yield tmp_path
    for name in [m for m in sys.modules if m.startswith("djprobe_disc_")]:
        sys.modules.pop(name)


def _write(path: Path, text: str = "") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def test_import_app_models_raises_on_broken_models(probe_root):
    _write(probe_root / "djprobe_disc_broken" / "__init__.py")
    _write(
        probe_root / "djprobe_disc_broken" / "models.py",
        "import djprobe_missing_dependency\n",
    )
    with pytest.raises(ImportError, match=r"djprobe_disc_broken\.models"):
        discovery.import_app_models()


def test_import_app_models_finds_models_package_and_file(probe_root):
    _write(probe_root / "djprobe_disc_pkg" / "__init__.py")
    _write(probe_root / "djprobe_disc_pkg" / "models" / "__init__.py", "MARKER = 1\n")
    _write(probe_root / "djprobe_disc_file" / "__init__.py")
    _write(probe_root / "djprobe_disc_file" / "models.py", "MARKER = 2\n")
    _write(probe_root / "djast" / "models.py", "raise RuntimeError('djast is skipped')\n")

    result = discovery.import_app_models()

    assert set(result) == {"djprobe_disc_pkg", "djprobe_disc_file"}
    assert result["djprobe_disc_pkg"].MARKER == 1


def test_models_package_submodule_tables_take_the_app_prefix():
    fget = models.Base.__dict__["__tablename__"].fget

    def table_name(module: str) -> str:
        return fget(type("Label", (), {"__module__": module}))

    assert table_name("shop.models.product") == "shop_label"
    assert table_name("shop.models") == "shop_label"
    assert table_name("admin.tests.test_registry") == "tests_label"
    assert table_name("models") == "models_label"
