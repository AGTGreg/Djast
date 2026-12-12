"""Tests for the manage.py commands."""
import importlib
import sys

import pytest

from djast.commands import migrate, startapp


def test_migrate_fails_when_alembic_ini_is_missing(tmp_path, monkeypatch):
    """A missing alembic.ini must exit non-zero, not print and return 0.

    A bare return exits 0, which tells every caller -- entrypoint script,
    deploy gate, CI step -- that the migration succeeded. The app then boots
    against an unmigrated database with nothing reporting a problem.
    """
    monkeypatch.setattr(migrate, "ROOT_DIR", tmp_path)

    with pytest.raises(SystemExit) as exc:
        migrate.run()

    assert "alembic.ini" in str(exc.value)


def test_migrate_fails_when_migrations_dir_is_missing(tmp_path, monkeypatch):
    """alembic.ini present but migrations/ absent must also exit non-zero."""
    (tmp_path / "alembic.ini").write_text("[alembic]\n")
    monkeypatch.setattr(migrate, "ROOT_DIR", tmp_path)

    with pytest.raises(SystemExit) as exc:
        migrate.run()

    assert "migrations/" in str(exc.value)


@pytest.mark.parametrize("versions_dir", ["empty", "missing"])
def test_migrate_fails_when_no_revision_is_committed(tmp_path, monkeypatch, versions_dir):
    """alembic.ini and migrations/env.py but no revision file must exit non-zero.

    upgrade would apply nothing and exit 0, and the app would start on an
    empty schema. Git keeps no empty versions/, so "missing" is what a
    checkout looks like when the revision files were never committed.
    """
    (tmp_path / "alembic.ini").write_text("[alembic]\n")
    migrations = tmp_path / "migrations"
    migrations.mkdir()
    (migrations / "env.py").write_text("")
    if versions_dir == "empty":
        (migrations / "versions").mkdir()
    monkeypatch.setattr(migrate, "ROOT_DIR", tmp_path)

    def upgrade(*args, **kwargs):
        raise AssertionError("upgrade ran with no revision to apply")

    monkeypatch.setattr(migrate.command, "upgrade", upgrade)

    with pytest.raises(SystemExit) as exc:
        migrate.run()

    assert "No migration files" in str(exc.value)


# ---------------------------------------------------------------------------
# startapp
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["email", "json", "redis", "main"])
def test_startapp_refuses_module_name_conflicts(name, tmp_path, monkeypatch):
    monkeypatch.setattr(startapp, "ROOT_DIR", tmp_path)
    with pytest.raises(SystemExit, match="conflicts"):
        startapp.run(name)
    assert not (tmp_path / name).exists()


@pytest.fixture
def namespace_dir(tmp_path, monkeypatch):
    """An empty folder on sys.path: Python sees it as a namespace package."""
    (tmp_path / "ns" / "djprobe_ns").mkdir(parents=True)
    monkeypatch.syspath_prepend(tmp_path / "ns")
    importlib.invalidate_caches()
    yield
    sys.modules.pop("djprobe_ns", None)


def test_startapp_allows_namespace_package_name(namespace_dir, tmp_path, monkeypatch):
    root = tmp_path / "root"
    (root / "djast" / "templates" / "module").mkdir(parents=True)
    (root / "djast" / "templates" / "module" / "__init__.py").write_text("")
    monkeypatch.setattr(startapp, "ROOT_DIR", root)

    startapp.run("djprobe_ns")

    assert (root / "djprobe_ns" / "__init__.py").exists()


def test_startapp_existing_folder_exits_nonzero(tmp_path, monkeypatch):
    (tmp_path / "shop").mkdir()
    monkeypatch.setattr(startapp, "ROOT_DIR", tmp_path)
    with pytest.raises(SystemExit, match="already exists"):
        startapp.run("shop")
