"""makemigrations: its prompts and its rename rewrite."""
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from djast.commands import makemigrations
from djast.utils import discovery

HEADER = '''"""{doc}"""
from alembic import op
import sqlalchemy as sa

'''

DROP_COLUMN = HEADER.format(doc="drop price") + '''
def upgrade():
    op.drop_column('shop_item', 'price')


def downgrade():
    op.add_column('shop_item', sa.Column('price', sa.Integer(), nullable=True))
'''

ADD_COLUMN = HEADER.format(doc="add price") + '''
def upgrade():
    op.add_column('shop_item', sa.Column('price', sa.Integer(), nullable=True))


def downgrade():
    op.drop_column('shop_item', 'price')
'''

RENAME_COLUMN = HEADER.format(doc="renommer le prénom") + '''
def upgrade():
    op.add_column('shop_item', sa.Column('title', sa.String(), nullable=True, comment='prénom'))
    op.drop_index('ix_shop_item_name', table_name='shop_item')
    op.drop_column('shop_item', 'name')


def downgrade():
    op.add_column('shop_item', sa.Column('name', sa.String(), nullable=True, comment='prénom'))
    op.create_index('ix_shop_item_name', 'shop_item', ['name'])
    op.drop_column('shop_item', 'title')
'''

RENAME_COLUMN_BATCH = HEADER.format(doc="renommer le prénom") + '''
def upgrade():
    with op.batch_alter_table('shop_item', schema=None) as batch_op:
        batch_op.add_column(sa.Column('title', sa.String(), nullable=True, comment='prénom'))
        batch_op.drop_index('ix_shop_item_name')
        batch_op.drop_column('name')


def downgrade():
    with op.batch_alter_table('shop_item', schema=None) as batch_op:
        batch_op.add_column(sa.Column('name', sa.String(), nullable=True, comment='prénom'))
        batch_op.create_index('ix_shop_item_name', ['name'])
        batch_op.drop_column('title')
'''

RENAME_TABLE = HEADER.format(doc="rename item") + '''
def upgrade():
    op.create_table('shop_product',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('first_name', sa.String(), nullable=True, comment='prénom'),
    sa.PrimaryKeyConstraint('id')
    )
    op.drop_table('shop_item')


def downgrade():
    op.create_table('shop_item',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('first_name', sa.String(), nullable=True, comment='prénom'),
    sa.PrimaryKeyConstraint('id')
    )
    op.drop_table('shop_product')
'''

RENAME_TABLE_BATCH = HEADER.format(doc="rename item") + '''
def upgrade():
    op.create_table('shop_product',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('first_name', sa.String(), nullable=True, comment='prénom'),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('shop_item', schema=None) as batch_op:
        batch_op.drop_index('ix_shop_item_first_name')

    op.drop_table('shop_item')


def downgrade():
    op.create_table('shop_item',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('first_name', sa.String(), nullable=True, comment='prénom'),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('shop_item', schema=None) as batch_op:
        batch_op.create_index('ix_shop_item_first_name', ['first_name'])

    op.drop_table('shop_product')
'''


@pytest.fixture
def mm_project(tmp_path, monkeypatch):
    """A project folder where ``command.revision`` writes ``0001_auto.py``
    with the given body, or returns ``script`` unchanged when one is given."""
    (tmp_path / "alembic.ini").write_text("[alembic]\n")
    versions = tmp_path / "migrations" / "versions"
    versions.mkdir(parents=True)
    monkeypatch.setattr(makemigrations, "ROOT_DIR", tmp_path)

    def setup(body=None, script="write"):
        def revision(_cfg, message, autogenerate):
            if script != "write":
                return script
            path = versions / "0001_auto.py"
            path.write_text(body, encoding="utf-8")
            return SimpleNamespace(path=str(path))

        monkeypatch.setattr(makemigrations.command, "revision", revision)
        return versions

    return setup


def _answers(monkeypatch, *answers):
    """Patch ``input``: each answer is returned, or raised if an exception."""
    asked = []

    def fake_input(question):
        asked.append(question)
        answer = answers[len(asked) - 1]
        if isinstance(answer, BaseException):
            raise answer
        return answer

    monkeypatch.setattr("builtins.input", fake_input)
    return asked


@pytest.mark.parametrize("error", [EOFError(), RuntimeError("lost sys.stdin")])
def test_unanswered_drop_prompt_deletes_migration_and_exits_nonzero(mm_project, monkeypatch, error):
    versions = mm_project(DROP_COLUMN)
    _answers(monkeypatch, error)
    with pytest.raises(SystemExit) as excinfo:
        makemigrations.run()
    assert excinfo.value.code
    assert list(versions.glob("*.py")) == []


def test_unanswered_rename_prompt_deletes_migration(mm_project, monkeypatch):
    versions = mm_project(RENAME_COLUMN)
    _answers(monkeypatch, EOFError())
    with pytest.raises(SystemExit) as excinfo:
        makemigrations.run()
    assert excinfo.value.code
    assert list(versions.glob("*.py")) == []


def test_interrupt_during_review_deletes_migration(mm_project, monkeypatch):
    versions = mm_project(DROP_COLUMN)
    _answers(monkeypatch, KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        makemigrations.run()
    assert list(versions.glob("*.py")) == []


@pytest.mark.parametrize("script", [[], None])
def test_revision_without_script_touches_no_file(mm_project, monkeypatch, script):
    versions = mm_project(script=script)
    older = versions / "0000_older.py"
    older.write_text(DROP_COLUMN, encoding="utf-8")
    asked = _answers(monkeypatch)

    makemigrations.run()

    assert asked == []
    assert older.read_text(encoding="utf-8") == DROP_COLUMN


def test_answer_n_deletes_destructive_migration_and_exits_zero(mm_project, monkeypatch):
    versions = mm_project(DROP_COLUMN)
    _answers(monkeypatch, "n")
    makemigrations.run()
    assert list(versions.glob("*.py")) == []


def test_additive_migration_needs_no_answer(mm_project, monkeypatch):
    versions = mm_project(ADD_COLUMN)
    asked = _answers(monkeypatch)
    makemigrations.run()
    assert asked == []
    assert [p.name for p in versions.glob("*.py")] == ["0001_auto.py"]


def test_answer_y_keeps_destructive_migration(mm_project, monkeypatch):
    versions = mm_project(DROP_COLUMN)
    _answers(monkeypatch, "y")
    makemigrations.run()
    assert (versions / "0001_auto.py").read_text(encoding="utf-8") == DROP_COLUMN


def _rewritten(path: Path) -> str:
    content = path.read_text(encoding="utf-8")
    compile(content, str(path), "exec")
    return content


@pytest.mark.parametrize("body", [RENAME_TABLE, RENAME_TABLE_BATCH], ids=["plain", "batch"])
def test_table_rename_rewrite_compiles(mm_project, monkeypatch, body):
    versions = mm_project(body)
    _answers(monkeypatch, "y", "y")
    makemigrations.run()

    content = _rewritten(versions / "0001_auto.py")
    assert "op.rename_table('shop_item', 'shop_product')" in content
    assert "op.rename_table('shop_product', 'shop_item')" in content
    assert "create_table" not in content
    assert "drop_table" not in content


@pytest.mark.parametrize("body", [RENAME_COLUMN, RENAME_COLUMN_BATCH], ids=["plain", "batch"])
def test_column_rename_rewrite_with_non_ascii_compiles(mm_project, monkeypatch, body):
    versions = mm_project(body)
    _answers(monkeypatch, "y", "y")
    makemigrations.run()

    content = _rewritten(versions / "0001_auto.py")
    if body is RENAME_COLUMN:
        assert "op.alter_column('shop_item', 'name', new_column_name='title')" in content
        assert "op.alter_column('shop_item', 'title', new_column_name='name')" in content
        assert "    op.drop_index('ix_shop_item_name', table_name='shop_item')\n" in content
    else:
        assert "batch_op.alter_column('name', new_column_name='title')" in content
        assert "batch_op.alter_column('title', new_column_name='name')" in content
        assert "        batch_op.drop_index('ix_shop_item_name')\n" in content


def test_makemigrations_stops_before_alembic_when_models_fail(tmp_path, monkeypatch):
    app = tmp_path / "djprobe_mm_broken"
    app.mkdir()
    (app / "__init__.py").write_text("")
    (app / "models.py").write_text("import djprobe_missing_dependency\n")
    monkeypatch.setattr(makemigrations, "ROOT_DIR", tmp_path)
    monkeypatch.setattr(discovery, "ROOT_DIR", tmp_path)
    monkeypatch.syspath_prepend(tmp_path)
    calls = []
    monkeypatch.setattr(makemigrations.subprocess, "run", lambda *a, **k: calls.append("init"))
    monkeypatch.setattr(makemigrations.command, "revision", lambda *a, **k: calls.append("revision"))

    try:
        with pytest.raises(ImportError, match="djprobe_mm_broken.models"):
            makemigrations.run()
    finally:
        for name in [m for m in sys.modules if m.startswith("djprobe_mm_")]:
            sys.modules.pop(name)

    assert calls == []
    assert not (tmp_path / "migrations").exists()
