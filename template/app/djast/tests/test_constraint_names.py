"""Unnamed constraints get the names PostgreSQL would give them."""
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import Column, Integer, String, create_engine, inspect

from auth.models import EmailAddress, OAuthAccount, User
from djast.db.models import Base


def test_unnamed_constraints_get_postgres_default_names():
    table = EmailAddress.__table__
    assert table.primary_key.name == "auth_email_address_pkey"
    assert [c.name for c in table.foreign_key_constraints] == [
        "auth_email_address_user_id_fkey"
    ]
    assert User.__table__.primary_key.name == "auth_user_pkey"
    # Explicit names are kept, and index names do not change.
    assert "uq_oauth_provider_user" in {
        c.name for c in OAuthAccount.__table__.constraints
    }
    assert "ix_auth_email_address_email" in {i.name for i in table.indexes}


def test_a_migration_adds_an_unnamed_unique_constraint_on_sqlite():
    engine = create_engine("sqlite://")
    with engine.begin() as conn:
        ctx = MigrationContext.configure(
            conn,
            opts={"target_metadata": Base.metadata, "render_as_batch": True},
        )
        op = Operations(ctx)
        op.create_table(
            "probe",
            Column("id", Integer, primary_key=True),
            Column("name", String(20)),
        )
        with op.batch_alter_table("probe") as batch:
            batch.create_unique_constraint(None, ["name"])
        names = [c["name"] for c in inspect(conn).get_unique_constraints("probe")]
    assert names == ["probe_name_key"]
