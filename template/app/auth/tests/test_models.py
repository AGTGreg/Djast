"""
Comprehensive tests for the auth app.
"""
from __future__ import annotations

import importlib
import sys

import pytest
import pytest_asyncio
from datetime import datetime
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine
)

from djast.db.models import Base
from djast.settings import settings
from auth.models import User, AbstractEmailUser, AbstractDjangoUser, EmailAddress
from auth.utils.hashers import check_password, is_password_usable

# -----------------------------------------------------------------------------
# Test Model Definition
# -----------------------------------------------------------------------------

class ConcreteEmailUser(AbstractEmailUser):
    """Concrete model for testing AbstractEmailUser."""
    __tablename__ = "test_email_user"

class ConcreteDjangoUser(AbstractDjangoUser):
    """Concrete model for testing AbstractDjangoUser."""
    __tablename__ = "test_django_user"


# -----------------------------------------------------------------------------
# Fixtures
# -----------------------------------------------------------------------------

@pytest.fixture(autouse=True, scope="module")
def _ensure_models_mapped():
    """Re-register concrete test models if unmapped by other test suites."""
    try:
        sa_inspect(ConcreteEmailUser)
    except Exception:
        importlib.reload(sys.modules[__name__])


@pytest_asyncio.fixture
async def engine():
    """Create an in-memory SQLite engine for testing."""
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        echo=False,
        future=True,
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    await engine.dispose()


@pytest_asyncio.fixture
async def session(engine):
    """Create an async session for testing."""
    async_session_factory = async_sessionmaker(
        engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )
    async with async_session_factory() as session:
        yield session


# -----------------------------------------------------------------------------
# Tests: User (AbstractDjangoUser)
# -----------------------------------------------------------------------------

class TestDjangoUser:
    """Tests for the default User model (AbstractDjangoUser)."""

    @pytest.mark.asyncio
    async def test_create_user(self, session):
        """Test creating a user with username, email, and password."""
        username = "johndoe"
        email = "John@Example.com"
        password = "StrongPassword123!"

        user = await ConcreteDjangoUser.create_user(
            session,
            username=username,
            email=email,
            password=password
        )

        assert user.id is not None
        assert user.username == username
        assert user.email == "john@example.com"  # Normalized (whole address)
        assert user.password != password
        assert await user.has_usable_password()
        assert user.is_active is True
        assert user.is_staff is False
        assert user.is_superuser is False
        assert user.last_login is None
        assert isinstance(user.date_joined, datetime)
        # SQLite might return naive datetime
        # assert user.date_joined.tzinfo is not None

        # Verify password hashing
        assert await check_password(password, user.password)

    @pytest.mark.asyncio
    async def test_create_user_email_normalization(self, session):
        """Test that email is normalized during creation."""
        emails = [
            ("Test@Example.com", "test@example.com"),
            ("USER@DOMAIN.ORG", "user@domain.org"),
            ("foo@BAR.com", "foo@bar.com"),
        ]

        for i, (raw_email, expected_email) in enumerate(emails):
            user = await ConcreteDjangoUser.create_user(
                session,
                username=f"user{i}",
                password="StrongPassword123!",
                email=raw_email
            )
            assert user.email == expected_email

    @pytest.mark.asyncio
    async def test_authenticate_success(self, session):
        """Test successful authentication updates last_login."""
        user = await ConcreteDjangoUser.create_user(session, "authuser", "StrongPassword123!")
        original_last_login = user.last_login
        assert original_last_login is None

        # Authenticate
        is_authenticated = await user.authenticate(session, "StrongPassword123!")

        assert is_authenticated is True
        assert user.last_login is not None
        assert user.last_login > user.date_joined

    @pytest.mark.asyncio
    async def test_authenticate_failure(self, session):
        """Test failed authentication does not update last_login."""
        user = await ConcreteDjangoUser.create_user(session, "failuser", "StrongPassword123!")

        is_authenticated = await user.authenticate(session, "wrong_password")

        assert is_authenticated is False
        assert user.last_login is None

    @pytest.mark.asyncio
    async def test_authenticate_inactive_user(self, session):
        """Test that inactive users cannot authenticate."""
        user = await ConcreteDjangoUser.create_user(
            session,
            "inactive",
            "StrongPassword123!",
            is_active=False
        )

        is_authenticated = await user.authenticate(session, "StrongPassword123!")

        assert is_authenticated is False
        assert user.last_login is None

    @pytest.mark.asyncio
    async def test_set_password(self, session):
        """Test setting a new password."""
        user = await ConcreteDjangoUser.create_user(session, "resetuser", "StrongPassword123!")
        old_hash = user.password

        await user.set_password("NewStrongPassword123!")
        await user.save(session)

        assert user.password != old_hash
        assert await user.authenticate(session, "NewStrongPassword123!") is True
        assert await user.authenticate(session, "StrongPassword123!") is False

    @pytest.mark.asyncio
    async def test_unusable_password(self, session):
        """Test setting and checking unusable passwords."""
        user = await ConcreteDjangoUser.create_user(session, "nouser", "StrongPassword123!")

        await user.set_unusable_password()
        await user.save(session)

        assert await user.has_usable_password() is False
        assert is_password_usable(user.password) is False

        # Authentication should fail
        assert await user.authenticate(session, "StrongPassword123!") is False
        assert await user.authenticate(session, "") is False


# -----------------------------------------------------------------------------
# Tests: AbstractEmailUser
# -----------------------------------------------------------------------------

class TestAbstractEmailUser:
    """Tests for AbstractEmailUser functionality using a concrete subclass."""

    @pytest.mark.asyncio
    async def test_create_email_user(self, session):
        """Test creating an email-based user."""
        email = "EmailUser@Example.ORG"
        password = "StrongPassword123!"

        user = await ConcreteEmailUser.create_user(
            session,
            email=email,
            password=password
        )

        assert user.id is not None
        assert user.email == "emailuser@example.org"  # Normalized (whole address)
        assert user.password != password
        assert await user.has_usable_password()
        assert user.is_active is True

        # Authenticate
        assert await user.authenticate(session, password) is True

    @pytest.mark.asyncio
    async def test_email_user_normalization(self, session):
        """Test email normalization for AbstractEmailUser."""
        user = await ConcreteEmailUser.create_user(
            session,
            email="MixedCase@Domain.Com",
            password="StrongPassword123!"
        )
        assert user.email == "mixedcase@domain.com"

    @pytest.mark.asyncio
    async def test_email_user_unique_constraint(self, session):
        """Test that email must be unique."""
        from sqlalchemy.exc import IntegrityError

        await ConcreteEmailUser.create_user(session, email="unique@test.com", password="StrongPassword123!")

        with pytest.raises(IntegrityError):
            await ConcreteEmailUser.create_user(session, email="unique@test.com", password="StrongPassword123!")


# -----------------------------------------------------------------------------
# Email case
# -----------------------------------------------------------------------------

def test_normalize_email_lowercases_the_whole_address():
    assert User.normalize_email("  Jane.Doe@Example.COM ") == "jane.doe@example.com"
    assert User.normalize_email(None) == ""
    assert User.normalize_email("") == ""


def test_email_is_lowercased_on_every_assignment():
    user = User(email="Jane@Example.com")
    assert user.email == "jane@example.com"
    user.email = "MIXED@Case.org"            # how the admin's update sets it
    assert user.email == "mixed@case.org"
    assert EmailAddress(email="Jane@X.com", user_id=1).email == "jane@x.com"


def test_auth_table_indexes_match_their_queries():
    from auth.models import OAuthAccount, RefreshToken

    def indexed(model):
        return {
            tuple(c.name for c in ix.columns) for ix in model.__table__.indexes
        }

    refresh = indexed(RefreshToken)
    assert ("user_id",) in refresh
    for unused in ("issued_at", "used_at", "revoked_at", "replaced_by_key"):
        assert (unused,) not in refresh
    assert ("key",) in refresh
    assert ("expires_at",) in refresh
    assert ("primary",) not in indexed(EmailAddress)
    assert ("provider",) not in indexed(OAuthAccount)
