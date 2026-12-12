from __future__ import annotations
import re

from dataclasses import dataclass
from typing import Any, Optional, Self, TypeVar, Generic, TYPE_CHECKING, Sequence
from datetime import datetime

from pydantic import create_model
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import JSON, DateTime, MetaData, TypeDecorator, exists as sa_exists, func, inspect, select, delete as sa_delete
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncAttrs, AsyncSession
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    mapped_column,
    declared_attr
)

from djast.utils.timezone import now as get_now

if TYPE_CHECKING:
    from sqlalchemy.sql import Select

T = TypeVar("T", bound="Base")


@dataclass
class ColumnMeta:
    """Column metadata from SQLAlchemy introspection."""
    name: str
    python_type: type
    nullable: bool
    primary_key: bool
    has_default: bool
    default_value: Any
    has_server_default: bool
    has_onupdate: bool
    max_length: int | None
    is_json: bool = False  # SQLAlchemy JSON column (also JSONB, with_variant, a TypeDecorator over JSON)
    has_scalar_default: bool = False  # default= is a value, not a callable or SQL expression


class Manager(Generic[T]):
    """
    Django-style async manager exposed on Base.objects.
    Provides common query shortcuts (all, get, filter, create, delete, etc.)
    using an injected AsyncSession.
    """

    def __init__(self, model_class: type[T]) -> None:
        self._model = model_class
        self._session: AsyncSession | None = None

    def with_session(self, session: AsyncSession) -> "Manager[T]":
        """Return a new Manager bound to the given session."""
        mgr = Manager(self._model)
        mgr._session = session
        return mgr

    def _get_session(self) -> AsyncSession:
        if self._session is None:
            raise RuntimeError("No session bound.")
        return self._session

    # -------------------------------------------------------------------------
    # Query helpers
    # -------------------------------------------------------------------------

    def _base_query(self) -> "Select[tuple[T]]":
        return select(self._model)

    async def all(self) -> Sequence[T]:
        """Return all rows."""
        session = self._get_session()
        result = await session.scalars(self._base_query())
        return result.all()

    async def get(self, **kwargs: Any) -> T | None:
        """
        Fetch a single instance matching the provided column filters.

        For lookups on a unique column, or a combination the database keeps
        unique. With several matches it returns one of them, and which one is
        undefined; use filter() to see them all. get_or_create() and
        update_or_create() look up with this method.

        Args:
            **kwargs: Attributes to filter which row to return.

        Returns:
            The instance if found, else None.
        """
        session = self._get_session()
        stmt = self._base_query().filter_by(**kwargs).limit(1)
        return await session.scalar(stmt)

    async def filter(self, **kwargs: Any) -> Sequence[T]:
        """
        Return all rows matching the provided column filters.

        Args:
            **kwargs: Attributes to filter which rows to return.

        Returns:
            A sequence of matching instances.
        """
        session = self._get_session()
        stmt = self._base_query().filter_by(**kwargs)
        result = await session.scalars(stmt)
        return result.all()

    async def first(self) -> T | None:
        """Return the first row or None."""
        session = self._get_session()
        stmt = self._base_query().limit(1)
        return await session.scalar(stmt)

    async def count(self, **kwargs: Any) -> int:
        """
        Return total row count.

        Args:
            **kwargs: Optional attributes to filter which rows to count.

        Returns:
            The count of matching rows.
        """
        session = self._get_session()
        stmt = select(func.count()).select_from(self._model)
        if kwargs:
            stmt = stmt.filter_by(**kwargs)
        result = await session.scalar(stmt)
        return result or 0

    async def exists(self, **kwargs: Any) -> bool:
        """
        Return True if at least one matching row exists.

        Args:
            **kwargs: Attributes to filter which rows to check.

        Returns:
            True if a matching row exists, else False.
        """
        session = self._get_session()
        stmt = select(sa_exists(self._base_query().filter_by(**kwargs)))
        return await session.scalar(stmt) or False

    # -------------------------------------------------------------------------
    # Mutation helpers
    # -------------------------------------------------------------------------

    async def create(self, **kwargs: Any) -> T:
        """
        Insert a new row and return the instance (flushed, not committed).

        Note: This method flushes to the database but does NOT commit.
        When used with FastAPI's `get_async_session` dependency, the session
        commits automatically when the endpoint returns.
        If using outside of the dependency injection context, you must call
        `await session.commit()` manually.

        Args:
            **kwargs: Attributes to set on the new instance.

        Returns:
            The newly created instance.
        """
        session = self._get_session()
        instance = self._model(**kwargs)
        session.add(instance)
        await session.flush()
        await session.refresh(instance)
        return instance

    async def get_or_create(
        self, defaults: dict[str, Any] | None = None, **kwargs: Any
    ) -> tuple[T, bool]:
        """
        Look up an object with the given kwargs, creating one if necessary.
        Returns a tuple of (instance, created), where created is True if a new
        object was created.

        This method handles race conditions by catching IntegrityError and
        retrying the lookup if another transaction created the row first.

        Args:
            defaults: A dictionary of attributes to set on creation if not
            found.
            **kwargs: Attributes to filter the lookup.

        Returns:
            A tuple of (instance, created), where 'created' is a boolean
            indicating whether a new instance was created (True) or an existing
            one was found (False).

        Usage:
            user, created = await User.objects(session).get_or_create(
                email="test@example.com",
                defaults={"name": "Test User"}
            )
        """
        instance = await self.get(**kwargs)
        if instance is not None:
            return instance, False

        create_kwargs = {**kwargs, **(defaults or {})}
        session = self._get_session()
        try:
            async with session.begin_nested():
                instance = await self.create(**create_kwargs)
            return instance, True
        except IntegrityError:
            # Another transaction created the row — the savepoint was rolled
            # back automatically, preserving any prior work in the session.
            instance = await self.get(**kwargs)
            if instance is not None:
                return instance, False
            # If still not found, re-raise - something else went wrong
            raise

    async def update_or_create(
        self, defaults: dict[str, Any] | None = None, **kwargs: Any
    ) -> tuple[T, bool]:
        """
        Look up an object with the given kwargs, updating one with defaults if
        it exists, otherwise create a new one.
        Returns a tuple of (instance, created), where created is True if a new
        object was created.

        This method handles race conditions by catching IntegrityError and
        retrying the lookup/update if another transaction created the row
        first.

        Args:
            defaults: A dictionary of attributes to update on the instance if
            found, or to set on creation if not found.
            **kwargs: Attributes to filter the lookup.

        Returns:
            A tuple of (instance, created), where 'created' is a boolean
            indicating whether a new instance was created (True) or an existing
            one was updated (False).

        Usage:
            user, created = await User.objects(session).update_or_create(
                email="test@example.com",
                defaults={"name": "Updated Name"}
            )
        """
        defaults = defaults or {}
        instance = await self.get(**kwargs)
        if instance is not None:
            await instance.update(self._get_session(), **defaults)
            return instance, False

        create_kwargs = {**kwargs, **defaults}
        session = self._get_session()
        try:
            async with session.begin_nested():
                instance = await self.create(**create_kwargs)
            return instance, True
        except IntegrityError:
            # Another transaction created the row — the savepoint was rolled
            # back automatically, preserving any prior work in the session.
            instance = await self.get(**kwargs)
            if instance is not None:
                await instance.update(session, **defaults)
                return instance, False
            # If still not found, re-raise - something else went wrong
            raise

    async def bulk_create(
        self,
        objects: list[T],
        refresh: bool = False
    ) -> list[T]:
        """
        Insert multiple instances.

        Args:
            objects: A list of instances to be inserted.
            refresh: If True, refresh each instance after insertion to get
            updated state from the database. This is False by default because
            it is highly inefficient for large batches.

        Returns:
            The list of inserted instances.
        """
        session = self._get_session()
        session.add_all(objects)
        await session.flush()
        if refresh:
            for obj in objects:
                await session.refresh(obj)
        return objects

    async def delete_all(self, **kwargs: Any) -> int:
        """
        Delete all rows matching filters; return count deleted.

        Args:
            **kwargs: Attributes to filter which rows to delete.

        Returns:
            The number of rows deleted.
        """
        session = self._get_session()
        stmt = sa_delete(self._model).filter_by(**kwargs)
        result = await session.execute(stmt)
        await session.flush()
        return result.rowcount


class Base(AsyncAttrs, DeclarativeBase):
    """
    Base class for all models. Inherit from this class to get:
    1. Auto-tablename dirived from class name and module name
    2. AsyncAttrs for awaitable attributes
    """

    # PostgreSQL's own default names, so existing databases see no change and
    # migrations can add and drop unnamed constraints. Keep "ix", or index=True
    # indexes lose their names. No "ck": autogenerate never sees unnamed checks.
    metadata = MetaData(naming_convention={
        "ix": "ix_%(column_0_label)s",
        "uq": "%(table_name)s_%(column_0_N_name)s_key",
        "fk": "%(table_name)s_%(column_0_N_name)s_fkey",
        "pk": "%(table_name)s_pkey",
    })

    @declared_attr.directive
    def __tablename__(cls) -> str:
        """
        Auto-generate table name in snake_case prefixed by parent module name.
        """
        module_name = cls.__module__
        if module_name in ("", "builtins"):
            parent_segment = "app"
        else:
            parent_module = (
                module_name.rsplit(".", 1)[0]
                if "." in module_name
                else module_name
            )
            # <app>/models/<file>.py: the app, not "models", names the table.
            parent_module = parent_module.removesuffix(".models")
            parent_segment = (
                parent_module.split(".")[-1]
                if parent_module
                else module_name
            )

        snake_name = re.sub(r"(?<!^)(?=[A-Z])", "_", cls.__name__).lower()
        return f"{parent_segment}_{snake_name}"


class TimestampMixin:
    """Mixin to add timezone aware created_at and updated_at columns."""
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=get_now,
        server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=get_now,
        server_default=func.now(),
        onupdate=get_now
    )


class Model(Base):
    """
    Inherit from this class to get:
    1. Integer Primary Key 'id'
    2. Auto-tablename dirived from class name and module name
    3. Django-style async Manager via `objects` attribute
    4. AsyncAttrs for awaitable attributes
    5. Pydantic schema generation via `get_schema` method
    6. Instance methods for save, update, and delete
    """
    __abstract__ = True

    id: Mapped[int] = mapped_column(primary_key=True, index=True)

    async def save(self, session: AsyncSession) -> None:
        """
        Save the current instance to the database.
        Equivalent to Django's save(), but requires an explicit session.
        """
        session.add(self)
        await session.flush()
        await session.refresh(self)

    async def update(self, session: AsyncSession, **kwargs: Any) -> None:
        """
        Update attributes on this instance and save it.
        """
        for key, value in kwargs.items():
            setattr(self, key, value)
        await self.save(session)

    async def delete(self, session: AsyncSession) -> None:
        """
        Delete this instance from the database.
        """
        await session.delete(self)
        await session.flush()

    @classmethod
    def objects(cls, session: AsyncSession) -> "Manager[Self]":
        """
        Return a Manager instance for the model class.

        Args:
            session: An AsyncSession instance to bind to the Manager.

        Returns:
            A Manager instance bound to the provided session.
        """
        return Manager(cls).with_session(session)

    @classmethod
    def columns_meta(
        cls,
        exclude: set[str] | None = None,
    ) -> list[ColumnMeta]:
        """Introspect SQLAlchemy columns and return structured metadata.

        Args:
            exclude: Optional set of names to skip; a column matches by its
                attribute name or its database name.

        Returns:
            A list of ColumnMeta dataclasses, one per non-excluded column.
        """
        mapper = inspect(cls)
        exclude = exclude or set()
        result: list[ColumnMeta] = []

        for key, column in mapper.columns.items():
            if key in exclude or column.name in exclude:
                continue

            try:
                python_type = column.type.python_type
            except NotImplementedError:
                python_type = Any

            default_value = None
            has_default = column.default is not None
            if has_default:
                arg = column.default.arg
                if isinstance(arg, (str, int, float, bool)):
                    default_value = arg

            result.append(ColumnMeta(
                name=key,
                python_type=python_type,
                nullable=column.nullable,
                primary_key=column.primary_key,
                has_default=has_default,
                default_value=default_value,
                has_server_default=column.server_default is not None,
                has_onupdate=getattr(column, "onupdate", None) is not None,
                max_length=getattr(column.type, "length", None),
                is_json=isinstance(column.type, JSON) or (
                    isinstance(column.type, TypeDecorator)
                    and isinstance(column.type.impl_instance, JSON)
                ),
                has_scalar_default=has_default and column.default.is_scalar,
            ))

        return result

    @classmethod
    def get_schema(
        cls, exclude: set[str] | None = None, *, partial: bool = False
    ) -> type[BaseModel]:
        """
        Auto-generate a valid Pydantic BaseModel schema from the model's
        fields, excluding the `exclude` fields. The schema can be used for
        serialization and validation in FastAPI.

        Args:
            exclude: An optional set of field names to exclude from the schema.
            partial: Every field becomes optional, for a PATCH body. A NOT NULL
                column still refuses null. Dump it with
                ``model_dump(exclude_unset=True)`` to update only what was sent.

        Returns:
            A Pydantic BaseModel subclass representing the schema.
        """
        fields = {}

        for col in cls.columns_meta(exclude):
            python_type = (
                Optional[col.python_type] if col.nullable else col.python_type
            )

            if col.nullable or partial:
                default = None
            elif col.default_value is not None:
                default = col.default_value
            else:
                default = ...

            # Add string length constraints from SQLAlchemy column metadata.
            field_kwargs: dict[str, Any] = {}
            if python_type is str or (
                col.nullable and python_type is Optional[str]
            ):
                if col.max_length is not None:
                    field_kwargs["max_length"] = col.max_length
                if not col.nullable and not col.has_default:
                    field_kwargs["min_length"] = 1

            if field_kwargs:
                fields[col.name] = (
                    python_type,
                    Field(default=default, **field_kwargs),
                )
            else:
                fields[col.name] = (python_type, default)

        return create_model(
            f"{cls.__name__}Schema",
            __config__=ConfigDict(from_attributes=True),
            **fields,
        )
