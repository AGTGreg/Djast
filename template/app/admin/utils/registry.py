"""
Admin registry infrastructure.

Provides the AdminSite, ModelAdmin config class, field introspection,
and the decorator API for registering models with the admin panel.
"""
from __future__ import annotations

import enum
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Annotated, Any

from pydantic import AfterValidator, Field, JsonValue, create_model, field_validator
from pydantic_core import PydanticCustomError
from sqlalchemy import inspect as sa_inspect

from djast.db.models import ColumnMeta


# ---------------------------------------------------------------------------
# Field metadata
# ---------------------------------------------------------------------------

@dataclass
class FieldMeta:
    """Metadata for a single model field, derived from SQLAlchemy column."""
    name: str
    type: str  # integer, string, email, boolean, datetime, decimal, select, json
    editable: bool
    required: bool
    default: Any = None
    options: list[str] | None = None


# ---------------------------------------------------------------------------
# ModelAdmin — config class devs can subclass
# ---------------------------------------------------------------------------

class ModelAdmin:
    """Configuration class for admin model display and behaviour."""
    app_name: str = ""
    list_display: tuple[str, ...] | None = None
    search_fields: tuple[str, ...] | None = None
    field_options: dict[str, list[str]] | None = None
    exclude_fields: set[str] | None = None


# ---------------------------------------------------------------------------
# Internal entry
# ---------------------------------------------------------------------------

@dataclass
class ModelAdminEntry:
    """Internal registry entry for a registered model."""
    model_class: type
    admin_config: ModelAdmin
    pk_field_names: tuple[str, ...] = ()
    fields: list[FieldMeta] = field(default_factory=list)
    search_field_names: list[str] = field(default_factory=list)
    is_user_model: bool = False
    write_schema: type | None = None
    update_schema: type | None = None
    # Form values that mean "use the model default" on create, by field.
    blank_defaults: dict[str, tuple[Any, ...]] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Type mapping & introspection
# ---------------------------------------------------------------------------

_PYTHON_TYPE_MAP: dict[type, str] = {
    int: "integer",
    str: "string",
    bool: "boolean",
    float: "decimal",
}


def _resolve_admin_type(col: ColumnMeta, admin_config: ModelAdmin) -> str:
    """Map a ColumnMeta to an admin field type string."""
    if admin_config.field_options and col.name in admin_config.field_options:
        return "select"

    from datetime import datetime as dt_cls
    if col.python_type is dt_cls:
        return "datetime"

    if col.name == "email" and col.python_type is str:
        return "email"

    if col.is_json:
        return "json"

    if _enum_class(col):
        return "select"

    return _PYTHON_TYPE_MAP.get(col.python_type, "string")


def _enum_class(col: ColumnMeta) -> type[enum.Enum] | None:
    """The column's Enum class, or None when the column is not an Enum."""
    if isinstance(col.python_type, type) and issubclass(col.python_type, enum.Enum):
        return col.python_type
    return None


def _enum_options(col: ColumnMeta) -> list | None:
    """Choices for an Enum column, or None when the column is not an Enum."""
    enum_cls = _enum_class(col)
    return [member.value for member in enum_cls] if enum_cls else None


def _reject_json_null(value: Any) -> Any:
    if value is None:
        raise PydanticCustomError("json_null", "Input should not be null")
    return value


# Any JSON value except null: the admin type of a NOT NULL JSON column.
_NotNullJson = Annotated[JsonValue, AfterValidator(_reject_json_null)]


def _admin_json_fields(model_class: type, exclude: set[str]) -> dict[str, Any]:
    """Admin write types for JSON columns: any JSON value, null only if nullable.

    `get_schema` types a JSON column from SQLAlchemy's python_type: dict on
    2.0 (so lists and strings fail), object on 2.1 (so null passes a NOT
    NULL column). Only the admin's write schemas are overridden; read
    schemas from `get_schema` keep what a TypeDecorator returns.
    """
    fields: dict[str, Any] = {}
    for col in model_class.columns_meta(exclude):
        if not col.is_json:
            continue
        if col.nullable:
            fields[col.name] = (JsonValue, None)
        else:
            default = col.default_value if col.default_value is not None else ...
            fields[col.name] = (_NotNullJson, default)
    return fields


def _get_pk_names(model_class: type) -> tuple[str, ...]:
    """Return the attribute names of a model's primary-key columns."""
    mapper = sa_inspect(model_class)
    return tuple(mapper.get_property_by_column(c).key for c in mapper.primary_key)


def _introspect_fields(
    model_class: type,
    admin_config: ModelAdmin,
) -> list[FieldMeta]:
    """Build field metadata list from model column introspection."""
    exclude = admin_config.exclude_fields or set()
    fields: list[FieldMeta] = []

    for col in model_class.columns_meta(exclude):
        options = (
            (admin_config.field_options or {}).get(col.name)
            or _enum_options(col)
        )
        editable = not (
            col.primary_key
            # The database fills it: a server default with no plain default=.
            or (
                col.has_server_default
                and not col.nullable
                and not col.has_scalar_default
            )
            or col.has_onupdate
        )
        fields.append(FieldMeta(
            name=col.name,
            type=_resolve_admin_type(col, admin_config),
            editable=editable,
            required=not col.primary_key and not col.nullable,
            default=col.default_value,
            # Sent as text: the form's select values are strings. An Enum
            # member listed in field_options is sent as its value.
            options=[
                str(o.value) if isinstance(o, enum.Enum) else str(o)
                for o in options
            ] if options else None,
        ))

    return fields


# ---------------------------------------------------------------------------
# AdminSite — registry
# ---------------------------------------------------------------------------

class AdminSite:
    """Central registry for admin-visible models."""

    def __init__(self) -> None:
        # app_name -> model_name -> ModelAdminEntry
        self._registry: dict[str, dict[str, ModelAdminEntry]] = {}

    def register(
        self,
        model_class: type,
        app_name: str | None = None,
        admin_class: type[ModelAdmin] | None = None,
    ) -> Callable[[type[ModelAdmin]], type[ModelAdmin]] | None:
        """Register a model for the admin panel.

        Can be used as a direct call (zero-config) or as a decorator:

            # Zero-config:
            site.register(MyModel, "MyApp")

            # Decorator:
            @site.register(MyModel)
            class MyModelAdmin(ModelAdmin):
                app_name = "MyApp"
                list_display = ("id", "name")

        Args:
            model_class: The SQLAlchemy model class.
            app_name: Display name for the app grouping (zero-config mode).
            admin_class: Optional ModelAdmin subclass (zero-config mode).
        """
        if app_name is not None:
            config = admin_class() if admin_class else ModelAdmin()
            config.app_name = app_name
            self._register_entry(model_class, config)
            return None

        def decorator(cls: type[ModelAdmin]) -> type[ModelAdmin]:
            config = cls()
            self._register_entry(model_class, config)
            return cls

        return decorator

    def _register_entry(
        self,
        model_class: type,
        config: ModelAdmin,
    ) -> None:
        """Build and store a ModelAdminEntry."""
        from auth.models import AbstractBaseUser

        is_user = issubclass(model_class, AbstractBaseUser)

        if is_user:
            config.exclude_fields = (config.exclude_fields or set()) | {"password"}

        pk_names = _get_pk_names(model_class)
        if not pk_names:
            raise ValueError(
                f"{model_class.__name__} has no primary key"
                f" and cannot be registered with admin."
            )
        if len(pk_names) > 1:
            raise ValueError(
                f"{model_class.__name__} has a composite primary key"
                f" ({', '.join(pk_names)}); the admin supports a single"
                f" primary-key column only."
            )

        fields = _introspect_fields(model_class, config)

        # Default list_display to primary key columns (filtered by visible fields).
        if config.list_display is None:
            visible = {f.name for f in fields}
            config.list_display = tuple(
                n for n in pk_names if n in visible
            )

        search_field_names: list[str] = []
        if config.search_fields:
            field_names = {f.name for f in fields}
            search_field_names = [
                f for f in config.search_fields if f in field_names
            ]

        # Build write schema from get_schema(), excluding
        # non-editable fields (PKs, onupdate, NOT NULL server defaults
        # without a plain default=).
        non_editable = {
            f.name for f in fields if not f.editable
        }
        schema_exclude = (
            (config.exclude_fields or set()) | non_editable
        )
        base_schema = model_class.get_schema(
            exclude=schema_exclude,
        )
        json_fields = _admin_json_fields(model_class, schema_exclude)
        if json_fields:
            base_schema = create_model(
                f"{model_class.__name__}AdminSchema",
                __base__=base_schema,
                **json_fields,
            )
        # A NOT NULL column with a default is optional: create_record leaves
        # a blank value out so the model default applies. get_schema keeps
        # only scalar defaults, so a callable one would be required here.
        # Blank is null, or '' outside JSON fields ('' is a JSON value).
        defaulted = [
            col for col in model_class.columns_meta(schema_exclude)
            if col.has_default and not col.nullable
        ]
        optional = {
            col.name: (
                base_schema.model_fields[col.name].rebuild_annotation(), None
            )
            for col in defaulted
            if base_schema.model_fields[col.name].is_required()
        }
        if optional:
            base_schema = create_model(
                f"{model_class.__name__}AdminSchema",
                __base__=base_schema,
                **optional,
            )
        # Enum options arrive as text ("2"); map them back to the member
        # whose value has that text. Built from schema_exclude: a validator
        # naming a field the schema lacks fails at startup.
        enums = {
            col.name: enum_cls
            for col in model_class.columns_meta(schema_exclude)
            if (enum_cls := _enum_class(col))
        }
        if enums:
            def member_from_text(cls, v, info):
                if isinstance(v, str):
                    for member in enums[info.field_name]:
                        if str(member.value) == v:
                            return member
                return v

            base_schema = create_model(
                f"{model_class.__name__}AdminSchema",
                __base__=base_schema,
                __validators__={
                    "_enum_from_form": field_validator(*enums, mode="before")(
                        member_from_text
                    ),
                },
            )
        blank_defaults = {
            col.name: (None,) if col.is_json else (None, "")
            for col in defaulted
        }
        if is_user:
            write_schema = create_model(
                f"{model_class.__name__}AdminWrite",
                __base__=base_schema,
                password=(
                    str,
                    Field(min_length=1, max_length=100),
                ),
            )
        else:
            write_schema = base_schema

        entry = ModelAdminEntry(
            model_class=model_class,
            admin_config=config,
            pk_field_names=pk_names,
            fields=fields,
            search_field_names=search_field_names,
            is_user_model=is_user,
            write_schema=write_schema,
            update_schema=base_schema,
            blank_defaults=blank_defaults,
        )

        app_name = config.app_name
        model_name = model_class.__name__

        if app_name not in self._registry:
            self._registry[app_name] = {}
        self._registry[app_name][model_name] = entry

    def get_model_entry(
        self, app_name: str, model_name: str
    ) -> ModelAdminEntry | None:
        """Look up a registered model by app and model name."""
        return self._registry.get(app_name, {}).get(model_name)

    def get_schema(self) -> dict:
        """Return the full registry schema for the schema endpoint.

        Returns:
            {
                "apps": {
                    "AppName": {
                        "label": "AppName",
                        "models": {
                            "ModelName": {
                                "label": "ModelName",
                                "has_password_change": bool,
                                "search_fields": list | null,
                                "fields": [
                                    {
                                        "name": str,
                                        "type": str,
                                        "editable": bool,
                                        "required": bool,
                                        "default": value | null,
                                        "options": list | null,
                                    },
                                    ...
                                ]
                            }
                        }
                    }
                }
            }
        """
        apps: dict[str, dict] = {}

        for app_name, models in self._registry.items():
            models_schema: dict[str, dict] = {}
            for model_name, entry in models.items():
                ld = entry.admin_config.list_display
                models_schema[model_name] = {
                    "label": model_name,
                    "pk_field": entry.pk_field_names[0],
                    "has_password_change": entry.is_user_model,
                    "list_display": list(ld) if ld else None,
                    "search_fields": entry.search_field_names or None,
                    "fields": [
                        {
                            "name": f.name,
                            "type": f.type,
                            "editable": f.editable,
                            "required": f.required,
                            "default": f.default,
                            "options": f.options,
                        }
                        for f in entry.fields
                    ],
                }
            apps[app_name] = {
                "label": app_name,
                "models": models_schema,
            }

        return {"apps": apps}
