"""Model.get_schema(partial=True) builds a PATCH schema."""
import pytest
from pydantic import ValidationError

from auth.models import RefreshToken


def test_partial_schema_fields_are_optional_but_not_nullable():
    P = RefreshToken.get_schema(exclude={"id"}, partial=True)

    assert P().model_dump(exclude_unset=True) == {}
    assert P(key="k").model_dump(exclude_unset=True) == {"key": "k"}
    assert P(used_at=None).model_dump(exclude_unset=True) == {"used_at": None}
    for bad in ({"key": None}, {"user_id": None}, {"key": ""}):
        with pytest.raises(ValidationError):
            P(**bad)
    P.model_json_schema()

    with pytest.raises(ValidationError):
        RefreshToken.get_schema(exclude={"id"})()
