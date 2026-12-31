"""An id that a URL parser removes or resolves must not reach another route."""

import inspect
from uuid import uuid4

import pytest

from hearth import AdminClient

BASE = "https://auth.example.com"

ID_METHODS = [
    (name, [p for p in params if p.endswith("_id") or p == "role_name"], params)
    for name, method in inspect.getmembers(AdminClient, inspect.isfunction)
    if not name.startswith("_")
    and (params := list(inspect.signature(method).parameters)[1:])
    and params[0].endswith("_id")
]


def test_the_table_finds_the_methods():
    assert len(ID_METHODS) >= 18


def test_admin_refuses_a_realm_name():
    from hearth.errors import ConfigurationError

    with pytest.raises(ConfigurationError, match="UUID"):
        AdminClient(BASE, "tok", "acme")


@pytest.mark.parametrize("value", ["", ".", ".."])
@pytest.mark.parametrize("name, ids, params", ID_METHODS, ids=lambda v: str(v))
def test_an_id_that_changes_the_route_is_refused(name, ids, params, value, respx_mock):
    admin = AdminClient(BASE, "tok", "11111111-1111-1111-1111-111111111111")
    for bad in ids:
        if name == "add_member_role" and bad == "role_name":
            continue  # sent in the body
        args = [
            value
            if p == bad
            else "id-1"
            if p in ids
            else _body(name)
            if p == "req"
            else None
            for p in params
        ]
        with pytest.raises(ValueError, match="cannot be used in a URL path"):
            getattr(admin, name)(*args)
    assert not respx_mock.calls


def _body(name):
    from hearth import types

    model = "".join(part.title() for part in name.split("_")) + "Request"
    return getattr(types, model).model_construct(
        role_id=str(uuid4()), user_id="u-1", role="member", email="a@b.test"
    )
