"""AdminClient.send_password_email — ``POST /admin/users/{id}/password-email``.

The server emails the user a link to choose a password: the welcome email for
a user with no password, the reset email for a user with one. It answers with
the kind of email it sent.
"""

from __future__ import annotations

import httpx

from hearth.admin import AdminClient

BASE = "http://localhost:8420"


def test_send_password_email_posts_and_returns_the_kind(respx_mock):
    route = respx_mock.post(f"{BASE}/admin/users/u-1/password-email").mock(
        return_value=httpx.Response(200, json={"kind": "PASSWORD_EMAIL_KIND_RESET"})
    )

    kind = AdminClient(
        BASE, "admin-token", "11111111-1111-1111-1111-111111111111"
    ).send_password_email("u-1")

    assert route.called
    assert (
        route.calls[0].request.headers["x-realm-id"]
        == "11111111-1111-1111-1111-111111111111"
    )
    assert kind == "PASSWORD_EMAIL_KIND_RESET"


def test_a_value_that_a_later_server_added_is_returned(respx_mock):
    """An unknown enum value must not hide work that the server has done."""
    user = {"id": "u-1", "status": "USER_STATUS_LATER"}
    respx_mock.post(f"{BASE}/admin/users/u-1/password-email").mock(
        return_value=httpx.Response(200, json={"kind": "PASSWORD_EMAIL_KIND_LATER"})
    )
    respx_mock.get(f"{BASE}/admin/users/u-1").mock(
        return_value=httpx.Response(200, json=user)
    )
    respx_mock.get(f"{BASE}/admin/users").mock(
        return_value=httpx.Response(200, json={"items": [user]})
    )

    admin = AdminClient(BASE, "admin-token", "11111111-1111-1111-1111-111111111111")

    assert admin.send_password_email("u-1") == "PASSWORD_EMAIL_KIND_LATER"
    assert admin.get_user("u-1").status == "USER_STATUS_LATER"
    assert admin.list_users().items[0].status == "USER_STATUS_LATER"
