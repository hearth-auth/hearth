"""Wire contract of the calls for members and invitations of an organization."""

import json

import httpx
import pytest

from hearth import (
    AddMemberRequest,
    AdminClient,
    CreateInvitationRequest,
    HearthError,
    UpdateMemberRequest,
)

BASE = "https://auth.example.com"
ORG = f"{BASE}/admin/organizations/o1"
MEMBER = {"user_id": "u1", "role": "member", "joined_at": 1}
INVITATION = {
    "id": "i1",
    "email": "bob@example.com",
    "role": "admin",
    "status": "pending",
    "created_at": 1,
    "expires_at": 2,
}


def _admin():
    return AdminClient(BASE, "tok", "11111111-1111-1111-1111-111111111111")


def test_add_change_and_remove_a_member(respx_mock):
    added = respx_mock.post(f"{ORG}/members").mock(
        return_value=httpx.Response(201, json=MEMBER)
    )
    changed = respx_mock.patch(f"{ORG}/members/u1").mock(
        return_value=httpx.Response(200, json={**MEMBER, "role": "admin"})
    )
    removed = respx_mock.delete(f"{ORG}/members/u1").mock(
        return_value=httpx.Response(204)
    )

    admin = _admin()
    member = admin.add_member("o1", AddMemberRequest(user_id="u1", role="member"))
    assert (member.user_id, member.role, member.joined_at) == ("u1", "member", 1)
    assert admin.update_member("o1", "u1", UpdateMemberRequest(role="admin")).role == (
        "admin"
    )
    assert admin.remove_member("o1", "u1") is None

    assert json.loads(added.calls.last.request.content) == {
        "user_id": "u1",
        "role": "member",
    }
    assert json.loads(changed.calls.last.request.content) == {"role": "admin"}
    assert removed.called


def test_create_and_revoke_an_invitation(respx_mock):
    made = respx_mock.post(f"{ORG}/invitations").mock(
        return_value=httpx.Response(201, json={**INVITATION, "email_sent": False})
    )
    revoked = respx_mock.delete(f"{ORG}/invitations/i1").mock(
        return_value=httpx.Response(204)
    )

    admin = _admin()
    invitation = admin.create_invitation(
        "o1", CreateInvitationRequest(email="bob@example.com", role="admin")
    )
    assert (invitation.id, invitation.status) == ("i1", "pending")
    assert invitation.email_sent is False
    assert admin.revoke_invitation("o1", "i1") is None

    assert json.loads(made.calls.last.request.content) == {
        "email": "bob@example.com",
        "role": "admin",
    }
    assert revoked.called


@pytest.mark.parametrize(
    "path, method, item, key",
    [
        ("members", "list_members", MEMBER, "user_id"),
        ("invitations", "list_invitations", INVITATION, "id"),
    ],
)
def test_lists_by_page(respx_mock, path, method, item, key):
    route = respx_mock.get(f"{ORG}/{path}").mock(
        return_value=httpx.Response(200, json={"items": [item], "next_cursor": "n"})
    )

    page = getattr(_admin(), method)("o1", cursor="c", limit=2)

    assert dict(route.calls.last.request.url.params) == {"cursor": "c", "limit": "2"}
    assert [getattr(i, key) for i in page.items] == [item[key]]
    assert page.next_cursor == "n"


def test_the_last_owner_stays(respx_mock):
    respx_mock.delete(f"{ORG}/members/u1").mock(
        return_value=httpx.Response(409, json={"error": "last owner"})
    )

    with pytest.raises(HearthError) as refused:
        _admin().remove_member("o1", "u1")
    assert refused.value.status_code == 409
