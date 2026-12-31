from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from ..models.admin_organization_invitation_status import (
    AdminOrganizationInvitationStatus,
)
from ..models.admin_organization_role import AdminOrganizationRole
from ..types import UNSET, Unset
from uuid import UUID


T = TypeVar("T", bound="AdminOrganizationInvitation")


@_attrs_define
class AdminOrganizationInvitation:
    """
    Attributes:
        id (UUID):
        email (str):
        role (AdminOrganizationRole):
        status (AdminOrganizationInvitationStatus):
        created_at (int): Microseconds since the Unix epoch.
        expires_at (int): Microseconds since the Unix epoch.
        email_sent (bool | Unset): Only in the answer that created the invitation.
    """

    id: UUID
    email: str
    role: AdminOrganizationRole
    status: AdminOrganizationInvitationStatus
    created_at: int
    expires_at: int
    email_sent: bool | Unset = UNSET
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        id = str(self.id)

        email = self.email

        role = self.role.value

        status = self.status.value

        created_at = self.created_at

        expires_at = self.expires_at

        email_sent = self.email_sent

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "id": id,
                "email": email,
                "role": role,
                "status": status,
                "created_at": created_at,
                "expires_at": expires_at,
            }
        )
        if email_sent is not UNSET:
            field_dict["email_sent"] = email_sent

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        id = UUID(d.pop("id"))

        email = d.pop("email")

        role = AdminOrganizationRole(d.pop("role"))

        status = AdminOrganizationInvitationStatus(d.pop("status"))

        created_at = d.pop("created_at")

        expires_at = d.pop("expires_at")

        email_sent = d.pop("email_sent", UNSET)

        admin_organization_invitation = cls(
            id=id,
            email=email,
            role=role,
            status=status,
            created_at=created_at,
            expires_at=expires_at,
            email_sent=email_sent,
        )

        admin_organization_invitation.additional_properties = d
        return admin_organization_invitation

    @property
    def additional_keys(self) -> list[str]:
        return list(self.additional_properties.keys())

    def __getitem__(self, key: str) -> Any:
        return self.additional_properties[key]

    def __setitem__(self, key: str, value: Any) -> None:
        self.additional_properties[key] = value

    def __delitem__(self, key: str) -> None:
        del self.additional_properties[key]

    def __contains__(self, key: str) -> bool:
        return key in self.additional_properties
