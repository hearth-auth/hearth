from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from ..models.admin_organization_role import AdminOrganizationRole
from uuid import UUID


T = TypeVar("T", bound="AdminOrganizationMember")


@_attrs_define
class AdminOrganizationMember:
    """
    Attributes:
        user_id (UUID):
        role (AdminOrganizationRole):
        joined_at (int): Microseconds since the Unix epoch.
    """

    user_id: UUID
    role: AdminOrganizationRole
    joined_at: int
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        user_id = str(self.user_id)

        role = self.role.value

        joined_at = self.joined_at

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "user_id": user_id,
                "role": role,
                "joined_at": joined_at,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        user_id = UUID(d.pop("user_id"))

        role = AdminOrganizationRole(d.pop("role"))

        joined_at = d.pop("joined_at")

        admin_organization_member = cls(
            user_id=user_id,
            role=role,
            joined_at=joined_at,
        )

        admin_organization_member.additional_properties = d
        return admin_organization_member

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
