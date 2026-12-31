from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from ..models.admin_user_permission_scope_type import AdminUserPermissionScopeType
from typing import cast
from uuid import UUID


T = TypeVar("T", bound="AdminUserPermission")


@_attrs_define
class AdminUserPermission:
    """
    Attributes:
        permission (str):
        scope_type (AdminUserPermissionScopeType):
        org_id (None | UUID):
        granted_by (None | str):
        granted_at (int): Microseconds since the Unix epoch.
    """

    permission: str
    scope_type: AdminUserPermissionScopeType
    org_id: None | UUID
    granted_by: None | str
    granted_at: int
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        permission = self.permission

        scope_type = self.scope_type.value

        org_id: None | str
        if isinstance(self.org_id, UUID):
            org_id = str(self.org_id)
        else:
            org_id = self.org_id

        granted_by: None | str
        granted_by = self.granted_by

        granted_at = self.granted_at

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "permission": permission,
                "scope_type": scope_type,
                "org_id": org_id,
                "granted_by": granted_by,
                "granted_at": granted_at,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        permission = d.pop("permission")

        scope_type = AdminUserPermissionScopeType(d.pop("scope_type"))

        def _parse_org_id(data: object) -> None | UUID:
            if data is None:
                return data
            try:
                if not isinstance(data, str):
                    raise TypeError()
                org_id_type_0 = UUID(data)

                return org_id_type_0
            except (TypeError, ValueError, AttributeError, KeyError):
                pass
            return cast(None | UUID, data)

        org_id = _parse_org_id(d.pop("org_id"))

        def _parse_granted_by(data: object) -> None | str:
            if data is None:
                return data
            return cast(None | str, data)

        granted_by = _parse_granted_by(d.pop("granted_by"))

        granted_at = d.pop("granted_at")

        admin_user_permission = cls(
            permission=permission,
            scope_type=scope_type,
            org_id=org_id,
            granted_by=granted_by,
            granted_at=granted_at,
        )

        admin_user_permission.additional_properties = d
        return admin_user_permission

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
