from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from typing import cast
from uuid import UUID


T = TypeVar("T", bound="AdminSession")


@_attrs_define
class AdminSession:
    """
    Attributes:
        id (UUID):
        user_id (UUID):
        created_at (int): Microseconds since the Unix epoch.
        expires_at (int): Microseconds since the Unix epoch.
        last_refreshed_at (int): Microseconds since the Unix epoch.
        ip_address (None | str):
        device_label (None | str):
    """

    id: UUID
    user_id: UUID
    created_at: int
    expires_at: int
    last_refreshed_at: int
    ip_address: None | str
    device_label: None | str
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        id = str(self.id)

        user_id = str(self.user_id)

        created_at = self.created_at

        expires_at = self.expires_at

        last_refreshed_at = self.last_refreshed_at

        ip_address: None | str
        ip_address = self.ip_address

        device_label: None | str
        device_label = self.device_label

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "id": id,
                "user_id": user_id,
                "created_at": created_at,
                "expires_at": expires_at,
                "last_refreshed_at": last_refreshed_at,
                "ip_address": ip_address,
                "device_label": device_label,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        id = UUID(d.pop("id"))

        user_id = UUID(d.pop("user_id"))

        created_at = d.pop("created_at")

        expires_at = d.pop("expires_at")

        last_refreshed_at = d.pop("last_refreshed_at")

        def _parse_ip_address(data: object) -> None | str:
            if data is None:
                return data
            return cast(None | str, data)

        ip_address = _parse_ip_address(d.pop("ip_address"))

        def _parse_device_label(data: object) -> None | str:
            if data is None:
                return data
            return cast(None | str, data)

        device_label = _parse_device_label(d.pop("device_label"))

        admin_session = cls(
            id=id,
            user_id=user_id,
            created_at=created_at,
            expires_at=expires_at,
            last_refreshed_at=last_refreshed_at,
            ip_address=ip_address,
            device_label=device_label,
        )

        admin_session.additional_properties = d
        return admin_session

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
