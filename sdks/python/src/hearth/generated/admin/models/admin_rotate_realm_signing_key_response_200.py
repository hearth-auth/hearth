from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset


T = TypeVar("T", bound="AdminRotateRealmSigningKeyResponse200")


@_attrs_define
class AdminRotateRealmSigningKeyResponse200:
    """
    Attributes:
        message (str):
        grace_period_secs (int):
    """

    message: str
    grace_period_secs: int
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        message = self.message

        grace_period_secs = self.grace_period_secs

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "message": message,
                "grace_period_secs": grace_period_secs,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        message = d.pop("message")

        grace_period_secs = d.pop("grace_period_secs")

        admin_rotate_realm_signing_key_response_200 = cls(
            message=message,
            grace_period_secs=grace_period_secs,
        )

        admin_rotate_realm_signing_key_response_200.additional_properties = d
        return admin_rotate_realm_signing_key_response_200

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
