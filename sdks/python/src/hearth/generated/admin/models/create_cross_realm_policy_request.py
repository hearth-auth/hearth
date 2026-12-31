from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from ..types import UNSET, Unset
from typing import cast
from uuid import UUID


T = TypeVar("T", bound="CreateCrossRealmPolicyRequest")


@_attrs_define
class CreateCrossRealmPolicyRequest:
    """
    Attributes:
        source_realm_id (UUID): The system realm, `00000000-0000-0000-0000-000000000000`; another realm is refused
        allowed_capabilities (list[str]):
        expires_in_secs (int | Unset):
    """

    source_realm_id: UUID
    allowed_capabilities: list[str]
    expires_in_secs: int | Unset = UNSET
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        source_realm_id = str(self.source_realm_id)

        allowed_capabilities = self.allowed_capabilities

        expires_in_secs = self.expires_in_secs

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "source_realm_id": source_realm_id,
                "allowed_capabilities": allowed_capabilities,
            }
        )
        if expires_in_secs is not UNSET:
            field_dict["expires_in_secs"] = expires_in_secs

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        source_realm_id = UUID(d.pop("source_realm_id"))

        allowed_capabilities = cast(list[str], d.pop("allowed_capabilities"))

        expires_in_secs = d.pop("expires_in_secs", UNSET)

        create_cross_realm_policy_request = cls(
            source_realm_id=source_realm_id,
            allowed_capabilities=allowed_capabilities,
            expires_in_secs=expires_in_secs,
        )

        create_cross_realm_policy_request.additional_properties = d
        return create_cross_realm_policy_request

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
