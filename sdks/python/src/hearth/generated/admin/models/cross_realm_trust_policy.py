from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from ..types import UNSET, Unset
from typing import cast
from uuid import UUID


T = TypeVar("T", bound="CrossRealmTrustPolicy")


@_attrs_define
class CrossRealmTrustPolicy:
    """
    Attributes:
        policy_id (str):
        target_realm_id (UUID):
        source_realm_id (UUID):
        allowed_capabilities (list[str]):
        created_at (int): Microseconds since 1970
        expires_at (int | None | Unset): Microseconds since 1970
    """

    policy_id: str
    target_realm_id: UUID
    source_realm_id: UUID
    allowed_capabilities: list[str]
    created_at: int
    expires_at: int | None | Unset = UNSET
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        policy_id = self.policy_id

        target_realm_id = str(self.target_realm_id)

        source_realm_id = str(self.source_realm_id)

        allowed_capabilities = self.allowed_capabilities

        created_at = self.created_at

        expires_at: int | None | Unset
        if isinstance(self.expires_at, Unset):
            expires_at = UNSET
        else:
            expires_at = self.expires_at

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "policy_id": policy_id,
                "target_realm_id": target_realm_id,
                "source_realm_id": source_realm_id,
                "allowed_capabilities": allowed_capabilities,
                "created_at": created_at,
            }
        )
        if expires_at is not UNSET:
            field_dict["expires_at"] = expires_at

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        policy_id = d.pop("policy_id")

        target_realm_id = UUID(d.pop("target_realm_id"))

        source_realm_id = UUID(d.pop("source_realm_id"))

        allowed_capabilities = cast(list[str], d.pop("allowed_capabilities"))

        created_at = d.pop("created_at")

        def _parse_expires_at(data: object) -> int | None | Unset:
            if data is None:
                return data
            if isinstance(data, Unset):
                return data
            return cast(int | None | Unset, data)

        expires_at = _parse_expires_at(d.pop("expires_at", UNSET))

        cross_realm_trust_policy = cls(
            policy_id=policy_id,
            target_realm_id=target_realm_id,
            source_realm_id=source_realm_id,
            allowed_capabilities=allowed_capabilities,
            created_at=created_at,
            expires_at=expires_at,
        )

        cross_realm_trust_policy.additional_properties = d
        return cross_realm_trust_policy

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
