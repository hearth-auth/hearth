from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from ..types import UNSET, Unset


T = TypeVar("T", bound="AdminRestoreAnswerErrorsItem")


@_attrs_define
class AdminRestoreAnswerErrorsItem:
    """
    Attributes:
        realm (str | Unset):
        entity_type (str | Unset):
        identifier (str | Unset):
        reason (str | Unset):
    """

    realm: str | Unset = UNSET
    entity_type: str | Unset = UNSET
    identifier: str | Unset = UNSET
    reason: str | Unset = UNSET
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        realm = self.realm

        entity_type = self.entity_type

        identifier = self.identifier

        reason = self.reason

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update({})
        if realm is not UNSET:
            field_dict["realm"] = realm
        if entity_type is not UNSET:
            field_dict["entity_type"] = entity_type
        if identifier is not UNSET:
            field_dict["identifier"] = identifier
        if reason is not UNSET:
            field_dict["reason"] = reason

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        realm = d.pop("realm", UNSET)

        entity_type = d.pop("entity_type", UNSET)

        identifier = d.pop("identifier", UNSET)

        reason = d.pop("reason", UNSET)

        admin_restore_answer_errors_item = cls(
            realm=realm,
            entity_type=entity_type,
            identifier=identifier,
            reason=reason,
        )

        admin_restore_answer_errors_item.additional_properties = d
        return admin_restore_answer_errors_item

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
