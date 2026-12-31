from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from ..models.admin_role_member_page_items_item_subject_type import (
    AdminRoleMemberPageItemsItemSubjectType,
)
from uuid import UUID


T = TypeVar("T", bound="AdminRoleMemberPageItemsItem")


@_attrs_define
class AdminRoleMemberPageItemsItem:
    """
    Attributes:
        subject_type (AdminRoleMemberPageItemsItemSubjectType):
        subject_id (UUID):
    """

    subject_type: AdminRoleMemberPageItemsItemSubjectType
    subject_id: UUID
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        subject_type = self.subject_type.value

        subject_id = str(self.subject_id)

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "subject_type": subject_type,
                "subject_id": subject_id,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        subject_type = AdminRoleMemberPageItemsItemSubjectType(d.pop("subject_type"))

        subject_id = UUID(d.pop("subject_id"))

        admin_role_member_page_items_item = cls(
            subject_type=subject_type,
            subject_id=subject_id,
        )

        admin_role_member_page_items_item.additional_properties = d
        return admin_role_member_page_items_item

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
