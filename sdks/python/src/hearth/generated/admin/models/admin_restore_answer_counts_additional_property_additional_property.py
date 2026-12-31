from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset


T = TypeVar("T", bound="AdminRestoreAnswerCountsAdditionalPropertyAdditionalProperty")


@_attrs_define
class AdminRestoreAnswerCountsAdditionalPropertyAdditionalProperty:
    """
    Attributes:
        created (int):
        skipped (int):
        overwritten (int):
        errored (int):
    """

    created: int
    skipped: int
    overwritten: int
    errored: int
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        created = self.created

        skipped = self.skipped

        overwritten = self.overwritten

        errored = self.errored

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "created": created,
                "skipped": skipped,
                "overwritten": overwritten,
                "errored": errored,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        created = d.pop("created")

        skipped = d.pop("skipped")

        overwritten = d.pop("overwritten")

        errored = d.pop("errored")

        admin_restore_answer_counts_additional_property_additional_property = cls(
            created=created,
            skipped=skipped,
            overwritten=overwritten,
            errored=errored,
        )

        admin_restore_answer_counts_additional_property_additional_property.additional_properties = d
        return admin_restore_answer_counts_additional_property_additional_property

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
