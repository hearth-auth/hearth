from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from typing import cast

if TYPE_CHECKING:
    from ..models.admin_restore_answer_counts import AdminRestoreAnswerCounts
    from ..models.admin_restore_answer_errors_item import AdminRestoreAnswerErrorsItem
    from ..models.admin_restore_answer_errors_not_listed_item import (
        AdminRestoreAnswerErrorsNotListedItem,
    )
    from ..models.admin_restore_answer_returned_item import (
        AdminRestoreAnswerReturnedItem,
    )


T = TypeVar("T", bound="AdminRestoreAnswer")


@_attrs_define
class AdminRestoreAnswer:
    """
    Attributes:
        realms_restored (int):
        records_not_restored (int):
        counts (AdminRestoreAnswerCounts): By the name of the realm, then by the kind of record.
        returned (list[AdminRestoreAnswerReturnedItem]):
        errors (list[AdminRestoreAnswerErrorsItem]):
        errors_not_listed (list[AdminRestoreAnswerErrorsNotListedItem]):
        dry_run (bool):
    """

    realms_restored: int
    records_not_restored: int
    counts: AdminRestoreAnswerCounts
    returned: list[AdminRestoreAnswerReturnedItem]
    errors: list[AdminRestoreAnswerErrorsItem]
    errors_not_listed: list[AdminRestoreAnswerErrorsNotListedItem]
    dry_run: bool
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        from ..models.admin_restore_answer_counts import AdminRestoreAnswerCounts  # noqa: PLC0415
        from ..models.admin_restore_answer_errors_item import (
            AdminRestoreAnswerErrorsItem,
        )  # noqa: PLC0415
        from ..models.admin_restore_answer_errors_not_listed_item import (
            AdminRestoreAnswerErrorsNotListedItem,
        )  # noqa: PLC0415
        from ..models.admin_restore_answer_returned_item import (
            AdminRestoreAnswerReturnedItem,
        )  # noqa: PLC0415

        realms_restored = self.realms_restored

        records_not_restored = self.records_not_restored

        counts = self.counts.to_dict()

        returned = []
        for returned_item_data in self.returned:
            returned_item = returned_item_data.to_dict()
            returned.append(returned_item)

        errors = []
        for errors_item_data in self.errors:
            errors_item = errors_item_data.to_dict()
            errors.append(errors_item)

        errors_not_listed = []
        for errors_not_listed_item_data in self.errors_not_listed:
            errors_not_listed_item = errors_not_listed_item_data.to_dict()
            errors_not_listed.append(errors_not_listed_item)

        dry_run = self.dry_run

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "realms_restored": realms_restored,
                "records_not_restored": records_not_restored,
                "counts": counts,
                "returned": returned,
                "errors": errors,
                "errors_not_listed": errors_not_listed,
                "dry_run": dry_run,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        from ..models.admin_restore_answer_counts import AdminRestoreAnswerCounts  # noqa: PLC0415
        from ..models.admin_restore_answer_errors_item import (
            AdminRestoreAnswerErrorsItem,
        )  # noqa: PLC0415
        from ..models.admin_restore_answer_errors_not_listed_item import (
            AdminRestoreAnswerErrorsNotListedItem,
        )  # noqa: PLC0415
        from ..models.admin_restore_answer_returned_item import (
            AdminRestoreAnswerReturnedItem,
        )  # noqa: PLC0415

        d = dict(src_dict)
        realms_restored = d.pop("realms_restored")

        records_not_restored = d.pop("records_not_restored")

        counts = AdminRestoreAnswerCounts.from_dict(d.pop("counts"))

        returned = []
        _returned = d.pop("returned")
        for returned_item_data in _returned:
            returned_item = AdminRestoreAnswerReturnedItem.from_dict(returned_item_data)

            returned.append(returned_item)

        errors = []
        _errors = d.pop("errors")
        for errors_item_data in _errors:
            errors_item = AdminRestoreAnswerErrorsItem.from_dict(errors_item_data)

            errors.append(errors_item)

        errors_not_listed = []
        _errors_not_listed = d.pop("errors_not_listed")
        for errors_not_listed_item_data in _errors_not_listed:
            errors_not_listed_item = AdminRestoreAnswerErrorsNotListedItem.from_dict(
                errors_not_listed_item_data
            )

            errors_not_listed.append(errors_not_listed_item)

        dry_run = d.pop("dry_run")

        admin_restore_answer = cls(
            realms_restored=realms_restored,
            records_not_restored=records_not_restored,
            counts=counts,
            returned=returned,
            errors=errors,
            errors_not_listed=errors_not_listed,
            dry_run=dry_run,
        )

        admin_restore_answer.additional_properties = d
        return admin_restore_answer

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
