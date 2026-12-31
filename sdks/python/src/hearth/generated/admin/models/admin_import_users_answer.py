from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, BinaryIO, TextIO, TYPE_CHECKING, Generator

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

from typing import cast

if TYPE_CHECKING:
    from ..models.admin_import_users_answer_results_item import (
        AdminImportUsersAnswerResultsItem,
    )


T = TypeVar("T", bound="AdminImportUsersAnswer")


@_attrs_define
class AdminImportUsersAnswer:
    """
    Attributes:
        imported (int):
        failed (int):
        total (int):
        results (list[AdminImportUsersAnswerResultsItem]):
    """

    imported: int
    failed: int
    total: int
    results: list[AdminImportUsersAnswerResultsItem]
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        from ..models.admin_import_users_answer_results_item import (
            AdminImportUsersAnswerResultsItem,
        )  # noqa: PLC0415

        imported = self.imported

        failed = self.failed

        total = self.total

        results = []
        for results_item_data in self.results:
            results_item = results_item_data.to_dict()
            results.append(results_item)

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "imported": imported,
                "failed": failed,
                "total": total,
                "results": results,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        from ..models.admin_import_users_answer_results_item import (
            AdminImportUsersAnswerResultsItem,
        )  # noqa: PLC0415

        d = dict(src_dict)
        imported = d.pop("imported")

        failed = d.pop("failed")

        total = d.pop("total")

        results = []
        _results = d.pop("results")
        for results_item_data in _results:
            results_item = AdminImportUsersAnswerResultsItem.from_dict(
                results_item_data
            )

            results.append(results_item)

        admin_import_users_answer = cls(
            imported=imported,
            failed=failed,
            total=total,
            results=results,
        )

        admin_import_users_answer.additional_properties = d
        return admin_import_users_answer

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
